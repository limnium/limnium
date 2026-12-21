//
// LimniumSpotlightImportExtension.m — read-only, metadata-only Spotlight
// import extension (CSImportExtension) for Limnium snapshot manifests.
//
// Spotlight hands the extension the URL of a `.lim` snapshot manifest
// under `<vault>/snapshots/`. The extension reads `<vault>/catalog.json`
// to find the matching catalog entry and builds deterministic
// CSSearchableItemAttributeSet values from it: title, description,
// creation/modification dates, keywords, and a bounded textContent
// block. When the vault's limniumd daemon is reachable it asks for the
// snapshot's flat path listing (`restore-listing` IPC, 3-second timeout)
// and appends one `<path>\t<size>` line per snapshot path; when the
// daemon is unavailable it falls back to the catalog metadata alone.
//
// Read-only and metadata-only by construction: the extension never opens
// slab files or reads file payload bytes, never mutates the vault, and
// never spawns subprocesses. URLs that are not
// `<vault>/snapshots/<manifest>.lim` are left untouched (return YES
// with no attribute changes) so generic Spotlight indexing is never
// broken.
//

#import "LimniumSpotlightImportExtension.h"

// Shared vault-path/JSON-line daemon IPC helper (compiled into this appex
// alongside the File Provider extension).
#import "../fileprovider/LimniumFileProviderIPC.h"

#import <Foundation/Foundation.h>

static NSErrorDomain const LMSpotErrorDomain = @"org.limnium.spotlight";
static const NSInteger LMSpotErrorMalformedCatalogEntry = 1;

/// Upper bound on the catalog.json size we are willing to parse.
static const NSUInteger LMSpotMaxCatalogBytes = 64 * 1024 * 1024;
/// Upper bound on each free-form metadata field (source, tag, root).
static const NSUInteger LMSpotMaxFieldBytes = 4096;
/// Bounds for attributes.textContent: 512 KiB and 20,000 path rows.
static const NSUInteger LMSpotMaxTextContentBytes = 512 * 1024;
static const NSUInteger LMSpotMaxTextRows = 20000;
/// Keep Spotlight's mdworker from blocking on a wedged daemon.
static const int LMSpotIPCTimeoutSeconds = 3;
/// Deterministic marker line appended when textContent is truncated.
static NSString * const LMSpotTruncationMarker = @"[truncated]\n";

#pragma mark - Pure helpers

/// Parse a Spotlight content URL path of the form
/// `<vault>/snapshots/<manifest>.lim` into its vault directory and
/// manifest file name. Returns NO for any other layout.
static BOOL LMSpotParseSnapshotPath(NSString *path, NSString **outVault, NSString **outManifest) {
    if (![path isKindOfClass:[NSString class]] || path.length == 0) {
        return NO;
    }
    NSString *standardized = [path stringByStandardizingPath];
    NSString *manifest = standardized.lastPathComponent;
    if (manifest.length <= 4 || ![manifest.pathExtension isEqualToString:@"lim"]) {
        return NO;
    }
    NSString *snapshotsDir = standardized.stringByDeletingLastPathComponent;
    if (![snapshotsDir.lastPathComponent isEqualToString:@"snapshots"]) {
        return NO;
    }
    NSString *vault = snapshotsDir.stringByDeletingLastPathComponent;
    if (vault.length == 0) {
        return NO;
    }
    if (outVault != NULL) {
        *outVault = vault;
    }
    if (outManifest != NULL) {
        *outManifest = manifest;
    }
    return YES;
}

static NSString *LMSpotTrimmedString(id value) {
    if (![value isKindOfClass:[NSString class]]) {
        return @"";
    }
    return [(NSString *)value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

/// Deterministically truncate `text` to at most `maxBytes` UTF-8 bytes,
/// never splitting a composed character sequence.
static NSString *LMSpotTruncateUTF8(NSString *text, NSUInteger maxBytes) {
    if (text.length == 0) {
        return @"";
    }
    if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] <= maxBytes) {
        return text;
    }
    NSMutableString *out = [NSMutableString string];
    NSUInteger used = 0;
    NSUInteger index = 0;
    while (index < text.length) {
        NSRange range = [text rangeOfComposedCharacterSequenceAtIndex:index];
        NSString *chunk = [text substringWithRange:range];
        NSUInteger bytes = [chunk lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (used + bytes > maxBytes) {
            break;
        }
        [out appendString:chunk];
        used += bytes;
        index = NSMaxRange(range);
    }
    return out;
}

/// Read a non-negative integer field from a JSON-derived dictionary.
static BOOL LMSpotReadUInt64(NSDictionary *dict, NSString *key, unsigned long long *outValue) {
    id value = dict[key];
    if (![value isKindOfClass:[NSNumber class]]) {
        return NO;
    }
    NSNumber *number = (NSNumber *)value;
    if (number.longLongValue < 0) {
        return NO;
    }
    if (outValue != NULL) {
        *outValue = number.unsignedLongLongValue;
    }
    return YES;
}

static NSDate *LMSpotDateFromUnixMilliseconds(unsigned long long ms) {
    return [NSDate dateWithTimeIntervalSince1970:((double)ms / 1000.0)];
}

/// Fixed UTC ISO-8601 rendering (en_US_POSIX, GMT) so textContent and
/// contentDescription are byte-identical across locales and time zones.
static NSString *LMSpotUTCStringFromUnixMilliseconds(unsigned long long ms) {
    NSISO8601DateFormatter *formatter = [[NSISO8601DateFormatter alloc] init];
    formatter.formatOptions = NSISO8601DateFormatWithInternetDateTime;
    formatter.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    return [formatter stringFromDate:LMSpotDateFromUnixMilliseconds(ms)];
}

static NSString *LMSpotSourceDisplayName(NSString *source) {
    if (source.length == 0) {
        return @"snapshot";
    }
    NSString *last = source.lastPathComponent;
    if (last.length == 0 || [last isEqualToString:@"/"]) {
        return source;
    }
    return last;
}

static NSString *LMSpotTitle(unsigned long long seq, NSString *source) {
    NSString *display = LMSpotTruncateUTF8(LMSpotSourceDisplayName(source), LMSpotMaxFieldBytes);
    return [NSString stringWithFormat:@"Snapshot %08llu — %@", seq, display];
}

static NSString *LMSpotDescription(NSDictionary *entry, unsigned long long seq) {
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    [parts addObject:[NSString stringWithFormat:@"Limnium snapshot %08llu", seq]];
    NSString *source = LMSpotTruncateUTF8(LMSpotTrimmedString(entry[@"source"]), LMSpotMaxFieldBytes);
    if (source.length > 0) {
        [parts addObject:[NSString stringWithFormat:@"source: %@", source]];
    }
    NSString *tag = LMSpotTruncateUTF8(LMSpotTrimmedString(entry[@"tag"]), LMSpotMaxFieldBytes);
    if (tag.length > 0) {
        [parts addObject:[NSString stringWithFormat:@"tag: %@", tag]];
    }
    unsigned long long value = 0;
    if (LMSpotReadUInt64(entry, @"regular_files", &value)) {
        [parts addObject:[NSString stringWithFormat:@"%llu files", value]];
    }
    if (LMSpotReadUInt64(entry, @"logical_bytes", &value)) {
        [parts addObject:[NSString stringWithFormat:@"%llu logical bytes", value]];
    }
    if (LMSpotReadUInt64(entry, @"excluded_files", &value) && value > 0) {
        [parts addObject:[NSString stringWithFormat:@"%llu files excluded", value]];
    }
    if (LMSpotReadUInt64(entry, @"created_ms", &value) && value > 0) {
        [parts addObject:[NSString stringWithFormat:@"created %@",
            LMSpotUTCStringFromUnixMilliseconds(value)]];
    }
    return [parts componentsJoinedByString:@" · "];
}

static NSArray<NSString *> *LMSpotKeywords(NSDictionary *entry, unsigned long long seq) {
    NSMutableArray<NSString *> *keywords = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    NSArray<NSString *> *candidates = @[
        @"Limnium",
        @"snapshot",
        LMSpotTrimmedString(entry[@"tag"]),
        LMSpotTrimmedString(entry[@"source"]),
        [NSString stringWithFormat:@"%llu", seq],
        LMSpotTrimmedString(entry[@"root"]),
    ];
    for (NSString *candidate in candidates) {
        if (candidate.length == 0) {
            continue;
        }
        NSString *bounded = LMSpotTruncateUTF8(candidate, LMSpotMaxFieldBytes);
        if ([seen containsObject:bounded]) {
            continue;
        }
        [seen addObject:bounded];
        [keywords addObject:bounded];
    }
    return keywords;
}

/// Keep only row dictionaries with a string `path`, ordered by path so
/// the emitted text is deterministic regardless of daemon iteration order.
static NSArray *LMSpotSortedRows(NSArray *rawRows) {
    NSMutableArray<NSDictionary *> *rows = [NSMutableArray array];
    for (id item in rawRows) {
        if (![item isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        id path = ((NSDictionary *)item)[@"path"];
        if (![path isKindOfClass:[NSString class]]) {
            continue;
        }
        [rows addObject:(NSDictionary *)item];
    }
    [rows sortUsingComparator:^NSComparisonResult(NSDictionary *left, NSDictionary *right) {
        return [(NSString *)left[@"path"] compare:(NSString *)right[@"path"]];
    }];
    return rows;
}

/// Ask the vault's limniumd for the snapshot's flat path listing over
/// local IPC with a short timeout. Any transport/protocol failure yields
/// an empty array (catalog-only fallback).
static NSArray *LMSpotFetchRows(NSString *vault, unsigned long long seq) {
    NSError *ipcError = nil;
    id result = LMFPIPCRequestForVaultWithTimeout(
        vault,
        @{@"cmd": @"restore-listing", @"seq": @(seq)},
        LMSpotIPCTimeoutSeconds,
        &ipcError);
    if (![result isKindOfClass:[NSDictionary class]]) {
        return @[];
    }
    id rows = ((NSDictionary *)result)[@"rows"];
    if (![rows isKindOfClass:[NSArray class]]) {
        return @[];
    }
    return (NSArray *)rows;
}

/// Bounded deterministic textContent: a metadata summary block followed
/// by one `<path>\t<size>` line per snapshot path (capped at
/// LMSpotMaxTextRows and LMSpotMaxTextContentBytes, with a fixed
/// truncation marker line when the cap is hit).
static NSString *LMSpotBuildTextContent(NSDictionary *entry,
                                        unsigned long long seq,
                                        NSArray *rawRows) {
    NSMutableString *text = [NSMutableString string];
    NSUInteger markerBytes = [LMSpotTruncationMarker lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
    NSUInteger bodyLimit = LMSpotMaxTextContentBytes - markerBytes;
    NSUInteger used = 0;
    BOOL truncated = NO;

    NSMutableArray<NSString *> *header = [NSMutableArray array];
    [header addObject:[NSString stringWithFormat:@"Limnium snapshot %08llu", seq]];
    NSString *source = LMSpotTruncateUTF8(LMSpotTrimmedString(entry[@"source"]), LMSpotMaxFieldBytes);
    if (source.length > 0) {
        [header addObject:[NSString stringWithFormat:@"source: %@", source]];
    }
    NSString *tag = LMSpotTruncateUTF8(LMSpotTrimmedString(entry[@"tag"]), LMSpotMaxFieldBytes);
    if (tag.length > 0) {
        [header addObject:[NSString stringWithFormat:@"tag: %@", tag]];
    }
    NSString *root = LMSpotTruncateUTF8(LMSpotTrimmedString(entry[@"root"]), LMSpotMaxFieldBytes);
    if (root.length > 0) {
        [header addObject:[NSString stringWithFormat:@"root: %@", root]];
    }
    unsigned long long value = 0;
    if (LMSpotReadUInt64(entry, @"created_ms", &value) && value > 0) {
        [header addObject:[NSString stringWithFormat:@"created: %@",
            LMSpotUTCStringFromUnixMilliseconds(value)]];
    }
    if (LMSpotReadUInt64(entry, @"regular_files", &value)) {
        [header addObject:[NSString stringWithFormat:@"files: %llu", value]];
    }
    if (LMSpotReadUInt64(entry, @"logical_bytes", &value)) {
        [header addObject:[NSString stringWithFormat:@"logical bytes: %llu", value]];
    }
    if (LMSpotReadUInt64(entry, @"excluded_files", &value) && value > 0) {
        [header addObject:[NSString stringWithFormat:@"excluded files: %llu", value]];
    }
    if (LMSpotReadUInt64(entry, @"excluded_bytes", &value) && value > 0) {
        [header addObject:[NSString stringWithFormat:@"excluded bytes: %llu", value]];
    }
    for (NSString *line in header) {
        NSString *out = [line stringByAppendingString:@"\n"];
        NSUInteger bytes = [out lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (used + bytes > bodyLimit) {
            truncated = YES;
            break;
        }
        [text appendString:out];
        used += bytes;
    }

    NSArray<NSDictionary *> *rows = LMSpotSortedRows(rawRows);
    NSUInteger emitted = 0;
    for (NSDictionary *row in rows) {
        if (emitted >= LMSpotMaxTextRows) {
            truncated = YES;
            break;
        }
        NSString *path = (NSString *)row[@"path"];
        if ([path lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > bodyLimit) {
            truncated = YES;
            break;
        }
        unsigned long long size = 0;
        if (!LMSpotReadUInt64(row, @"size", &size)) {
            size = 0;
        }
        NSString *out = [NSString stringWithFormat:@"%@\t%llu\n", path, size];
        NSUInteger bytes = [out lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (used + bytes > bodyLimit) {
            truncated = YES;
            break;
        }
        [text appendString:out];
        used += bytes;
        emitted += 1;
    }
    if (truncated) {
        [text appendString:LMSpotTruncationMarker];
    }
    return text;
}

static void LMSpotApplyAttributes(CSSearchableItemAttributeSet *attributes,
                                  NSDictionary *entry,
                                  unsigned long long seq,
                                  NSArray *rawRows) {
    NSString *source = LMSpotTrimmedString(entry[@"source"]);
    attributes.title = LMSpotTitle(seq, source);
    attributes.contentDescription = LMSpotDescription(entry, seq);
    unsigned long long createdMs = 0;
    if (LMSpotReadUInt64(entry, @"created_ms", &createdMs)) {
        NSDate *created = LMSpotDateFromUnixMilliseconds(createdMs);
        attributes.contentCreationDate = created;
        attributes.contentModificationDate = created;
    }
    attributes.keywords = LMSpotKeywords(entry, seq);
    attributes.textContent = LMSpotBuildTextContent(entry, seq, rawRows);
}

/// Read `<vault>/catalog.json` (read-only) and return the snapshot entry
/// whose `manifest` equals the manifest file name, or nil when the
/// catalog is unreadable, oversized, or has no matching entry.
static NSDictionary *LMSpotLoadCatalogEntry(NSString *vault, NSString *manifest) {
    NSString *catalogPath = [vault stringByAppendingPathComponent:@"catalog.json"];
    NSDictionary *fileAttributes = [[NSFileManager defaultManager]
        attributesOfItemAtPath:catalogPath error:nil];
    NSNumber *fileSize = fileAttributes[NSFileSize];
    if (fileSize != nil && fileSize.unsignedLongLongValue > LMSpotMaxCatalogBytes) {
        return nil;
    }
    NSData *data = [NSData dataWithContentsOfFile:catalogPath];
    if (data.length == 0 || data.length > LMSpotMaxCatalogBytes) {
        return nil;
    }
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        return nil;
    }
    id snapshots = ((NSDictionary *)parsed)[@"snapshots"];
    if (![snapshots isKindOfClass:[NSArray class]]) {
        return nil;
    }
    for (id entry in (NSArray *)snapshots) {
        if (![entry isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        id entryManifest = ((NSDictionary *)entry)[@"manifest"];
        if ([entryManifest isKindOfClass:[NSString class]] &&
            [(NSString *)entryManifest isEqualToString:manifest]) {
            return (NSDictionary *)entry;
        }
    }
    return nil;
}

#pragma mark - Extension

@implementation LimniumSpotlightImportExtension

- (BOOL)updateAttributes:(CSSearchableItemAttributeSet *)attributes
            forFileAtURL:(NSURL *)contentURL
                   error:(NSError **)error {
    if (!contentURL.isFileURL) {
        return YES;
    }
    NSString *vault = nil;
    NSString *manifest = nil;
    if (!LMSpotParseSnapshotPath(contentURL.path, &vault, &manifest)) {
        return YES;
    }
    NSDictionary *entry = LMSpotLoadCatalogEntry(vault, manifest);
    if (entry == nil) {
        return YES;
    }
    unsigned long long seq = 0;
    if (!LMSpotReadUInt64(entry, @"seq", &seq)) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:LMSpotErrorDomain
                                         code:LMSpotErrorMalformedCatalogEntry
                                     userInfo:@{
                NSLocalizedDescriptionKey: [NSString stringWithFormat:
                    @"Limnium catalog entry for %@ has no numeric snapshot sequence",
                    manifest]
            }];
        }
        return NO;
    }
    NSArray *rows = LMSpotFetchRows(vault, seq);
    LMSpotApplyAttributes(attributes, entry, seq, rows);
    return YES;
}

@end
