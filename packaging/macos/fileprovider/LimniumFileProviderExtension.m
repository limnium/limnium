//
// LimniumFileProviderExtension.m — read-only NSFileProviderReplicatedExtension
// for the Limnium Finder File Provider extension (#161).
//
// Top-level containers:
//   snapshots/            every snapshot in the vault catalog
//   snapshots/<seq>/      the snapshot's root tree (daemon `tree` IPC)
//   latest/               the newest snapshot's tree
//   versions/             per-path revision history for files in the latest
//                         snapshot:
//     versions/d/<b64 dir>                 a path-prefix directory
//     versions/f/<b64 file>                a file's revision folder
//     versions/f/<b64 file>/r/<seq>        one revision folder
//     versions/f/<b64 file>/r/<seq>/c      the revision's file contents
//
// All reads go through limniumd IPC (`snapshots`, `tree`, `file-versions`,
// `restore-listing`, `cat`). The extension is read-only by construction:
// items advertise only read capability and every mutating callback fails
// with NSFileReadOnlyError. Working-set enumeration is empty, so browsing
// does not populate a local Spotlight index; snapshot `.lim` manifests are
// indexed metadata-only by the separate Spotlight import extension
// (packaging/macos/spotlight/LimniumSpotlightImportExtension.m).
//

#import "LimniumFileProviderExtension.h"

#import "LimniumFileProviderIPC.h"
#import "LimniumFileProviderItem.h"

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <errno.h>
#import <stdlib.h>

static NSString * const kLMIDSnapshots = @"snapshots";
static NSString * const kLMIDLatest = @"latest";
static NSString * const kLMIDVersions = @"versions";

#pragma mark - Error and value helpers

static void LMFPAssignError(NSError **slot, NSError *error) {
    if (slot != NULL) {
        *slot = error;
    }
}

static NSError *LMFPReadOnlyError(void) {
    return [NSError errorWithDomain:NSCocoaErrorDomain
                               code:NSFileWriteNoPermissionError
                           userInfo:@{
        NSLocalizedDescriptionKey:
            @"Limnium snapshots are read-only; create, modify, rename, delete, and trash are disabled."
    }];
}

static NSError *LMFPNoSuchItemError(NSString *identifier) {
    return [NSError fileProviderErrorForNonExistentItemWithIdentifier:identifier ?: @""];
}

static NSError *LMFPProtocolError(NSString *message) {
    NSError *underlying = [NSError errorWithDomain:LMFPIPCErrorDomain
                                              code:LMFPIPCErrorProtocol
                                          userInfo:@{NSLocalizedDescriptionKey: message}];
    return [NSError errorWithDomain:NSCocoaErrorDomain
                               code:NSXPCConnectionReplyInvalid
                           userInfo:@{
        NSLocalizedDescriptionKey: message,
        NSUnderlyingErrorKey: underlying
    }];
}

static NSError *LMFPWrapIPCError(NSError *ipcError) {
    if (ipcError == nil) {
        ipcError = [NSError errorWithDomain:LMFPIPCErrorDomain
                                        code:LMFPIPCErrorUnreachable
                                    userInfo:@{NSLocalizedDescriptionKey: @"Limnium daemon is unreachable"}];
    }
    if (ipcError.code == LMFPIPCErrorUnreachable || ipcError.code == LMFPIPCErrorTimeout) {
        return [NSError errorWithDomain:NSFileProviderErrorDomain
                                   code:NSFileProviderErrorServerUnreachable
                               userInfo:@{
            NSLocalizedDescriptionKey:
                @"The Limnium daemon is unreachable. Start limniumd for this vault and try again.",
            NSUnderlyingErrorKey: ipcError
        }];
    }
    return [NSError errorWithDomain:NSCocoaErrorDomain
                               code:NSXPCConnectionReplyInvalid
                           userInfo:@{
        NSLocalizedDescriptionKey: ipcError.localizedDescription ?: @"Limnium daemon request failed",
        NSUnderlyingErrorKey: ipcError
    }];
}

static unsigned long long LMFPNumber(id value) {
    return [value isKindOfClass:[NSNumber class]] ? [value unsignedLongLongValue] : 0;
}

static NSDate *LMFPDateFromMs(id value) {
    double milliseconds = [value isKindOfClass:[NSNumber class]] ? [value doubleValue] : 0.0;
    return milliseconds > 0.0 ? [NSDate dateWithTimeIntervalSince1970:milliseconds / 1000.0] : nil;
}

static BOOL LMFPParseSeq(NSString *text, unsigned long long *outSeq) {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) {
        return NO;
    }
    for (NSUInteger index = 0; index < text.length; index++) {
        unichar character = [text characterAtIndex:index];
        if (character < '0' || character > '9') {
            return NO;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text.UTF8String, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0') {
        return NO;
    }
    if (outSeq != NULL) {
        *outSeq = value;
    }
    return YES;
}

static unsigned long long LMFPHash(NSString *text) {
    const char *bytes = text.UTF8String ?: "";
    unsigned long long hash = 0xcbf29ce484222325ULL;
    for (size_t index = 0; bytes[index] != '\0'; index++) {
        hash ^= (unsigned long long)(unsigned char)bytes[index];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

static NSString *LMFPFilenameFromPath(NSString *path) {
    NSRange slash = [path rangeOfString:@"/" options:NSBackwardsSearch];
    if (slash.location == NSNotFound) {
        return path;
    }
    return [path substringFromIndex:slash.location + 1];
}

static NSString *LMFPVersionsDirNodeIdentifier(NSString *path) {
    return [NSString stringWithFormat:@"%@/d/%@", kLMIDVersions, LMFPBase64URLEncode(path)];
}

static NSString *LMFPVersionsFileNodeIdentifier(NSString *path) {
    return [NSString stringWithFormat:@"%@/f/%@", kLMIDVersions, LMFPBase64URLEncode(path)];
}

static NSString *LMFPVersionsParentIdentifier(NSString *path) {
    NSRange slash = [path rangeOfString:@"/" options:NSBackwardsSearch];
    if (slash.location == NSNotFound) {
        return kLMIDVersions;
    }
    NSString *parent = [path substringToIndex:slash.location];
    if (parent.length == 0) {
        return kLMIDVersions;
    }
    return LMFPVersionsDirNodeIdentifier(parent);
}

static NSDictionary<NSString *, NSNumber *> *LMFPImmediateChildrenOfPrefix(
    NSArray<NSDictionary *> *rows, NSString *prefix) {
    NSMutableDictionary<NSString *, NSNumber *> *result = [NSMutableDictionary dictionary];
    NSString *needle = prefix.length > 0 ? [prefix stringByAppendingString:@"/"] : @"";
    for (NSDictionary *row in rows) {
        id pathValue = row[@"path"];
        if (![pathValue isKindOfClass:[NSString class]]) {
            continue;
        }
        NSString *path = (NSString *)pathValue;
        if (prefix.length > 0 && ![path hasPrefix:needle]) {
            continue;
        }
        NSString *rest = [path substringFromIndex:needle.length];
        if (rest.length == 0) {
            continue;
        }
        NSRange slash = [rest rangeOfString:@"/"];
        if (slash.location == NSNotFound) {
            result[rest] = @YES;
        } else {
            NSString *component = [rest substringToIndex:slash.location];
            if (component.length > 0 && result[component] == nil) {
                result[component] = @NO;
            }
        }
    }
    return result;
}

static NSArray<NSString *> *LMFPImmediateChildKeys(NSDictionary<NSString *, NSNumber *> *children) {
    return [children.allKeys sortedArrayUsingSelector:@selector(compare:)];
}

#pragma mark - Tree helpers

static BOOL LMFPNodeIsDirectory(NSDictionary *node) {
    id kind = node[@"kind"];
    if (![kind isKindOfClass:[NSString class]]) {
        return NO;
    }
    return [kind isEqualToString:@"Dir"] || [kind isEqualToString:@"Group"];
}

static NSArray<NSDictionary *> *LMFPNodeChildren(NSDictionary *node) {
    id raw = node[@"children"];
    if (![raw isKindOfClass:[NSArray class]]) {
        return @[];
    }
    NSMutableArray<NSDictionary *> *children = [NSMutableArray array];
    for (id child in (NSArray *)raw) {
        if ([child isKindOfClass:[NSDictionary class]]) {
            [children addObject:child];
        }
    }
    return children;
}

static NSString *LMFPNodeLabel(NSDictionary *node) {
    id label = node[@"label"];
    return [label isKindOfClass:[NSString class]] ? (NSString *)label : @"";
}

static NSDictionary *LMFPFindTreeNode(NSDictionary *root, NSArray<NSString *> *components) {
    if (components.count == 0) {
        return root;
    }
    NSArray<NSDictionary *> *children = LMFPNodeChildren(root);
    NSDictionary *current = nil;
    for (NSString *component in components) {
        if (component.length == 0) {
            return nil;
        }
        current = nil;
        for (NSDictionary *child in children) {
            if ([LMFPNodeLabel(child) isEqualToString:component]) {
                current = child;
                break;
            }
        }
        if (current == nil) {
            return nil;
        }
        children = LMFPNodeChildren(current);
    }
    return current;
}

static NSArray<NSDictionary *> *LMFPFileRowsFromListing(NSDictionary *listing) {
    NSMutableArray<NSDictionary *> *rows = [NSMutableArray array];
    id rawRows = listing[@"rows"];
    if (![rawRows isKindOfClass:[NSArray class]]) {
        return rows;
    }
    for (id candidate in (NSArray *)rawRows) {
        if (![candidate isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        NSDictionary *row = (NSDictionary *)candidate;
        id kind = row[@"kind"];
        if (![kind isKindOfClass:[NSString class]] || ![kind isEqualToString:@"File"]) {
            continue;
        }
        id path = row[@"path"];
        if (![path isKindOfClass:[NSString class]] || [(NSString *)path length] == 0) {
            continue;
        }
        [rows addObject:row];
    }
    return rows;
}

static NSDictionary *LMFPFileRowForPath(NSArray<NSDictionary *> *rows, NSString *path) {
    for (NSDictionary *row in rows) {
        if ([row[@"path"] isEqualToString:path]) {
            return row;
        }
    }
    return nil;
}

#pragma mark - Item factories

static LMFileProviderItem *LMFPFolderItem(NSString *identifier, NSString *parent,
                                          NSString *filename, NSDate *date,
                                          NSString *versionTag) {
    return [[LMFileProviderItem alloc] initWithIdentifier:identifier
                                         parentIdentifier:parent
                                                 filename:filename
                                              isDirectory:YES
                                                     size:0
                                                     date:date
                                               versionTag:versionTag];
}

static LMFileProviderItem *LMFPFileItem(NSString *identifier, NSString *parent,
                                        NSString *filename, unsigned long long size,
                                        NSDate *date, NSString *versionTag) {
    return [[LMFileProviderItem alloc] initWithIdentifier:identifier
                                         parentIdentifier:parent
                                                 filename:filename
                                              isDirectory:NO
                                                     size:size
                                                     date:date
                                               versionTag:versionTag];
}

#pragma mark - Enumerator interface

@interface LMFileProviderEnumerator : NSObject <NSFileProviderEnumerator>
- (instancetype)initWithExtension:(LimniumFileProviderExtension *)extension
              containerIdentifier:(NSFileProviderItemIdentifier)containerIdentifier NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
@end

#pragma mark - Extension

@interface LimniumFileProviderExtension ()
- (nullable NSArray<NSDictionary *> *)_snapshotsWithError:(NSError **)error;
- (nullable NSDictionary *)_treeForSeq:(unsigned long long)seq error:(NSError **)error;
- (nullable NSDictionary *)_listingForSeq:(unsigned long long)seq error:(NSError **)error;
- (nullable NSArray<NSDictionary *> *)_fileVersionsForPath:(NSString *)path error:(NSError **)error;
- (nullable NSArray<NSDictionary *> *)_latestFileRowsWithError:(NSError **)error hasRows:(BOOL *)outHasRows;
- (nullable LMFileProviderItem *)_rootItem;
- (nullable LMFileProviderItem *)_itemForIdentifier:(NSString *)identifier error:(NSError **)error;
- (nullable NSArray<LMFileProviderItem *> *)_itemsInContainer:(NSString *)identifier error:(NSError **)error;
- (LMFileProviderItem *)_itemForTreeNode:(NSDictionary *)node
                              identifier:(NSString *)identifier
                                  parent:(NSString *)parent
                                filename:(NSString *)filename
                                     seq:(unsigned long long)seq
                            snapshotDate:(NSDate *)date;
- (nullable LMFileProviderItem *)_snapshotItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable LMFileProviderItem *)_latestItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable LMFileProviderItem *)_versionsItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable NSArray<LMFileProviderItem *> *)_enumerateSnapshotContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable NSArray<LMFileProviderItem *> *)_enumerateLatestContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable NSArray<LMFileProviderItem *> *)_enumerateVersionsContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error;
- (nullable NSData *)_contentsDataForIdentifier:(NSString *)identifier
                                           item:(LMFileProviderItem * _Nullable * _Nullable)outItem
                                          error:(NSError **)error;
@end

@implementation LimniumFileProviderExtension {
    NSFileProviderDomain *_domain;
    dispatch_queue_t _workQueue;
    NSMutableDictionary<NSNumber *, NSDictionary *> *_treeCache;
    NSMutableDictionary<NSNumber *, NSDictionary *> *_listingCache;
}

- (instancetype)initWithDomain:(NSFileProviderDomain *)domain {
    self = [super init];
    if (self != nil) {
        _domain = domain;
        _workQueue = dispatch_queue_create("org.limnium.fileprovider.work", DISPATCH_QUEUE_CONCURRENT);
        _treeCache = [NSMutableDictionary dictionary];
        _listingCache = [NSMutableDictionary dictionary];
    }
    return self;
}

- (void)invalidate {
    // Stateless apart from immutable snapshot caches; nothing to tear down.
}

#pragma mark Daemon reads

- (nullable NSArray<NSDictionary *> *)_snapshotsWithError:(NSError **)error {
    NSError *ipcError = nil;
    id result = LMFPIPCRequest(@{@"cmd": @"snapshots"}, &ipcError);
    if (result == nil) {
        LMFPAssignError(error, LMFPWrapIPCError(ipcError));
        return nil;
    }
    if (![result isKindOfClass:[NSArray class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd snapshots reply is not an array"));
        return nil;
    }
    NSMutableArray<NSDictionary *> *snapshots = [NSMutableArray array];
    for (id entry in (NSArray *)result) {
        if ([entry isKindOfClass:[NSDictionary class]]) {
            [snapshots addObject:entry];
        }
    }
    [snapshots sortUsingComparator:^NSComparisonResult(NSDictionary *left, NSDictionary *right) {
        unsigned long long leftSeq = LMFPNumber(left[@"seq"]);
        unsigned long long rightSeq = LMFPNumber(right[@"seq"]);
        if (leftSeq < rightSeq) {
            return NSOrderedAscending;
        }
        if (leftSeq > rightSeq) {
            return NSOrderedDescending;
        }
        return NSOrderedSame;
    }];
    return snapshots;
}

- (nullable NSDictionary *)_treeForSeq:(unsigned long long)seq error:(NSError **)error {
    NSNumber *key = @(seq);
    @synchronized (_treeCache) {
        id cached = _treeCache[key];
        if ([cached isKindOfClass:[NSDictionary class]]) {
            return cached;
        }
    }
    NSError *ipcError = nil;
    id result = LMFPIPCRequest(@{@"cmd": @"tree", @"seq": @(seq)}, &ipcError);
    if (result == nil) {
        LMFPAssignError(error, LMFPWrapIPCError(ipcError));
        return nil;
    }
    if (![result isKindOfClass:[NSDictionary class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd tree reply is not an object"));
        return nil;
    }
    @synchronized (_treeCache) {
        if (_treeCache.count > 32) {
            [_treeCache removeAllObjects];
        }
        _treeCache[key] = result;
    }
    return result;
}

- (nullable NSDictionary *)_listingForSeq:(unsigned long long)seq error:(NSError **)error {
    NSNumber *key = @(seq);
    @synchronized (_listingCache) {
        id cached = _listingCache[key];
        if ([cached isKindOfClass:[NSDictionary class]]) {
            return cached;
        }
    }
    NSError *ipcError = nil;
    id result = LMFPIPCRequest(@{@"cmd": @"restore-listing", @"seq": @(seq)}, &ipcError);
    if (result == nil) {
        LMFPAssignError(error, LMFPWrapIPCError(ipcError));
        return nil;
    }
    if (![result isKindOfClass:[NSDictionary class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd restore-listing reply is not an object"));
        return nil;
    }
    @synchronized (_listingCache) {
        if (_listingCache.count > 32) {
            [_listingCache removeAllObjects];
        }
        _listingCache[key] = result;
    }
    return result;
}

- (nullable NSArray<NSDictionary *> *)_fileVersionsForPath:(NSString *)path error:(NSError **)error {
    NSError *ipcError = nil;
    id result = LMFPIPCRequest(@{@"cmd": @"file-versions", @"path": path}, &ipcError);
    if (result == nil) {
        LMFPAssignError(error, LMFPWrapIPCError(ipcError));
        return nil;
    }
    if (![result isKindOfClass:[NSArray class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd file-versions reply is not an array"));
        return nil;
    }
    NSMutableArray<NSDictionary *> *versions = [NSMutableArray array];
    for (id entry in (NSArray *)result) {
        if ([entry isKindOfClass:[NSDictionary class]]) {
            [versions addObject:entry];
        }
    }
    [versions sortUsingComparator:^NSComparisonResult(NSDictionary *left, NSDictionary *right) {
        unsigned long long leftSeq = LMFPNumber(left[@"seq"]);
        unsigned long long rightSeq = LMFPNumber(right[@"seq"]);
        if (leftSeq < rightSeq) {
            return NSOrderedAscending;
        }
        if (leftSeq > rightSeq) {
            return NSOrderedDescending;
        }
        return NSOrderedSame;
    }];
    return versions;
}

- (nullable NSArray<NSDictionary *> *)_latestFileRowsWithError:(NSError **)error hasRows:(BOOL *)outHasRows {
    NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
    if (snapshots == nil) {
        return nil;
    }
    if (snapshots.count == 0) {
        if (outHasRows != NULL) {
            *outHasRows = NO;
        }
        return @[];
    }
    if (outHasRows != NULL) {
        *outHasRows = YES;
    }
    unsigned long long seq = LMFPNumber(snapshots.lastObject[@"seq"]);
    NSDictionary *listing = [self _listingForSeq:seq error:error];
    if (listing == nil) {
        return nil;
    }
    return LMFPFileRowsFromListing(listing);
}

#pragma mark Item construction

- (nullable LMFileProviderItem *)_rootItem {
    return LMFPFolderItem(NSFileProviderRootContainerItemIdentifier,
                          NSFileProviderRootContainerItemIdentifier,
                          @"Limnium", nil, @"root");
}

- (LMFileProviderItem *)_itemForTreeNode:(NSDictionary *)node
                              identifier:(NSString *)identifier
                                  parent:(NSString *)parent
                                filename:(NSString *)filename
                                     seq:(unsigned long long)seq
                            snapshotDate:(NSDate *)date {
    BOOL isDirectory = LMFPNodeIsDirectory(node);
    unsigned long long size = LMFPNumber(node[@"size"]);
    NSString *versionTag = [NSString stringWithFormat:@"node:%llu:%016llx:%@",
                            seq, LMFPHash(identifier), isDirectory ? @"d" : @"f"];
    return [[LMFileProviderItem alloc] initWithIdentifier:identifier
                                         parentIdentifier:parent
                                                 filename:filename
                                              isDirectory:isDirectory
                                                     size:size
                                                     date:date
                                               versionTag:versionTag];
}

- (nullable LMFileProviderItem *)_snapshotItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    unsigned long long seq = 0;
    if (parts.count < 2 || !LMFPParseSeq(parts[1], &seq)) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
    if (snapshots == nil) {
        return nil;
    }
    NSDictionary *entry = nil;
    for (NSDictionary *candidate in snapshots) {
        if (LMFPNumber(candidate[@"seq"]) == seq) {
            entry = candidate;
            break;
        }
    }
    if (entry == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
    if (parts.count == 2) {
        return LMFPFolderItem(identifier, kLMIDSnapshots, parts[1], date,
                              [NSString stringWithFormat:@"snap:%llu", seq]);
    }
    NSDictionary *tree = [self _treeForSeq:seq error:error];
    if (tree == nil) {
        return nil;
    }
    NSArray<NSString *> *components = [parts subarrayWithRange:NSMakeRange(2, parts.count - 2)];
    NSDictionary *node = LMFPFindTreeNode(tree, components);
    if (node == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSString *parent = [[parts subarrayWithRange:NSMakeRange(0, parts.count - 1)]
        componentsJoinedByString:@"/"];
    return [self _itemForTreeNode:node
                       identifier:identifier
                           parent:parent
                         filename:components.lastObject
                              seq:seq
                     snapshotDate:date];
}

- (nullable LMFileProviderItem *)_latestItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
    if (snapshots == nil) {
        return nil;
    }
    NSDictionary *entry = snapshots.lastObject;
    if (parts.count == 1) {
        unsigned long long seq = entry != nil ? LMFPNumber(entry[@"seq"]) : 0;
        NSDate *date = entry != nil ? LMFPDateFromMs(entry[@"created_ms"]) : nil;
        return LMFPFolderItem(kLMIDLatest, NSFileProviderRootContainerItemIdentifier, kLMIDLatest,
                              date, [NSString stringWithFormat:@"latest:%llu", seq]);
    }
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    if (entry == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    unsigned long long seq = LMFPNumber(entry[@"seq"]);
    NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
    NSDictionary *tree = [self _treeForSeq:seq error:error];
    if (tree == nil) {
        return nil;
    }
    NSArray<NSString *> *components = [parts subarrayWithRange:NSMakeRange(1, parts.count - 1)];
    NSDictionary *node = LMFPFindTreeNode(tree, components);
    if (node == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSString *parent = [[parts subarrayWithRange:NSMakeRange(0, parts.count - 1)]
        componentsJoinedByString:@"/"];
    return [self _itemForTreeNode:node
                       identifier:identifier
                           parent:parent
                         filename:components.lastObject
                              seq:seq
                     snapshotDate:date];
}

- (nullable LMFileProviderItem *)_versionsItemForParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    if (parts.count < 3 ||
        (![parts[1] isEqualToString:@"d"] && ![parts[1] isEqualToString:@"f"])) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    BOOL isFileKind = [parts[1] isEqualToString:@"f"];
    NSString *path = LMFPBase64URLDecode(parts[2]);
    if (path.length == 0) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    BOOL hasRows = NO;
    NSArray<NSDictionary *> *rows = [self _latestFileRowsWithError:error hasRows:&hasRows];
    if (rows == nil) {
        return nil;
    }
    if (!hasRows) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }

    if (!isFileKind) {
        if (parts.count != 3) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        NSString *prefix = [path stringByAppendingString:@"/"];
        BOOL hasChild = NO;
        for (NSDictionary *row in rows) {
            id rowPath = row[@"path"];
            if ([rowPath isKindOfClass:[NSString class]] && [(NSString *)rowPath hasPrefix:prefix]) {
                hasChild = YES;
                break;
            }
        }
        if (!hasChild) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        NSString *filename = LMFPFilenameFromPath(path);
        return LMFPFolderItem(identifier, LMFPVersionsParentIdentifier(path), filename, nil,
                              [NSString stringWithFormat:@"vd:%016llx", LMFPHash(path)]);
    }

    NSDictionary *row = LMFPFileRowForPath(rows, path);
    if (row == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSString *filename = LMFPFilenameFromPath(path);
    if (parts.count == 3) {
        NSDate *date = LMFPDateFromMs(row[@"last_change_ms"]);
        return LMFPFolderItem(identifier, LMFPVersionsParentIdentifier(path), filename, date,
                              [NSString stringWithFormat:@"vf:%016llx:%llu",
                                  LMFPHash(path), LMFPNumber(row[@"size"])]);
    }
    if (parts.count < 5 || ![parts[3] isEqualToString:@"r"]) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    unsigned long long seq = 0;
    if (!LMFPParseSeq(parts[4], &seq)) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSArray<NSDictionary *> *versions = [self _fileVersionsForPath:path error:error];
    if (versions == nil) {
        return nil;
    }
    NSDictionary *version = nil;
    for (NSDictionary *candidate in versions) {
        if (LMFPNumber(candidate[@"seq"]) == seq) {
            version = candidate;
            break;
        }
    }
    if (version == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSDate *date = LMFPDateFromMs(version[@"at_ms"]);
    if (parts.count == 5) {
        NSString *parent = [[parts subarrayWithRange:NSMakeRange(0, 3)] componentsJoinedByString:@"/"];
        return LMFPFolderItem(identifier, parent,
                              [NSString stringWithFormat:@"snapshot-%llu", seq], date,
                              [NSString stringWithFormat:@"vr:%016llx:%llu:%llu",
                                  LMFPHash(path), seq, LMFPNumber(version[@"size"])]);
    }
    if (parts.count == 6 && [parts[5] isEqualToString:@"c"]) {
        NSString *parent = [[parts subarrayWithRange:NSMakeRange(0, 5)] componentsJoinedByString:@"/"];
        unsigned long long size = LMFPNumber(version[@"size"]);
        return LMFPFileItem(identifier, parent, filename, size, date,
                            [NSString stringWithFormat:@"vc:%016llx:%llu:%llu",
                                LMFPHash(path), seq, size]);
    }
    LMFPAssignError(error, LMFPNoSuchItemError(identifier));
    return nil;
}

- (nullable LMFileProviderItem *)_itemForIdentifier:(NSString *)identifier error:(NSError **)error {
    if (identifier.length == 0) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    if ([identifier isEqualToString:NSFileProviderRootContainerItemIdentifier]) {
        return [self _rootItem];
    }
    if ([identifier isEqualToString:NSFileProviderWorkingSetContainerItemIdentifier] ||
        [identifier isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    if ([identifier isEqualToString:kLMIDSnapshots]) {
        return LMFPFolderItem(kLMIDSnapshots, NSFileProviderRootContainerItemIdentifier,
                              kLMIDSnapshots, nil, @"snapshots");
    }
    if ([identifier isEqualToString:kLMIDLatest]) {
        return [self _latestItemForParts:@[kLMIDLatest] error:error];
    }
    if ([identifier isEqualToString:kLMIDVersions]) {
        NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
        if (snapshots == nil) {
            return nil;
        }
        unsigned long long seq = snapshots.lastObject != nil
            ? LMFPNumber(snapshots.lastObject[@"seq"]) : 0;
        return LMFPFolderItem(kLMIDVersions, NSFileProviderRootContainerItemIdentifier,
                              kLMIDVersions, nil,
                              [NSString stringWithFormat:@"versions:%llu", seq]);
    }
    NSArray<NSString *> *parts = [identifier componentsSeparatedByString:@"/"];
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDSnapshots]) {
        return [self _snapshotItemForParts:parts error:error];
    }
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDLatest]) {
        return [self _latestItemForParts:parts error:error];
    }
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDVersions]) {
        return [self _versionsItemForParts:parts error:error];
    }
    LMFPAssignError(error, LMFPNoSuchItemError(identifier));
    return nil;
}

#pragma mark Enumeration

- (nullable NSArray<LMFileProviderItem *> *)_itemsInContainer:(NSString *)identifier error:(NSError **)error {
    if ([identifier isEqualToString:NSFileProviderRootContainerItemIdentifier]) {
        return @[
            LMFPFolderItem(kLMIDSnapshots, identifier, kLMIDSnapshots, nil, @"root-snapshots"),
            LMFPFolderItem(kLMIDLatest, identifier, kLMIDLatest, nil, @"root-latest"),
            LMFPFolderItem(kLMIDVersions, identifier, kLMIDVersions, nil, @"root-versions"),
        ];
    }
    if ([identifier isEqualToString:NSFileProviderWorkingSetContainerItemIdentifier]) {
        // Read-only browsing does not feed a local content index (#161).
        return @[];
    }
    if ([identifier isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        LMFPAssignError(error, [NSError errorWithDomain:NSCocoaErrorDomain
                                                   code:NSFeatureUnsupportedError
                                               userInfo:@{
            NSLocalizedDescriptionKey: @"Limnium is a read-only view; the trash container is not supported."
        }]);
        return nil;
    }
    if ([identifier isEqualToString:kLMIDSnapshots]) {
        NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
        if (snapshots == nil) {
            return nil;
        }
        NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
        for (NSDictionary *entry in snapshots) {
            unsigned long long seq = LMFPNumber(entry[@"seq"]);
            NSString *seqText = [NSString stringWithFormat:@"%llu", seq];
            NSString *childIdentifier = [NSString stringWithFormat:@"%@/%@", kLMIDSnapshots, seqText];
            NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
            [items addObject:LMFPFolderItem(childIdentifier, kLMIDSnapshots, seqText, date,
                                            [NSString stringWithFormat:@"snap:%llu", seq])];
        }
        return items;
    }
    if ([identifier isEqualToString:kLMIDLatest]) {
        NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
        if (snapshots == nil) {
            return nil;
        }
        NSDictionary *entry = snapshots.lastObject;
        if (entry == nil) {
            return @[];
        }
        unsigned long long seq = LMFPNumber(entry[@"seq"]);
        NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
        NSDictionary *tree = [self _treeForSeq:seq error:error];
        if (tree == nil) {
            return nil;
        }
        NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
        for (NSDictionary *child in LMFPNodeChildren(tree)) {
            NSString *label = LMFPNodeLabel(child);
            if (label.length == 0) {
                continue;
            }
            NSString *childIdentifier = [NSString stringWithFormat:@"%@/%@", kLMIDLatest, label];
            [items addObject:[self _itemForTreeNode:child
                                         identifier:childIdentifier
                                             parent:kLMIDLatest
                                           filename:label
                                                seq:seq
                                       snapshotDate:date]];
        }
        return items;
    }
    if ([identifier isEqualToString:kLMIDVersions]) {
        BOOL hasRows = NO;
        NSArray<NSDictionary *> *rows = [self _latestFileRowsWithError:error hasRows:&hasRows];
        if (rows == nil) {
            return nil;
        }
        if (!hasRows) {
            return @[];
        }
        NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
        NSDictionary<NSString *, NSNumber *> *children = LMFPImmediateChildrenOfPrefix(rows, @"");
        for (NSString *component in LMFPImmediateChildKeys(children)) {
            BOOL isFile = [children[component] boolValue];
            NSString *childIdentifier = isFile
                ? LMFPVersionsFileNodeIdentifier(component)
                : LMFPVersionsDirNodeIdentifier(component);
            [items addObject:LMFPFolderItem(childIdentifier, kLMIDVersions, component, nil,
                                            [NSString stringWithFormat:@"vers:%@:%@",
                                                isFile ? @"f" : @"d",
                                                LMFPBase64URLEncode(component)])];
        }
        return items;
    }

    NSArray<NSString *> *parts = [identifier componentsSeparatedByString:@"/"];
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDSnapshots]) {
        return [self _enumerateSnapshotContainerWithParts:parts error:error];
    }
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDLatest]) {
        return [self _enumerateLatestContainerWithParts:parts error:error];
    }
    if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDVersions]) {
        return [self _enumerateVersionsContainerWithParts:parts error:error];
    }
    LMFPAssignError(error, LMFPNoSuchItemError(identifier));
    return nil;
}

- (nullable NSArray<LMFileProviderItem *> *)_enumerateSnapshotContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    unsigned long long seq = 0;
    if (!LMFPParseSeq(parts[1], &seq)) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
    if (snapshots == nil) {
        return nil;
    }
    NSDictionary *entry = nil;
    for (NSDictionary *candidate in snapshots) {
        if (LMFPNumber(candidate[@"seq"]) == seq) {
            entry = candidate;
            break;
        }
    }
    if (entry == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
    NSDictionary *tree = [self _treeForSeq:seq error:error];
    if (tree == nil) {
        return nil;
    }
    NSDictionary *node = tree;
    if (parts.count > 2) {
        NSArray<NSString *> *components = [parts subarrayWithRange:NSMakeRange(2, parts.count - 2)];
        node = LMFPFindTreeNode(tree, components);
        if (node == nil) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        if (!LMFPNodeIsDirectory(node)) {
            return @[];
        }
    }
    NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
    for (NSDictionary *child in LMFPNodeChildren(node)) {
        NSString *label = LMFPNodeLabel(child);
        if (label.length == 0) {
            continue;
        }
        NSString *childIdentifier = [NSString stringWithFormat:@"%@/%@", identifier, label];
        [items addObject:[self _itemForTreeNode:child
                                     identifier:childIdentifier
                                         parent:identifier
                                       filename:label
                                            seq:seq
                                   snapshotDate:date]];
    }
    return items;
}

- (nullable NSArray<LMFileProviderItem *> *)_enumerateLatestContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
    if (snapshots == nil) {
        return nil;
    }
    NSDictionary *entry = snapshots.lastObject;
    if (entry == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    unsigned long long seq = LMFPNumber(entry[@"seq"]);
    NSDate *date = LMFPDateFromMs(entry[@"created_ms"]);
    NSDictionary *tree = [self _treeForSeq:seq error:error];
    if (tree == nil) {
        return nil;
    }
    NSArray<NSString *> *components = [parts subarrayWithRange:NSMakeRange(1, parts.count - 1)];
    NSDictionary *node = LMFPFindTreeNode(tree, components);
    if (node == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    if (!LMFPNodeIsDirectory(node)) {
        return @[];
    }
    NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
    for (NSDictionary *child in LMFPNodeChildren(node)) {
        NSString *label = LMFPNodeLabel(child);
        if (label.length == 0) {
            continue;
        }
        NSString *childIdentifier = [NSString stringWithFormat:@"%@/%@", identifier, label];
        [items addObject:[self _itemForTreeNode:child
                                     identifier:childIdentifier
                                         parent:identifier
                                       filename:label
                                            seq:seq
                                   snapshotDate:date]];
    }
    return items;
}

- (nullable NSArray<LMFileProviderItem *> *)_enumerateVersionsContainerWithParts:(NSArray<NSString *> *)parts error:(NSError **)error {
    NSString *identifier = [parts componentsJoinedByString:@"/"];
    if (parts.count < 3 ||
        (![parts[1] isEqualToString:@"d"] && ![parts[1] isEqualToString:@"f"])) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    BOOL isFileKind = [parts[1] isEqualToString:@"f"];
    NSString *path = LMFPBase64URLDecode(parts[2]);
    if (path.length == 0) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    BOOL hasRows = NO;
    NSArray<NSDictionary *> *rows = [self _latestFileRowsWithError:error hasRows:&hasRows];
    if (rows == nil) {
        return nil;
    }
    if (!hasRows) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }

    if (!isFileKind) {
        if (parts.count != 3) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        NSDictionary<NSString *, NSNumber *> *children = LMFPImmediateChildrenOfPrefix(rows, path);
        if (children.count == 0) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
        for (NSString *component in LMFPImmediateChildKeys(children)) {
            BOOL childIsFile = [children[component] boolValue];
            NSString *childPath = [path stringByAppendingPathComponent:component];
            NSString *childIdentifier = childIsFile
                ? LMFPVersionsFileNodeIdentifier(childPath)
                : LMFPVersionsDirNodeIdentifier(childPath);
            [items addObject:LMFPFolderItem(childIdentifier, identifier, component, nil,
                                            [NSString stringWithFormat:@"vd:%@:%@",
                                                childIsFile ? @"f" : @"d",
                                                LMFPBase64URLEncode(childPath)])];
        }
        return items;
    }

    NSDictionary *row = LMFPFileRowForPath(rows, path);
    if (row == nil) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSString *filename = LMFPFilenameFromPath(path);
    if (parts.count == 3) {
        NSArray<NSDictionary *> *versions = [self _fileVersionsForPath:path error:error];
        if (versions == nil) {
            return nil;
        }
        NSMutableArray<LMFileProviderItem *> *items = [NSMutableArray array];
        for (NSDictionary *version in versions) {
            unsigned long long seq = LMFPNumber(version[@"seq"]);
            NSString *childIdentifier = [NSString stringWithFormat:@"%@/r/%llu", identifier, seq];
            NSDate *date = LMFPDateFromMs(version[@"at_ms"]);
            [items addObject:LMFPFolderItem(childIdentifier, identifier,
                                            [NSString stringWithFormat:@"snapshot-%llu", seq], date,
                                            [NSString stringWithFormat:@"vr:%016llx:%llu",
                                                LMFPHash(path), seq])];
        }
        return items;
    }
    if (parts.count == 5 && [parts[3] isEqualToString:@"r"]) {
        unsigned long long seq = 0;
        if (!LMFPParseSeq(parts[4], &seq)) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        NSArray<NSDictionary *> *versions = [self _fileVersionsForPath:path error:error];
        if (versions == nil) {
            return nil;
        }
        NSDictionary *version = nil;
        for (NSDictionary *candidate in versions) {
            if (LMFPNumber(candidate[@"seq"]) == seq) {
                version = candidate;
                break;
            }
        }
        if (version == nil) {
            LMFPAssignError(error, LMFPNoSuchItemError(identifier));
            return nil;
        }
        unsigned long long size = LMFPNumber(version[@"size"]);
        NSDate *date = LMFPDateFromMs(version[@"at_ms"]);
        NSString *childIdentifier = [NSString stringWithFormat:@"%@/c", identifier];
        LMFileProviderItem *item = LMFPFileItem(childIdentifier, identifier, filename, size, date,
                                                [NSString stringWithFormat:@"vc:%016llx:%llu:%llu",
                                                    LMFPHash(path), seq, size]);
        return @[item];
    }
    if (parts.count == 6 && [parts[3] isEqualToString:@"r"] && [parts[5] isEqualToString:@"c"]) {
        // A file container (enumerated for live document updates) has no
        // child items.
        return @[];
    }
    LMFPAssignError(error, LMFPNoSuchItemError(identifier));
    return nil;
}

#pragma mark Contents

- (nullable NSData *)_contentsDataForIdentifier:(NSString *)identifier
                                           item:(LMFileProviderItem **)outItem
                                          error:(NSError **)error {
    LMFileProviderItem *item = [self _itemForIdentifier:identifier error:error];
    if (item == nil) {
        return nil;
    }
    if (item.isDirectory) {
        LMFPAssignError(error, [NSError errorWithDomain:NSCocoaErrorDomain
                                                   code:NSFeatureUnsupportedError
                                               userInfo:@{
            NSLocalizedDescriptionKey: @"Directories are enumerated by the File Provider extension, not fetched as file contents."
        }]);
        return nil;
    }
    NSArray<NSString *> *parts = [identifier componentsSeparatedByString:@"/"];
    NSString *path = nil;
    unsigned long long seq = 0;
    BOOL resolved = NO;
    if (parts.count >= 3 && [parts[0] isEqualToString:kLMIDSnapshots]) {
        if (LMFPParseSeq(parts[1], &seq)) {
            path = [[parts subarrayWithRange:NSMakeRange(2, parts.count - 2)]
                componentsJoinedByString:@"/"];
            resolved = path.length > 0;
        }
    } else if (parts.count >= 2 && [parts[0] isEqualToString:kLMIDLatest]) {
        NSArray<NSDictionary *> *snapshots = [self _snapshotsWithError:error];
        if (snapshots == nil) {
            return nil;
        }
        NSDictionary *entry = snapshots.lastObject;
        if (entry != nil) {
            seq = LMFPNumber(entry[@"seq"]);
            path = [[parts subarrayWithRange:NSMakeRange(1, parts.count - 1)]
                componentsJoinedByString:@"/"];
            resolved = path.length > 0;
        }
    } else if (parts.count == 6 &&
               [parts[0] isEqualToString:kLMIDVersions] &&
               [parts[1] isEqualToString:@"f"] &&
               [parts[3] isEqualToString:@"r"] &&
               [parts[5] isEqualToString:@"c"]) {
        path = LMFPBase64URLDecode(parts[2]);
        resolved = path.length > 0 && LMFPParseSeq(parts[4], &seq);
    }
    if (!resolved) {
        LMFPAssignError(error, LMFPNoSuchItemError(identifier));
        return nil;
    }
    NSError *ipcError = nil;
    id result = LMFPIPCRequest(@{@"cmd": @"cat", @"seq": @(seq), @"path": path}, &ipcError);
    if (result == nil) {
        LMFPAssignError(error, LMFPWrapIPCError(ipcError));
        return nil;
    }
    if (![result isKindOfClass:[NSDictionary class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd cat reply is not an object"));
        return nil;
    }
    id encoded = ((NSDictionary *)result)[@"data_b64"];
    if (![encoded isKindOfClass:[NSString class]]) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd cat reply is missing data_b64"));
        return nil;
    }
    NSData *data = nil;
    if ([(NSString *)encoded length] == 0) {
        data = [NSData data];
    } else {
        data = [[NSData alloc] initWithBase64EncodedString:(NSString *)encoded options:0];
    }
    if (data == nil) {
        LMFPAssignError(error, LMFPProtocolError(@"limniumd cat reply contains invalid base64"));
        return nil;
    }
    if (outItem != NULL) {
        *outItem = item;
    }
    return data;
}

#pragma mark NSFileProviderEnumerating

- (nullable id<NSFileProviderEnumerator>)enumeratorForContainerItemIdentifier:(NSFileProviderItemIdentifier)containerItemIdentifier
                                                                      request:(NSFileProviderRequest *)request
                                                                        error:(NSError **)error {
    (void)request;
    if ([containerItemIdentifier isEqualToString:NSFileProviderTrashContainerItemIdentifier]) {
        LMFPAssignError(error, [NSError errorWithDomain:NSCocoaErrorDomain
                                                   code:NSFeatureUnsupportedError
                                               userInfo:@{
            NSLocalizedDescriptionKey: @"Limnium is a read-only view; the trash container is not supported."
        }]);
        return nil;
    }
    if ([containerItemIdentifier isEqualToString:NSFileProviderWorkingSetContainerItemIdentifier]) {
        return [[LMFileProviderEnumerator alloc] initWithExtension:self
                                                containerIdentifier:containerItemIdentifier];
    }
    NSError *validationError = nil;
    LMFileProviderItem *item = [self _itemForIdentifier:containerItemIdentifier error:&validationError];
    if (item == nil) {
        LMFPAssignError(error, validationError ?: LMFPNoSuchItemError(containerItemIdentifier));
        return nil;
    }
    return [[LMFileProviderEnumerator alloc] initWithExtension:self
                                            containerIdentifier:containerItemIdentifier];
}

#pragma mark NSFileProviderReplicatedExtension

- (NSProgress *)itemForIdentifier:(NSFileProviderItemIdentifier)identifier
                          request:(NSFileProviderRequest *)request
                completionHandler:(void (^)(NSFileProviderItem _Nullable item, NSError * _Nullable error))completionHandler {
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    dispatch_async(_workQueue, ^{
        NSError *error = nil;
        LMFileProviderItem *item = [self _itemForIdentifier:identifier error:&error];
        progress.completedUnitCount = 1;
        if (item != nil) {
            completionHandler(item, nil);
        } else {
            completionHandler(nil, error ?: LMFPNoSuchItemError(identifier));
        }
    });
    return progress;
}

- (NSProgress *)fetchContentsForItemWithIdentifier:(NSFileProviderItemIdentifier)itemIdentifier
                                           version:(nullable NSFileProviderItemVersion *)requestedVersion
                                           request:(NSFileProviderRequest *)request
                                 completionHandler:(void (^)(NSURL * _Nullable fileContents, NSFileProviderItem _Nullable item, NSError * _Nullable error))completionHandler {
    (void)requestedVersion;
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    dispatch_async(_workQueue, ^{
        NSError *error = nil;
        LMFileProviderItem *item = nil;
        NSData *data = [self _contentsDataForIdentifier:itemIdentifier item:&item error:&error];
        if (data == nil) {
            completionHandler(nil, nil, error ?: LMFPNoSuchItemError(itemIdentifier));
            return;
        }
        NSFileProviderManager *manager = _domain != nil
            ? [NSFileProviderManager managerForDomain:_domain] : nil;
        NSURL *directory = nil;
        if (manager != nil) {
            NSError *tempError = nil;
            directory = [manager temporaryDirectoryURLWithError:&tempError];
        }
        if (directory == nil) {
            directory = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
        }
        NSString *filename = [NSString stringWithFormat:@"limnium-fp-%@", NSUUID.UUID.UUIDString];
        NSURL *fileURL = [directory URLByAppendingPathComponent:filename isDirectory:NO];
        NSError *writeError = nil;
        if (![data writeToURL:fileURL options:NSDataWritingAtomic error:&writeError]) {
            completionHandler(nil, nil, writeError ?: [NSError errorWithDomain:NSCocoaErrorDomain
                                                                          code:NSFileWriteUnknownError
                                                                      userInfo:@{
                NSLocalizedDescriptionKey: @"Cannot write the fetched snapshot content to a temporary file."
            }]);
            return;
        }
        progress.completedUnitCount = 1;
        completionHandler(fileURL, item, nil);
    });
    return progress;
}

- (NSProgress *)createItemBasedOnTemplate:(NSFileProviderItem)itemTemplate
                                   fields:(NSFileProviderItemFields)fields
                                 contents:(nullable NSURL *)url
                                  options:(NSFileProviderCreateItemOptions)options
                                  request:(NSFileProviderRequest *)request
                        completionHandler:(void (^)(NSFileProviderItem _Nullable createdItem,
                                                    NSFileProviderItemFields stillPendingFields,
                                                    BOOL shouldFetchContent,
                                                    NSError * _Nullable error))completionHandler {
    (void)itemTemplate;
    (void)fields;
    (void)url;
    (void)options;
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    dispatch_async(_workQueue, ^{
        progress.completedUnitCount = 1;
        completionHandler(nil, 0, NO, LMFPReadOnlyError());
    });
    return progress;
}

- (NSProgress *)modifyItem:(NSFileProviderItem)item
               baseVersion:(NSFileProviderItemVersion *)version
             changedFields:(NSFileProviderItemFields)changedFields
                  contents:(nullable NSURL *)newContents
                   options:(NSFileProviderModifyItemOptions)options
                   request:(NSFileProviderRequest *)request
         completionHandler:(void (^)(NSFileProviderItem _Nullable item,
                                     NSFileProviderItemFields stillPendingFields,
                                     BOOL shouldFetchContent,
                                     NSError * _Nullable error))completionHandler {
    (void)item;
    (void)version;
    (void)changedFields;
    (void)newContents;
    (void)options;
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    dispatch_async(_workQueue, ^{
        progress.completedUnitCount = 1;
        completionHandler(nil, 0, NO, LMFPReadOnlyError());
    });
    return progress;
}

- (NSProgress *)deleteItemWithIdentifier:(NSFileProviderItemIdentifier)identifier
                             baseVersion:(NSFileProviderItemVersion *)version
                                 options:(NSFileProviderDeleteItemOptions)options
                                 request:(NSFileProviderRequest *)request
                       completionHandler:(void (^)(NSError * _Nullable error))completionHandler {
    (void)identifier;
    (void)version;
    (void)options;
    (void)request;
    NSProgress *progress = [NSProgress progressWithTotalUnitCount:1];
    dispatch_async(_workQueue, ^{
        progress.completedUnitCount = 1;
        completionHandler(LMFPReadOnlyError());
    });
    return progress;
}

@end

#pragma mark - Enumerator

@implementation LMFileProviderEnumerator {
    LimniumFileProviderExtension *_extension;
    NSFileProviderItemIdentifier _containerIdentifier;
}

- (instancetype)initWithExtension:(LimniumFileProviderExtension *)extension
              containerIdentifier:(NSFileProviderItemIdentifier)containerIdentifier {
    self = [super init];
    if (self != nil) {
        _extension = extension;
        _containerIdentifier = [containerIdentifier copy];
    }
    return self;
}

- (void)invalidate {
    // Nothing cached in the enumerator; each enumeration reads the daemon.
}

- (void)enumerateItemsForObserver:(id<NSFileProviderEnumerationObserver>)observer
                   startingAtPage:(NSFileProviderPage)page {
    (void)page;
    NSError *error = nil;
    NSArray<LMFileProviderItem *> *items = [_extension _itemsInContainer:_containerIdentifier error:&error];
    if (items == nil) {
        [observer finishEnumeratingWithError:error ?: LMFPNoSuchItemError(_containerIdentifier)];
        return;
    }
    if (items.count > 0) {
        [observer didEnumerateItems:items];
    }
    [observer finishEnumeratingUpToPage:nil];
}

- (NSFileProviderSyncAnchor)_currentSyncAnchor {
    return [@"limnium-readonly-v1" dataUsingEncoding:NSUTF8StringEncoding];
}

- (void)enumerateChangesForObserver:(id<NSFileProviderChangeObserver>)observer
                     fromSyncAnchor:(NSFileProviderSyncAnchor)syncAnchor {
    (void)syncAnchor;
    [observer finishEnumeratingChangesUpToSyncAnchor:[self _currentSyncAnchor] moreComing:NO];
}

- (void)currentSyncAnchorWithCompletionHandler:(void (^)(NSFileProviderSyncAnchor _Nullable anchor))completionHandler {
    completionHandler([self _currentSyncAnchor]);
}

@end
