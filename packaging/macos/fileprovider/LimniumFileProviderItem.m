//
// LimniumFileProviderItem.m — NSFileProviderItem value object for the
// read-only Limnium Finder File Provider extension (#161).
//
// Every item exposes only read capability: no writing, renaming, trashing,
// deleting, reparenting, or sync exclusion. The view is a read-only mirror
// of vault snapshots.
//

#import "LimniumFileProviderItem.h"

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@implementation LMFileProviderItem {
    NSFileProviderItemIdentifier _itemIdentifier;
    NSFileProviderItemIdentifier _parentItemIdentifier;
    NSString *_filename;
    BOOL _isDirectory;
    unsigned long long _size;
    NSDate *_date;
    NSFileProviderItemVersion *_itemVersion;
}

- (instancetype)initWithIdentifier:(NSFileProviderItemIdentifier)identifier
                  parentIdentifier:(NSFileProviderItemIdentifier)parent
                          filename:(NSString *)filename
                       isDirectory:(BOOL)isDirectory
                              size:(unsigned long long)size
                              date:(nullable NSDate *)date
                        versionTag:(NSString *)versionTag {
    self = [super init];
    if (self == nil) {
        return nil;
    }
    _itemIdentifier = [identifier copy];
    _parentItemIdentifier = [parent copy];
    _filename = [filename copy];
    _isDirectory = isDirectory;
    _size = size;
    _date = [date copy];

    // Item version components are limited to 128 bytes; our version tags are
    // short human-readable strings (snapshot seq/path/size or revision id).
    NSData *contentVersion = [versionTag dataUsingEncoding:NSUTF8StringEncoding];
    if (contentVersion == nil) {
        contentVersion = [@"limnium-fp-1" dataUsingEncoding:NSUTF8StringEncoding];
    }
    if (contentVersion.length > 128) {
        contentVersion = [contentVersion subdataWithRange:NSMakeRange(0, 128)];
    }
    NSData *metadataVersion = [@"limnium-fp-1" dataUsingEncoding:NSUTF8StringEncoding];
    _itemVersion = [[NSFileProviderItemVersion alloc] initWithContentVersion:contentVersion
                                                             metadataVersion:metadataVersion];
    return self;
}

- (NSFileProviderItemIdentifier)itemIdentifier {
    return _itemIdentifier;
}

- (NSFileProviderItemIdentifier)parentItemIdentifier {
    return _parentItemIdentifier;
}

- (NSString *)filename {
    return _filename;
}

- (BOOL)isDirectory {
    return _isDirectory;
}

- (UTType *)contentType {
    if (_isDirectory) {
        return UTTypeFolder;
    }
    NSString *extension = _filename.pathExtension;
    if (extension.length > 0) {
        UTType *type = [UTType typeWithFilenameExtension:extension];
        if (type != nil) {
            return type;
        }
    }
    return UTTypeData;
}

- (NSFileProviderItemCapabilities)capabilities {
    return NSFileProviderItemCapabilitiesAllowsReading;
}

- (NSFileProviderFileSystemFlags)fileSystemFlags {
    return NSFileProviderFileSystemUserReadable;
}

- (nullable NSNumber *)documentSize {
    return _isDirectory ? nil : @(_size);
}

- (nullable NSDate *)creationDate {
    return _date;
}

- (nullable NSDate *)contentModificationDate {
    return _date;
}

- (NSFileProviderItemVersion *)itemVersion {
    return _itemVersion;
}

- (BOOL)isUploaded {
    return YES;
}

- (BOOL)isUploading {
    return NO;
}

- (BOOL)isDownloaded {
    return YES;
}

- (BOOL)isDownloading {
    return NO;
}

- (BOOL)isTrashed {
    return NO;
}

@end
