//
// LimniumFileProviderItem.h — NSFileProviderItem value object for the
// read-only Limnium Finder File Provider extension (#161).
//

#import <FileProvider/FileProvider.h>

NS_ASSUME_NONNULL_BEGIN

@interface LMFileProviderItem : NSObject <NSFileProviderItem>

@property (nonatomic, readonly) BOOL isDirectory;

- (instancetype)initWithIdentifier:(NSFileProviderItemIdentifier)identifier
                  parentIdentifier:(NSFileProviderItemIdentifier)parent
                          filename:(NSString *)filename
                       isDirectory:(BOOL)isDirectory
                              size:(unsigned long long)size
                              date:(nullable NSDate *)date
                        versionTag:(NSString *)versionTag NS_DESIGNATED_INITIALIZER;

- (instancetype)init NS_UNAVAILABLE;

@end

NS_ASSUME_NONNULL_END
