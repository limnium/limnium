//
// LimniumSpotlightImportExtension.h — principal class of the Limnium
// Spotlight import extension (CSImportExtension, macOS 12+).
//
// Metadata-only Spotlight importer for Limnium snapshot manifests
// (`<vault>/snapshots/<manifest>.lim`). It reads the vault's catalog.json
// (and, when the local daemon is reachable, the snapshot's flat path
// listing over the `restore-listing` IPC) and never opens slab files or
// reads file payload bytes.
//

#import <CoreSpotlight/CoreSpotlight.h>

NS_ASSUME_NONNULL_BEGIN

@interface LimniumSpotlightImportExtension : CSImportExtension
@end

NS_ASSUME_NONNULL_END
