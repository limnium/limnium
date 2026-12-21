//
// LimniumFileProviderExtension.h — principal class of the Limnium Finder
// File Provider extension (#161).
//
// A read-only NSFileProviderReplicatedExtension exposing the vault as three
// top-level containers:
//   snapshots/<seq>/  every snapshot's root tree
//   latest/           the newest snapshot's tree
//   versions/         per-path revision history for files in the latest snapshot
//
// All reads go through local limniumd IPC; mutations are refused with
// NSFileReadOnlyError.
//

#import <FileProvider/FileProvider.h>

NS_ASSUME_NONNULL_BEGIN

@interface LimniumFileProviderExtension : NSObject <NSFileProviderReplicatedExtension>
@end

NS_ASSUME_NONNULL_END
