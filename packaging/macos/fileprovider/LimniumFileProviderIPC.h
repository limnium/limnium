//
// LimniumFileProviderIPC.h — vault path resolution and JSON-line daemon IPC
// for the Limnium Finder File Provider extension (#161).
//
// The extension is a separate, read-only process. It never opens the vault
// directly: every read goes through the local limniumd Unix-socket IPC
// (limnium-cli/src/ipc.rs) using the same JSON-lines protocol as the CLI
// and the GPUI app.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const LMFPIPCErrorDomain;

typedef NS_ENUM(NSInteger, LMFPIPCErrorCode) {
    LMFPIPCErrorUnreachable = 1,
    LMFPIPCErrorProtocol = 2,
    LMFPIPCErrorDaemon = 3,
    LMFPIPCErrorTimeout = 4,
};

/// Resolve the Limnium vault directory:
///   1. `$LIMNIUM_VAULT` when non-empty;
///   2. the persisted app preference `vault_path` in `$LIMNIUM_APP_PREFS`
///      or `~/.limnium/app-settings.json`;
///   3. `~/.limnium/vault`.
FOUNDATION_EXPORT NSString *LMFPVaultPath(void);

/// Send one JSON-line request to the local limniumd daemon over
/// `<vault>/limniumd.sock` and return the reply's `result` value.
/// Returns nil and sets `error` on transport, protocol, or daemon failure.
FOUNDATION_EXPORT id _Nullable LMFPIPCRequest(NSDictionary<NSString *, id> *request,
                                              NSError * _Nullable * _Nullable error);

/// URL-safe, unpadded base64 used to encode snapshot-relative paths inside
/// File Provider item identifiers (so arbitrary filenames never collide
/// with the identifier delimiters).
FOUNDATION_EXPORT NSString *LMFPBase64URLEncode(NSString *text);
FOUNDATION_EXPORT NSString * _Nullable LMFPBase64URLDecode(NSString *encoded);

NS_ASSUME_NONNULL_END
