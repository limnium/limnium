//
// LimniumFileProviderDomain.h — app-side NSFileProviderDomain registration
// shim for the embedded Limnium Finder File Provider extension (#161).
// Compiled by scripts/package-macos-app.sh into
// Contents/Frameworks/LimniumFileProviderDomain.dylib and loaded at runtime
// by limnium-app/src/file_provider_domain.rs via dlopen().
//
// The shim is a thin C ABI over NSFileProviderManager:
//   limnium_fp_domain_add     registers (idempotently) a replicated domain
//   limnium_fp_domain_remove  unregisters the domain (no-op when absent)
//   limnium_fp_domain_status  reports whether the domain is registered
//
// Threading: FileProvider manager calls are fine from any thread, and the
// completion handlers may run on any queue. Each call blocks the calling
// thread on a dispatch semaphore with a bounded timeout (5 seconds) and
// never requires main-thread marshalling. Callers must not invoke these
// from the main thread when an interactive timeout would be disruptive.
//
// Return convention:
//   limnium_fp_domain_status:  1 registered, 0 not registered, negative error
//   limnium_fp_domain_add:     0 success (or already registered), negative error
//   limnium_fp_domain_remove:  0 success (or already absent), negative error
//   negative codes: LIMNIUM_FP_DOMAIN_ERR_INVALID  (-1) null/empty/invalid arg
//                   LIMNIUM_FP_DOMAIN_ERR_TIMEOUT  (-2) completion timed out
//                   LIMNIUM_FP_DOMAIN_ERR_API      (-3) FileProvider NSError
// `errbuf` (when non-null and errlen > 0) is always NUL-terminated and holds
// a human-readable message on negative returns (empty on success).
//

#ifndef LIMNIUM_FILE_PROVIDER_DOMAIN_H
#define LIMNIUM_FILE_PROVIDER_DOMAIN_H

#include <stddef.h>

#define LIMNIUM_FILE_PROVIDER_DOMAIN_ID "com.limnium.Limnium.FileProvider"
#define LIMNIUM_FILE_PROVIDER_DOMAIN_DISPLAY_NAME "Limnium Snapshots"

#define LIMNIUM_FP_DOMAIN_OK 0
#define LIMNIUM_FP_DOMAIN_REGISTERED 1
#define LIMNIUM_FP_DOMAIN_ERR_INVALID (-1)
#define LIMNIUM_FP_DOMAIN_ERR_TIMEOUT (-2)
#define LIMNIUM_FP_DOMAIN_ERR_API (-3)

#ifdef __cplusplus
extern "C" {
#endif

/// ABI version of this shim (1).
int limnium_fp_domain_abi_version(void);

/// Register a replicated File Provider domain. Idempotent: if a domain
/// with `domain_id` already exists, returns 0 without re-adding it.
int limnium_fp_domain_add(const char *domain_id,
                          const char *display_name,
                          char *errbuf,
                          size_t errlen);

/// Remove the File Provider domain `domain_id`. Returns 0 when the domain
/// was removed or was already absent.
int limnium_fp_domain_remove(const char *domain_id,
                             char *errbuf,
                             size_t errlen);

/// Report whether `domain_id` is registered: 1 registered, 0 not
/// registered, negative on error.
int limnium_fp_domain_status(const char *domain_id,
                             char *errbuf,
                             size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* LIMNIUM_FILE_PROVIDER_DOMAIN_H */
