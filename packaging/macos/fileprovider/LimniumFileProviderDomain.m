//
// LimniumFileProviderDomain.m — app-side NSFileProviderDomain registration
// shim for the embedded Limnium Finder File Provider extension (#161).
// Compiled by scripts/package-macos-app.sh into
// Contents/Frameworks/LimniumFileProviderDomain.dylib and loaded at runtime
// by limnium-app/src/file_provider_domain.rs via dlopen().
//
// The shim only registers/unregisters the domain and queries its status
// through NSFileProviderManager. It never touches the vault or the daemon.
// Completion handlers run on an arbitrary queue; each call waits on a
// dispatch semaphore with a bounded timeout so it never hangs.
//

#import "LimniumFileProviderDomain.h"

#import <FileProvider/FileProvider.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSString * const LMFPErrorDomain = @"org.limnium.fileprovider.domain";

enum { kLMFPTimeoutSeconds = 5 };

typedef NS_ENUM(NSInteger, LMFPErrorCode) {
    LMFPErrorInvalidArgument = 1,
    LMFPErrorTimeout = 2,
    LMFPErrorApi = 3,
};

typedef void (^LMFPErrorCompletionHandler)(NSError * _Nullable error);

static void LMFPResetErrorBuffer(char *errbuf, size_t errlen) {
    if (errbuf != NULL && errlen > 0) {
        errbuf[0] = '\0';
    }
}

static void LMFPWriteError(char *errbuf, size_t errlen, NSString *message) {
    if (errbuf == NULL || errlen == 0) {
        return;
    }
    const char *utf8 = message.UTF8String;
    if (utf8 == NULL) {
        utf8 = "";
    }
    size_t length = strlen(utf8);
    if (length >= errlen) {
        length = errlen - 1;
    }
    memcpy(errbuf, utf8, length);
    errbuf[length] = '\0';
}

static NSError *LMFPMakeError(LMFPErrorCode code, NSString *message) {
    return [NSError errorWithDomain:LMFPErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSString *LMFPErrorMessage(NSString *context, NSError *error) {
    NSString *detail = error.localizedDescription;
    if (detail.length == 0) {
        detail = [NSString stringWithFormat:@"FileProvider error %ld", (long)error.code];
    }
    return [NSString stringWithFormat:@"%@: %@", context, detail];
}

static int LMFPCodeForError(NSError *error) {
    if ([error.domain isEqualToString:LMFPErrorDomain] && error.code == LMFPErrorTimeout) {
        return LIMNIUM_FP_DOMAIN_ERR_TIMEOUT;
    }
    return LIMNIUM_FP_DOMAIN_ERR_API;
}

// Returns a valid identifier string, or nil after writing an error to
// `errbuf`. `errbuf` must already be reset by the caller.
static NSString * _Nullable LMFPValidateIdentifier(const char *domain_id,
                                                   char *errbuf,
                                                   size_t errlen) {
    if (domain_id == NULL) {
        LMFPWriteError(errbuf, errlen, @"File Provider domain identifier is null");
        return nil;
    }
    if (domain_id[0] == '\0') {
        LMFPWriteError(errbuf, errlen, @"File Provider domain identifier is empty");
        return nil;
    }
    NSString *identifier = [NSString stringWithUTF8String:domain_id];
    if (identifier == nil || identifier.length == 0) {
        LMFPWriteError(errbuf, errlen,
            @"File Provider domain identifier is not valid UTF-8");
        return nil;
    }
    return identifier;
}

static NSString * _Nullable LMFPValidateDisplayName(const char *display_name,
                                                    char *errbuf,
                                                    size_t errlen) {
    if (display_name == NULL) {
        LMFPWriteError(errbuf, errlen, @"File Provider display name is null");
        return nil;
    }
    if (display_name[0] == '\0') {
        LMFPWriteError(errbuf, errlen, @"File Provider display name is empty");
        return nil;
    }
    NSString *name = [NSString stringWithUTF8String:display_name];
    if (name == nil || name.length == 0) {
        LMFPWriteError(errbuf, errlen,
            @"File Provider display name is not valid UTF-8");
        return nil;
    }
    return name;
}

// Run a FileProvider manager call that reports completion through
// `completionHandler` and block the calling thread (up to the timeout) for
// its NSError. Returns nil on success, or the error (with a synthesized
// LMFPErrorTimeout error when the wait times out).
static NSError * _Nullable LMFPWaitForCompletion(
    NSString *timeoutMessage,
    void (^start)(LMFPErrorCompletionHandler completion)) {
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSError *operationError = nil;
    start(^(NSError * _Nullable error) {
        operationError = error;
        dispatch_semaphore_signal(semaphore);
    });
    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW,
        (int64_t)kLMFPTimeoutSeconds * (int64_t)NSEC_PER_SEC);
    if (dispatch_semaphore_wait(semaphore, timeout) != 0) {
        return LMFPMakeError(LMFPErrorTimeout, timeoutMessage);
    }
    return operationError;
}

// List the registered File Provider domains. Returns nil and sets
// `outError` on timeout or NSError.
static NSArray<NSFileProviderDomain *> * _Nullable LMFPRegisteredDomains(
    NSError * _Nullable * _Nullable outError) {
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSArray<NSFileProviderDomain *> *registered = nil;
    __block NSError *completionError = nil;
    [NSFileProviderManager getDomainsWithCompletionHandler:
        ^(NSArray<NSFileProviderDomain *> *domains, NSError * _Nullable error) {
            registered = domains;
            completionError = error;
            dispatch_semaphore_signal(semaphore);
        }];
    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW,
        (int64_t)kLMFPTimeoutSeconds * (int64_t)NSEC_PER_SEC);
    if (dispatch_semaphore_wait(semaphore, timeout) != 0) {
        if (outError != NULL) {
            *outError = LMFPMakeError(LMFPErrorTimeout,
                @"timed out waiting for File Provider domain query");
        }
        return nil;
    }
    if (completionError != nil) {
        if (outError != NULL) {
            *outError = completionError;
        }
        return nil;
    }
    return registered != nil ? registered : @[];
}

static NSFileProviderDomain * _Nullable LMFPFindDomain(NSString *identifier,
                                                       NSArray<NSFileProviderDomain *> *domains) {
    for (NSFileProviderDomain *domain in domains) {
        if ([domain.identifier isEqualToString:identifier]) {
            return domain;
        }
    }
    return nil;
}

int limnium_fp_domain_abi_version(void) {
    return 1;
}

int limnium_fp_domain_add(const char *domain_id,
                          const char *display_name,
                          char *errbuf,
                          size_t errlen) {
    LMFPResetErrorBuffer(errbuf, errlen);
    NSString *identifier = LMFPValidateIdentifier(domain_id, errbuf, errlen);
    if (identifier == nil) {
        return LIMNIUM_FP_DOMAIN_ERR_INVALID;
    }
    NSString *name = LMFPValidateDisplayName(display_name, errbuf, errlen);
    if (name == nil) {
        return LIMNIUM_FP_DOMAIN_ERR_INVALID;
    }

    NSError *queryError = nil;
    NSArray<NSFileProviderDomain *> *domains = LMFPRegisteredDomains(&queryError);
    if (domains == nil) {
        LMFPWriteError(errbuf, errlen,
            LMFPErrorMessage(@"cannot list File Provider domains", queryError));
        return LMFPCodeForError(queryError);
    }
    if (LMFPFindDomain(identifier, domains) != nil) {
        return LIMNIUM_FP_DOMAIN_OK;
    }

    NSFileProviderDomain *domain =
        [[NSFileProviderDomain alloc] initWithIdentifier:identifier displayName:name];
    NSError *addError = LMFPWaitForCompletion(
        @"timed out waiting for File Provider domain registration",
        ^(LMFPErrorCompletionHandler completion) {
            [NSFileProviderManager addDomain:domain completionHandler:completion];
        });
    if (addError != nil) {
        LMFPWriteError(errbuf, errlen,
            LMFPErrorMessage(@"cannot register File Provider domain", addError));
        return LMFPCodeForError(addError);
    }
    return LIMNIUM_FP_DOMAIN_OK;
}

int limnium_fp_domain_remove(const char *domain_id,
                             char *errbuf,
                             size_t errlen) {
    LMFPResetErrorBuffer(errbuf, errlen);
    NSString *identifier = LMFPValidateIdentifier(domain_id, errbuf, errlen);
    if (identifier == nil) {
        return LIMNIUM_FP_DOMAIN_ERR_INVALID;
    }

    NSError *queryError = nil;
    NSArray<NSFileProviderDomain *> *domains = LMFPRegisteredDomains(&queryError);
    if (domains == nil) {
        LMFPWriteError(errbuf, errlen,
            LMFPErrorMessage(@"cannot list File Provider domains", queryError));
        return LMFPCodeForError(queryError);
    }
    NSFileProviderDomain *domain = LMFPFindDomain(identifier, domains);
    if (domain == nil) {
        return LIMNIUM_FP_DOMAIN_OK;
    }

    NSError *removeError = LMFPWaitForCompletion(
        @"timed out waiting for File Provider domain removal",
        ^(LMFPErrorCompletionHandler completion) {
            [NSFileProviderManager removeDomain:domain completionHandler:completion];
        });
    if (removeError != nil) {
        LMFPWriteError(errbuf, errlen,
            LMFPErrorMessage(@"cannot remove File Provider domain", removeError));
        return LMFPCodeForError(removeError);
    }
    return LIMNIUM_FP_DOMAIN_OK;
}

int limnium_fp_domain_status(const char *domain_id,
                             char *errbuf,
                             size_t errlen) {
    LMFPResetErrorBuffer(errbuf, errlen);
    NSString *identifier = LMFPValidateIdentifier(domain_id, errbuf, errlen);
    if (identifier == nil) {
        return LIMNIUM_FP_DOMAIN_ERR_INVALID;
    }

    NSError *queryError = nil;
    NSArray<NSFileProviderDomain *> *domains = LMFPRegisteredDomains(&queryError);
    if (domains == nil) {
        LMFPWriteError(errbuf, errlen,
            LMFPErrorMessage(@"cannot list File Provider domains", queryError));
        return LMFPCodeForError(queryError);
    }
    return LMFPFindDomain(identifier, domains) != nil
        ? LIMNIUM_FP_DOMAIN_REGISTERED
        : LIMNIUM_FP_DOMAIN_OK;
}
