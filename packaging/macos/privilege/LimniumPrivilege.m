// LimniumPrivilege.m — audited C ABI shim over macOS Authorization Services
// for the opt-in privileged (elevated) space scan (#160). Compiled by
// scripts/package-macos-app.sh into Contents/Frameworks/LimniumPrivilege.dylib
// and loaded at runtime by limnium-app/src/privilege.rs via dlopen().
//
// The shim requests the standard `kAuthorizationRightExecute` right through
// AuthorizationCopyRights (which presents the normal macOS administrator
// dialog with kAuthorizationFlagInteractionAllowed) and then runs exactly
// one executable with an explicit argv vector through
// AuthorizationExecuteWithPrivileges — no shell, no string interpolation.
// Nothing here runs unless the user explicitly clicks "Scan as
// administrator…" in the app.
//
// Credentials are never logged or persisted: every call creates a fresh
// AuthorizationRef and frees it with kAuthorizationFlagDestroyRights so no
// rights survive the call. The shim only runs the bundled read-only helper
// `Contents/Helpers/limnium space scan ... --json-out <file>`; the Rust side
// deletes the temporary report file after reading it.
//
// AuthorizationExecuteWithPrivileges is deprecated since macOS 10.7 but still
// functional; it is isolated behind this shim so a future SMJobBless /
// launchd privileged-helper migration touches only this file and
// limnium-app/src/privilege.rs.
//
// Threading: the authorization prompt and helper execution are marshalled to
// the main thread when called from a background thread; the last-error and
// last-output buffers are per-thread (like the other Limnium shims).
//
// Return convention for limnium_privilege_run:
//   0            the helper ran to completion (its JSON result file, when
//                written, is the caller's success signal)
//   -2           the user cancelled the administrator authorization dialog
//   other < 0    shim/authorization failure; see limnium_privilege_last_error()
// limnium_privilege_last_output() carries the most recent tail of the
// helper's stdout/stderr (bounded in memory, never persisted).

#import <Foundation/Foundation.h>
#import <Security/Authorization.h>
#import <Security/AuthorizationTags.h>
#import <dispatch/dispatch.h>
#import <stdint.h>
#import <sys/wait.h>
#import <unistd.h>

static const int kLMLPrivilegeAbiVersion = 1;
static const int kLMLPrivilegeResultCancelled = -2;
enum { kLMLPrivilegeOutputCapacity = 4096 };

static _Thread_local char gLastError[1024];
static _Thread_local char gLastOutput[kLMLPrivilegeOutputCapacity];

static void LMLSetError(NSString *message) {
    const char *utf8 = message.UTF8String ?: "";
    snprintf(gLastError, sizeof(gLastError), "%s", utf8);
}

static void LMLSetErrorWithFormat(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    LMLSetError(message);
}

static void LMLClearError(void) {
    gLastError[0] = '\0';
}

static void LMLSetOutput(NSString *output) {
    const char *utf8 = output.UTF8String ?: "";
    snprintf(gLastOutput, sizeof(gLastOutput), "%s", utf8);
}

static void LMLClearOutput(void) {
    gLastOutput[0] = '\0';
}

// Keep the most recent `capacity - 1` bytes of helper output in `buffer`.
static void LMLAppendOutputTail(char *buffer, size_t capacity, const char *bytes,
                                size_t length) {
    if (buffer == NULL || capacity == 0 || bytes == NULL || length == 0) {
        return;
    }
    const size_t limit = capacity - 1;
    size_t current = strlen(buffer);
    if (length >= limit) {
        memcpy(buffer, bytes + (length - limit), limit);
        buffer[limit] = '\0';
        return;
    }
    if (current + length > limit) {
        const size_t drop = current + length - limit;
        memmove(buffer, buffer + drop, current - drop);
        current -= drop;
    }
    memcpy(buffer + current, bytes, length);
    buffer[current + length] = '\0';
}

static NSString *LMLDescribeStatus(OSStatus status) {
    switch (status) {
        case errAuthorizationSuccess:
            return @"success";
        case errAuthorizationDenied:
            return @"authorization denied";
        case errAuthorizationCanceled:
            return @"authorization cancelled";
        case errAuthorizationInteractionNotAllowed:
            return @"authorization interaction not allowed";
        case errAuthorizationInternal:
            return @"internal Authorization Services error";
        case errAuthorizationToolExecuteFailure:
            return @"could not execute the elevated helper";
        case errAuthorizationToolEnvironmentError:
            return @"invalid elevated helper environment";
        default:
            return [NSString stringWithFormat:@"Authorization Services error %d", (int)status];
    }
}

int limnium_privilege_abi_version(void) {
    return kLMLPrivilegeAbiVersion;
}

int limnium_privilege_available(void) {
    LMLClearError();
    @try {
        AuthorizationRef authRef = NULL;
        OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment,
                                              kAuthorizationFlagDefaults, &authRef);
        if (authRef != NULL) {
            AuthorizationFree(authRef, kAuthorizationFlagDefaults);
        }
        if (status != errAuthorizationSuccess) {
            LMLSetErrorWithFormat(@"Authorization Services unavailable: %@",
                                  LMLDescribeStatus(status));
            return 0;
        }
        return 1;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"privilege availability probe raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

// Validate and launch one tool. Must run on the main thread (callers marshal
// through LMLInvokeOnMain). Returns the shim result code; errorOut/outputOut
// receive autoreleased strings on failure/output.
static int LMLExecute(const char *toolPath, const char *const *arguments, int argumentCount,
                      NSString **errorOut, NSString **outputOut) {
    if (errorOut != NULL) {
        *errorOut = nil;
    }
    if (outputOut != NULL) {
        *outputOut = nil;
    }
    if (toolPath == NULL || toolPath[0] == '\0') {
        if (errorOut != NULL) {
            *errorOut = @"helper path is empty";
        }
        return -3;
    }
    if (toolPath[0] != '/') {
        if (errorOut != NULL) {
            *errorOut = @"helper path is not absolute";
        }
        return -3;
    }
    if (argumentCount < 0 || (argumentCount > 0 && arguments == NULL)) {
        if (errorOut != NULL) {
            *errorOut = @"invalid helper argument vector";
        }
        return -3;
    }
    for (int i = 0; i < argumentCount; i++) {
        if (arguments[i] == NULL) {
            if (errorOut != NULL) {
                *errorOut = @"helper argument vector contains NULL";
            }
            return -3;
        }
    }
    if (access(toolPath, X_OK) != 0) {
        if (errorOut != NULL) {
            *errorOut = [NSString stringWithFormat:@"helper is not executable: %s", toolPath];
        }
        return -4;
    }

    char output[kLMLPrivilegeOutputCapacity];
    output[0] = '\0';
    AuthorizationRef authRef = NULL;
    char **argv = NULL;
    FILE *pipe = NULL;
    NSString *message = nil;
    int result = -1;

    @try {
        OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment,
                                              kAuthorizationFlagDefaults, &authRef);
        if (status != errAuthorizationSuccess || authRef == NULL) {
            message = [NSString stringWithFormat:@"cannot create authorization reference: %@",
                                                 LMLDescribeStatus(status)];
            authRef = NULL;
            return -1;
        }

        AuthorizationItem right = { kAuthorizationRightExecute, 0, NULL, 0 };
        AuthorizationRights rights = { 1, &right };
        AuthorizationFlags flags = kAuthorizationFlagDefaults |
                                   kAuthorizationFlagInteractionAllowed |
                                   kAuthorizationFlagExtendRights;
        status = AuthorizationCopyRights(authRef, &rights, kAuthorizationEmptyEnvironment, flags,
                                         NULL);
        if (status == errAuthorizationCanceled) {
            message = @"Authorization was cancelled";
            result = kLMLPrivilegeResultCancelled;
            return result;
        }
        if (status != errAuthorizationSuccess) {
            message = [NSString
                stringWithFormat:@"cannot obtain administrator authorization: %@",
                                 LMLDescribeStatus(status)];
            return -1;
        }

        argv = calloc((size_t)argumentCount + 1, sizeof(char *));
        if (argv == NULL) {
            message = @"out of memory building elevated helper arguments";
            return -1;
        }
        for (int i = 0; i < argumentCount; i++) {
            argv[i] = (char *)(uintptr_t)arguments[i];
        }
        argv[argumentCount] = NULL;

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        status = AuthorizationExecuteWithPrivileges(authRef, toolPath, kAuthorizationFlagDefaults,
                                                    argv, &pipe);
#pragma clang diagnostic pop
        if (status == errAuthorizationCanceled) {
            message = @"Authorization was cancelled";
            result = kLMLPrivilegeResultCancelled;
            return result;
        }
        if (status != errAuthorizationSuccess) {
            message = [NSString
                stringWithFormat:@"elevated helper could not be started: %@",
                                 LMLDescribeStatus(status)];
            return -1;
        }

        result = 0;
        if (pipe != NULL) {
            char buffer[4096];
            size_t count = 0;
            while ((count = fread(buffer, 1, sizeof(buffer), pipe)) > 0) {
                LMLAppendOutputTail(output, sizeof(output), buffer, count);
            }
            fclose(pipe);
            pipe = NULL;
        }
        return 0;
    } @catch (NSException *exception) {
        message = [NSString stringWithFormat:@"privileged scan raised %@: %@", exception.name,
                                             exception.reason];
        result = -1;
        return -1;
    } @finally {
        if (argv != NULL) {
            free(argv);
        }
        if (pipe != NULL) {
            fclose(pipe);
        }
        if (authRef != NULL) {
            // Destroy any rights acquired for this call so nothing persists.
            AuthorizationFree(authRef, kAuthorizationFlagDestroyRights);
        }
        if (errorOut != NULL) {
            *errorOut = message;
        }
        if (outputOut != NULL && output[0] != '\0') {
            *outputOut = [NSString stringWithUTF8String:output];
        }
    }
}

static int LMLInvokeOnMain(const char *toolPath, const char *const *arguments, int argumentCount,
                           NSString **errorOut, NSString **outputOut) {
    if ([NSThread isMainThread]) {
        return LMLExecute(toolPath, arguments, argumentCount, errorOut, outputOut);
    }
    __block int code = -1;
    __block NSString *error = nil;
    __block NSString *output = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        NSString *innerError = nil;
        NSString *innerOutput = nil;
        code = LMLExecute(toolPath, arguments, argumentCount, &innerError, &innerOutput);
        error = innerError;
        output = innerOutput;
    });
    if (errorOut != NULL) {
        *errorOut = error;
    }
    if (outputOut != NULL) {
        *outputOut = output;
    }
    return code;
}

int limnium_privilege_run(const char *tool_path, const char *const *arguments,
                          int argument_count) {
    LMLClearError();
    LMLClearOutput();
    @autoreleasepool {
        NSString *error = nil;
        NSString *output = nil;
        int code = LMLInvokeOnMain(tool_path, arguments, argument_count, &error, &output);
        if (error != nil) {
            LMLSetError(error);
        }
        if (output != nil) {
            LMLSetOutput(output);
        }
        return code;
    }
}

const char *limnium_privilege_last_error(void) {
    return gLastError;
}

const char *limnium_privilege_last_output(void) {
    return gLastOutput;
}
