// LimniumTrash.m — thin C ABI shim over macOS's native Trash API
// (NSFileManager trashItemAtURL:resultingItemURL:error:), compiled by
// scripts/package-macos-app.sh into Contents/Frameworks/LimniumTrash.dylib
// and loaded at runtime by limnium-core/src/trash.rs via dlopen().
//
// Moving through NSFileManager rather than renaming into ~/.Trash records
// the metadata Finder needs for "Put Back" and lets the OS choose the right
// volume trash. No AppKit, window, or bundle identity is required;
// NSFileManager is thread-safe, exceptions are caught, and each thread
// carries its own last-error and last-result buffers.
//
// Return convention: 0 on success, 1 from available()/abi_version(), negative
// on failure with a human-readable explanation in limnium_trash_last_error().
// limnium_trash_last_result() carries the resulting Trash path after a
// successful move.

#import <Foundation/Foundation.h>

static const int kLMLTrashAbiVersion = 1;

static _Thread_local char gLastError[1024];
static _Thread_local char gLastResult[4096];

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

static void LMLClearResult(void) {
    gLastResult[0] = '\0';
}

int limnium_trash_abi_version(void) {
    return kLMLTrashAbiVersion;
}

int limnium_trash_available(void) {
    @try {
        NSFileManager *manager = [NSFileManager defaultManager];
        if (manager == nil ||
            ![manager respondsToSelector:@selector(trashItemAtURL:resultingItemURL:error:)]) {
            LMLSetError(@"NSFileManager does not support native Trash");
            return 0;
        }
        LMLClearError();
        return 1;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Trash availability probe raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

int limnium_trash_move(const char *path) {
    if (path == NULL || path[0] == '\0') {
        LMLSetError(@"path is empty");
        return -3;
    }
    NSString *pathString = [NSString stringWithUTF8String:path];
    if (pathString == nil) {
        LMLSetError(@"path is not valid UTF-8");
        return -3;
    }
    LMLClearResult();
    @autoreleasepool {
        @try {
            NSFileManager *manager = [NSFileManager defaultManager];
            if (manager == nil ||
                ![manager respondsToSelector:@selector(trashItemAtURL:resultingItemURL:error:)]) {
                LMLSetError(@"NSFileManager does not support native Trash");
                return -1;
            }
            BOOL isDirectory = NO;
            if (![manager fileExistsAtPath:pathString isDirectory:&isDirectory]) {
                LMLSetErrorWithFormat(@"path does not exist: %@", pathString);
                return -4;
            }
            NSURL *url = [NSURL fileURLWithPath:pathString];
            if (url == nil) {
                LMLSetErrorWithFormat(@"cannot build a file URL for %@", pathString);
                return -4;
            }
            NSURL *resulting = nil;
            NSError *error = nil;
            BOOL moved = [manager trashItemAtURL:url resultingItemURL:&resulting error:&error];
            if (!moved) {
                NSString *detail = error != nil ? error.localizedDescription : @"unknown error";
                LMLSetErrorWithFormat(@"trashItemAtURL failed: %@", detail);
                return -5;
            }
            if (resulting != nil && resulting.path != nil) {
                const char *utf8 = resulting.path.UTF8String ?: "";
                snprintf(gLastResult, sizeof(gLastResult), "%s", utf8);
            }
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"trash move raised %@: %@", exception.name, exception.reason);
            return -2;
        }
    }
}

const char *limnium_trash_last_result(void) {
    return gLastResult;
}

const char *limnium_trash_last_error(void) {
    return gLastError;
}
