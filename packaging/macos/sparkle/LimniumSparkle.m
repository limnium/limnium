// LimniumSparkle.m — thin C ABI shim over Sparkle 2's
// SPUStandardUpdaterController, compiled by scripts/package-macos-app.sh
// into Contents/Frameworks/LimniumSparkle.dylib and loaded at runtime by
// limnium-app/src/updater/sparkle.rs via dlopen().
//
// The Rust app deliberately has no Sparkle (or Objective-C) link-time
// dependency: dev builds without the framework keep working and fall back
// to opening the public releases page. Every entry point is thread-safe
// for the caller: mutating Sparkle APIs are only invoked on the main
// thread (Sparkle requires that); limnium_sparkle_check_for_updates
// dispatches to the main queue when called from another thread.
//
// Return convention: 0 on success, negative on failure, with a
// human-readable explanation in limnium_sparkle_last_error().

#import <Foundation/Foundation.h>
#import <Sparkle/Sparkle.h>
#import <dispatch/dispatch.h>

static SPUStandardUpdaterController *gUpdaterController = nil;
static BOOL gStarted = NO;

static char gLastError[1024];
static char gVersion[128];
static char gFeedURL[1024];

static const char *LMLCopyUTF8(char *buffer, size_t size, NSString *value) {
    const char *utf8 = value.UTF8String ?: "";
    snprintf(buffer, size, "%s", utf8);
    return buffer;
}

static void LMLSetError(NSString *message) {
    LMLCopyUTF8(gLastError, sizeof(gLastError), message ?: @"");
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

static BOOL LMLRequireMainThread(NSString *api) {
    if ([NSThread isMainThread]) {
        return YES;
    }
    LMLSetErrorWithFormat(@"%@ must be called on the main thread", api);
    return NO;
}

int limnium_sparkle_abi_version(void) {
    return 1;
}

const char *limnium_sparkle_version(void) {
    NSString *version = nil;
    @try {
        NSBundle *bundle = [NSBundle bundleForClass:[SPUStandardUpdaterController class]];
        version = [bundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    } @catch (__unused NSException *exception) {
        version = nil;
    }
    return LMLCopyUTF8(gVersion, sizeof(gVersion), version ?: @"");
}

const char *limnium_sparkle_feed_url(void) {
    NSString *url = nil;
    @try {
        if (gStarted && gUpdaterController != nil) {
            url = gUpdaterController.updater.feedURL.absoluteString;
        }
        if (url == nil) {
            id raw = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"SUFeedURL"];
            if ([raw isKindOfClass:[NSString class]]) {
                url = (NSString *)raw;
            }
        }
    } @catch (__unused NSException *exception) {
        url = nil;
    }
    return LMLCopyUTF8(gFeedURL, sizeof(gFeedURL), url ?: @"");
}

const char *limnium_sparkle_last_error(void) {
    return gLastError;
}

// Starts the standard updater controller (automatic checks schedule and
// interval come from Info.plist SUEnableAutomaticChecks /
// SUScheduledCheckInterval and Sparkle's persisted user default, so the
// user's previously saved choice is respected). Returns 0 when started,
// 1 when the updater was already running, negative on failure.
int limnium_sparkle_start(void) {
    if (!LMLRequireMainThread(@"limnium_sparkle_start")) {
        return -3;
    }
    if (gStarted && gUpdaterController != nil) {
        return 1;
    }
    @try {
        gUpdaterController =
            [[SPUStandardUpdaterController alloc] initWithStartingUpdater:NO
                                                         updaterDelegate:nil
                                                      userDriverDelegate:nil];
        NSError *error = nil;
        // The controller's -startUpdater returns void and alerts the user
        // on misconfiguration; call SPUUpdater's error-returning entry
        // point directly (documented for controllers initialized with
        // startingUpdater:NO) so a broken dev/unbundled setup degrades to
        // the releases-page fallback instead of showing an alert.
        if (![gUpdaterController.updater startUpdater:&error]) {
            if (error != nil) {
                LMLSetErrorWithFormat(@"Sparkle failed to start: %@ (domain %@, code %ld)",
                                      error.localizedDescription, error.domain,
                                      (long)error.code);
            } else {
                LMLSetError(@"Sparkle failed to start (no error reported)");
            }
            gUpdaterController = nil;
            gStarted = NO;
            return -1;
        }
        gStarted = YES;
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Sparkle start raised %@: %@", exception.name,
                              exception.reason);
        gUpdaterController = nil;
        gStarted = NO;
        return -2;
    }
}

int limnium_sparkle_check_for_updates(void) {
    if (![NSThread isMainThread]) {
        // Sparkle's UI must be driven from the main thread; marshal the
        // request and report success for the scheduling itself.
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!gStarted || gUpdaterController == nil) {
                return;
            }
            @try {
                [gUpdaterController checkForUpdates:nil];
            } @catch (__unused NSException *exception) {
            }
        });
        return 0;
    }
    if (!gStarted || gUpdaterController == nil) {
        LMLSetError(@"Sparkle updater is not started");
        return -1;
    }
    @try {
        [gUpdaterController checkForUpdates:nil];
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Sparkle checkForUpdates raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

int limnium_sparkle_set_automatic_checks(int enabled) {
    if (!LMLRequireMainThread(@"limnium_sparkle_set_automatic_checks")) {
        return -3;
    }
    if (!gStarted || gUpdaterController == nil) {
        LMLSetError(@"Sparkle updater is not started");
        return -1;
    }
    @try {
        gUpdaterController.updater.automaticallyChecksForUpdates = (enabled != 0);
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Sparkle automaticallyChecksForUpdates raised %@: %@",
                              exception.name, exception.reason);
        return -2;
    }
}

// Returns 1 when automatic checks are enabled, 0 when disabled, negative
// when the updater is unavailable/not started.
int limnium_sparkle_automatic_checks(void) {
    if (![NSThread isMainThread]) {
        LMLSetError(@"limnium_sparkle_automatic_checks must be called on the main thread");
        return -3;
    }
    if (!gStarted || gUpdaterController == nil) {
        LMLSetError(@"Sparkle updater is not started");
        return -1;
    }
    @try {
        return gUpdaterController.updater.automaticallyChecksForUpdates ? 1 : 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Sparkle automaticallyChecksForUpdates raised %@: %@",
                              exception.name, exception.reason);
        return -2;
    }
}

// Current check interval in seconds, or a negative value on error.
double limnium_sparkle_check_interval(void) {
    if (!LMLRequireMainThread(@"limnium_sparkle_check_interval")) {
        return -3.0;
    }
    if (!gStarted || gUpdaterController == nil) {
        LMLSetError(@"Sparkle updater is not started");
        return -1.0;
    }
    @try {
        return gUpdaterController.updater.updateCheckInterval;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Sparkle updateCheckInterval raised %@: %@", exception.name,
                              exception.reason);
        return -2.0;
    }
}
