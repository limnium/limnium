// LimniumNotify.m — thin C ABI shim over macOS UserNotifications,
// compiled by scripts/package-macos-app.sh into
// Contents/Frameworks/LimniumNotify.dylib and loaded at runtime by
// limnium-app/src/notify.rs via dlopen().
//
// UNUserNotificationCenter is the primary backend (macOS 14's supported
// local-notification API): it asks for permission once and delivers
// alerts immediately. A process without a bundle identifier (cargo run,
// tests) has no notification identity, so limnium_notify_available()
// reports 0 instead of letting the center raise. If UserNotifications
// cannot be used, the shim falls back to the deprecated
// NSUserNotificationCenter when present.
//
// Every entry point is thread-safe: notification-center work runs on
// the main thread (dispatch_sync when called from another thread) and
// authorization state is guarded by a lock. Each thread carries its own
// last-error buffer.
//
// Return convention: 0 on success (or accepted/queued), negative on
// failure with a human-readable explanation in
// limnium_notify_last_error().

#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#import <dispatch/dispatch.h>
#import <os/lock.h>

static const int kLMLNotifyAbiVersion = 1;

static _Thread_local char gLastError[1024];

enum {
    LMLBackendUnknown = 0,
    LMLBackendUserNotifications = 1,
    LMLBackendLegacy = 2,
    LMLBackendUnavailable = 3,
};

enum {
    LMLAuthUnknown = 0,
    LMLAuthRequested = 1,
    LMLAuthGranted = 2,
    LMLAuthDenied = 3,
};

static os_unfair_lock gStateLock = OS_UNFAIR_LOCK_INIT;
static int gBackend = LMLBackendUnknown;
static int gAuthState = LMLAuthUnknown;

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

static int LMLGetAuthState(void) {
    os_unfair_lock_lock(&gStateLock);
    int state = gAuthState;
    os_unfair_lock_unlock(&gStateLock);
    return state;
}

static void LMLSetAuthState(int state) {
    os_unfair_lock_lock(&gStateLock);
    gAuthState = state;
    os_unfair_lock_unlock(&gStateLock);
}

static int LMLRunOnMainSync(int (^block)(void)) {
    if ([NSThread isMainThread]) {
        return block();
    }
    __block int result = 0;
    dispatch_sync(dispatch_get_main_queue(), ^{
        result = block();
    });
    return result;
}

// Without a delegate implementing willPresentNotification:, macOS
// suppresses notifications while Limnium is the frontmost app.
@interface LMLNotificationDelegate : NSObject <UNUserNotificationCenterDelegate>
@end

@implementation LMLNotificationDelegate

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    (void)center;
    (void)notification;
    UNNotificationPresentationOptions options = UNNotificationPresentationOptionBanner |
                                               UNNotificationPresentationOptionList |
                                               UNNotificationPresentationOptionSound;
    completionHandler(options);
}

@end

static LMLNotificationDelegate *gDelegate = nil;

static void LMLConfigureCenter(UNUserNotificationCenter *center) {
    if (gDelegate == nil) {
        gDelegate = [[LMLNotificationDelegate alloc] init];
    }
    if (center.delegate == nil) {
        center.delegate = gDelegate;
    }
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static BOOL LMLHasLegacyNotificationCenter(void) {
    @try {
        return NSClassFromString(@"NSUserNotificationCenter") != Nil &&
               [NSUserNotificationCenter defaultUserNotificationCenter] != nil;
    } @catch (__unused NSException *exception) {
        return NO;
    }
}

static int LMLDeliverLegacyNotification(NSString *title, NSString *body, NSString *identifier) {
    @try {
        NSUserNotification *notification = [[NSUserNotification alloc] init];
        notification.title = title;
        notification.informativeText = body;
        notification.identifier = identifier;
        notification.soundName = NSUserNotificationDefaultSoundName;
        [[NSUserNotificationCenter defaultUserNotificationCenter]
            deliverNotification:notification];
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"legacy notification delivery raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

#pragma clang diagnostic pop

// Must run on the main thread. Resolving the center can raise when the
// process is not a proper bundle, so the probe is wrapped in @try and
// falls back to the legacy center.
static int LMLResolveBackend(void) {
    if (gBackend != LMLBackendUnknown) {
        return gBackend;
    }
    @try {
        NSBundle *bundle = [NSBundle mainBundle];
        NSString *identifier = bundle.bundleIdentifier;
        if (identifier == nil || identifier.length == 0) {
            gBackend = LMLBackendUnavailable;
            return gBackend;
        }
        if (NSClassFromString(@"UNUserNotificationCenter") != Nil) {
            UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
            if (center != nil) {
                LMLConfigureCenter(center);
                gBackend = LMLBackendUserNotifications;
                return gBackend;
            }
        }
    } @catch (__unused NSException *exception) {
        // Fall through to the legacy probe below.
    }
    gBackend = LMLHasLegacyNotificationCenter() ? LMLBackendLegacy : LMLBackendUnavailable;
    return gBackend;
}

static void LMLSetUnavailableError(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    if (bundle == nil || bundle.bundleIdentifier == nil || bundle.bundleIdentifier.length == 0) {
        LMLSetError(@"not running inside an application bundle");
    } else {
        LMLSetError(@"no supported notification center is available");
    }
}

static UNNotificationRequest *LMLMakeRequest(NSString *title, NSString *body,
                                            NSString *identifier) {
    UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
    content.title = title;
    content.body = body;
    content.sound = [UNNotificationSound defaultSound];
    return [UNNotificationRequest requestWithIdentifier:identifier
                                                 content:content
                                                 trigger:nil];
}

static void LMLSubmitRequest(UNUserNotificationCenter *center, UNNotificationRequest *request) {
    [center addNotificationRequest:request
             withCompletionHandler:^(NSError *error) {
                 (void)error;
             }];
}

static int LMLRequestAuthorizationOnMain(void) {
    @try {
        UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
        if (center == nil) {
            LMLSetError(@"UserNotifications center is unavailable");
            return -1;
        }
        if (LMLGetAuthState() == LMLAuthUnknown) {
            LMLSetAuthState(LMLAuthRequested);
        }
        UNAuthorizationOptions options = UNAuthorizationOptionAlert | UNAuthorizationOptionSound;
        [center requestAuthorizationWithOptions:options
                              completionHandler:^(BOOL granted, NSError *error) {
                                  (void)error;
                                  LMLSetAuthState(granted ? LMLAuthGranted : LMLAuthDenied);
                              }];
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"notification authorization request raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

int limnium_notify_abi_version(void) {
    return kLMLNotifyAbiVersion;
}

int limnium_notify_available(void) {
    return LMLRunOnMainSync(^int(void) {
        if (LMLResolveBackend() == LMLBackendUnavailable) {
            LMLSetUnavailableError();
            return 0;
        }
        LMLClearError();
        return 1;
    });
}

int limnium_notify_request_authorization(void) {
    return LMLRunOnMainSync(^int(void) {
        int backend = LMLResolveBackend();
        if (backend == LMLBackendUnavailable) {
            LMLSetUnavailableError();
            return -1;
        }
        if (backend == LMLBackendLegacy) {
            LMLSetAuthState(LMLAuthGranted);
            LMLClearError();
            return 0;
        }
        return LMLRequestAuthorizationOnMain();
    });
}

int limnium_notify_post(const char *title, const char *body, const char *identifier) {
    if (title == NULL) {
        LMLSetError(@"title is null");
        return -3;
    }
    NSString *titleString = [NSString stringWithUTF8String:title];
    if (titleString == nil) {
        LMLSetError(@"title is not valid UTF-8");
        return -3;
    }
    NSString *bodyString = @"";
    if (body != NULL) {
        bodyString = [NSString stringWithUTF8String:body];
        if (bodyString == nil) {
            LMLSetError(@"body is not valid UTF-8");
            return -3;
        }
    }
    NSString *identifierString = nil;
    if (identifier != NULL) {
        identifierString = [NSString stringWithUTF8String:identifier];
    }
    if (identifierString == nil || identifierString.length == 0) {
        identifierString = [[NSUUID UUID] UUIDString];
    }
    if (titleString.length == 0) {
        titleString = @"Limnium";
    }
    titleString = [titleString copy];
    bodyString = [bodyString copy];
    identifierString = [identifierString copy];

    return LMLRunOnMainSync(^int(void) {
        int backend = LMLResolveBackend();
        if (backend == LMLBackendUnavailable) {
            LMLSetUnavailableError();
            return -1;
        }
        if (backend == LMLBackendLegacy) {
            return LMLDeliverLegacyNotification(titleString, bodyString, identifierString);
        }
        @try {
            UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
            if (center == nil) {
                LMLSetError(@"UserNotifications center is unavailable");
                return -1;
            }
            UNNotificationRequest *request = LMLMakeRequest(titleString, bodyString,
                                                           identifierString);
            int state = LMLGetAuthState();
            if (state == LMLAuthGranted) {
                LMLSubmitRequest(center, request);
                LMLClearError();
                return 0;
            }
            if (state == LMLAuthDenied) {
                LMLSetError(@"notification permission is denied in System Settings");
                return -4;
            }
            if (state == LMLAuthUnknown) {
                LMLSetAuthState(LMLAuthRequested);
            }
            UNAuthorizationOptions options = UNAuthorizationOptionAlert | UNAuthorizationOptionSound;
            // Permission is not determined yet: ask now and deliver this
            // request as soon as the user grants it.
            [center requestAuthorizationWithOptions:options
                                  completionHandler:^(BOOL granted, NSError *error) {
                                      (void)error;
                                      if (granted) {
                                          LMLSetAuthState(LMLAuthGranted);
                                          LMLSubmitRequest(center, request);
                                      } else {
                                          LMLSetAuthState(LMLAuthDenied);
                                      }
                                  }];
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"notification post raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

const char *limnium_notify_last_error(void) {
    return gLastError;
}
