// LimniumStatus.m — thin C ABI shim over macOS NSStatusBar/NSMenu for the
// menu-bar extra, compiled by scripts/package-macos-app.sh into
// Contents/Frameworks/LimniumStatus.dylib and loaded at runtime by
// limnium-app/src/statusbar.rs via dlopen().
//
// The shim owns one NSStatusItem with a fixed NSMenu: a disabled status
// line, Open Limnium, Back Up Now, a Pause/Resume toggle, a separator,
// and a disabled progress line. Menu callbacks enqueue bounded action
// codes for the Rust poll loop (1 open, 2 backup_now, 3 toggle_pause);
// Open also activates the app with NSApp activateIgnoringOtherApps.
//
// Every entry point is thread-safe: AppKit work runs on the main thread
// (dispatch_sync when called from another thread), the action queue is
// lock-protected (capacity 32, oldest dropped on overflow), and each
// thread carries its own last-error buffer. A missing status bar or a
// raised AppKit exception returns a negative code instead of crashing.
//
// Return convention: 0 on success, 1 from available()/abi_version(),
// negative on failure with a human-readable explanation in
// limnium_status_last_error().

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <os/lock.h>

static const int kLMLStatusAbiVersion = 1;
static const int kLMLStatusActionQueueCapacity = 32;

enum {
    LMLStatusActionNone = 0,
    LMLStatusActionOpen = 1,
    LMLStatusActionBackupNow = 2,
    LMLStatusActionTogglePause = 3,
    LMLStatusActionPauseOneHour = 4,
    LMLStatusActionPauseUntilTomorrow = 5,
    LMLStatusActionQuit = 6,
};

enum {
    LMLStatusFlagPaused = 1 << 0,
    LMLStatusFlagBackingUp = 1 << 1,
    LMLStatusFlagOffline = 1 << 2,
    LMLStatusFlagAtRisk = 1 << 3,
};

static NSImage *LMLStatusIcon(int flags) {
    NSString *symbol = @"drop.fill";
    if ((flags & LMLStatusFlagOffline) != 0) {
        symbol = @"wifi.slash";
    } else if ((flags & LMLStatusFlagBackingUp) != 0) {
        symbol = @"arrow.triangle.2.circlepath";
    } else if ((flags & LMLStatusFlagPaused) != 0) {
        symbol = @"pause.circle.fill";
    } else if ((flags & LMLStatusFlagAtRisk) != 0) {
        symbol = @"exclamationmark.triangle.fill";
    }
    if (@available(macOS 11.0, *)) {
        NSImage *image = [NSImage imageWithSystemSymbolName:symbol
                                      accessibilityDescription:@"Limnium"];
        if (image != nil) {
            image.template = YES;
        }
        return image;
    }
    return nil;
}

static _Thread_local char gLastError[1024];

static os_unfair_lock gActionLock = OS_UNFAIR_LOCK_INIT;
static int gActionQueue[kLMLStatusActionQueueCapacity];
static int gActionHead = 0;
static int gActionCount = 0;

static NSStatusItem *gStatusItem = nil;
static NSMenuItem *gStatusLineItem = nil;
static NSMenuItem *gOpenItem = nil;
static NSMenuItem *gBackupItem = nil;
static NSMenuItem *gPauseItem = nil;
static NSMenuItem *gPauseOneHourItem = nil;
static NSMenuItem *gPauseUntilTomorrowItem = nil;
static NSMenuItem *gProgressItem = nil;
static NSMenuItem *gQuitItem = nil;
static id gController = nil;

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

static void LMLPushAction(int action) {
    os_unfair_lock_lock(&gActionLock);
    if (gActionCount == kLMLStatusActionQueueCapacity) {
        gActionHead = (gActionHead + 1) % kLMLStatusActionQueueCapacity;
        gActionCount -= 1;
    }
    int tail = (gActionHead + gActionCount) % kLMLStatusActionQueueCapacity;
    gActionQueue[tail] = action;
    gActionCount += 1;
    os_unfair_lock_unlock(&gActionLock);
}

static int LMLPopAction(void) {
    os_unfair_lock_lock(&gActionLock);
    if (gActionCount == 0) {
        os_unfair_lock_unlock(&gActionLock);
        return LMLStatusActionNone;
    }
    int action = gActionQueue[gActionHead];
    gActionHead = (gActionHead + 1) % kLMLStatusActionQueueCapacity;
    gActionCount -= 1;
    os_unfair_lock_unlock(&gActionLock);
    return action;
}

static void LMLClearActions(void) {
    os_unfair_lock_lock(&gActionLock);
    gActionHead = 0;
    gActionCount = 0;
    os_unfair_lock_unlock(&gActionLock);
}

@interface LMLStatusController : NSObject
- (void)onOpen:(id)sender;
- (void)onBackupNow:(id)sender;
- (void)onTogglePause:(id)sender;
- (void)onPauseOneHour:(id)sender;
- (void)onPauseUntilTomorrow:(id)sender;
- (void)onQuit:(id)sender;
@end

@implementation LMLStatusController

- (void)onOpen:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionOpen);
    @try {
        NSApplication *app = [NSApplication sharedApplication];
        if (app != nil) {
            [app activateIgnoringOtherApps:YES];
        }
    } @catch (__unused NSException *exception) {
        // Activation is best-effort; the queued action still reaches Rust.
    }
}

- (void)onBackupNow:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionBackupNow);
}

- (void)onTogglePause:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionTogglePause);
}

- (void)onPauseOneHour:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionPauseOneHour);
}

- (void)onPauseUntilTomorrow:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionPauseUntilTomorrow);
}

- (void)onQuit:(id)sender {
    (void)sender;
    LMLPushAction(LMLStatusActionQuit);
}

@end

static int LMLCreateOnMain(void) {
    @try {
        if (gStatusItem != nil) {
            LMLClearError();
            return 0;
        }
        NSStatusBar *bar = [NSStatusBar systemStatusBar];
        if (bar == nil) {
            LMLSetError(@"status bar is unavailable");
            return -1;
        }
        NSStatusItem *item = [bar statusItemWithLength:NSVariableStatusItemLength];
        if (item == nil) {
            LMLSetError(@"could not allocate a status item");
            return -1;
        }
        NSImage *initialIcon = LMLStatusIcon(0);
        if (initialIcon != nil) {
            item.button.image = initialIcon;
            item.button.imagePosition = NSImageOnly;
            item.button.title = @"";
        } else {
            item.button.title = @"Limnium";
        }
        item.button.toolTip = @"Limnium";

        if (gController == nil) {
            gController = [[LMLStatusController alloc] init];
        }
        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Limnium"];
        menu.autoenablesItems = NO;

        gStatusLineItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
        gStatusLineItem.enabled = NO;

        gOpenItem = [[NSMenuItem alloc] initWithTitle:@"Open Limnium"
                                               action:@selector(onOpen:)
                                        keyEquivalent:@""];
        gOpenItem.target = gController;

        gBackupItem = [[NSMenuItem alloc] initWithTitle:@"Back Up Now"
                                                 action:@selector(onBackupNow:)
                                          keyEquivalent:@""];
        gBackupItem.target = gController;

        gPauseItem = [[NSMenuItem alloc] initWithTitle:@"Pause"
                                                action:@selector(onTogglePause:)
                                         keyEquivalent:@""];
        gPauseItem.target = gController;

        gPauseOneHourItem = [[NSMenuItem alloc] initWithTitle:@"Pause for 1 hour"
                                                       action:@selector(onPauseOneHour:)
                                                keyEquivalent:@""];
        gPauseOneHourItem.target = gController;

        gPauseUntilTomorrowItem = [[NSMenuItem alloc] initWithTitle:@"Pause until tomorrow"
                                                            action:@selector(onPauseUntilTomorrow:)
                                                     keyEquivalent:@""];
        gPauseUntilTomorrowItem.target = gController;

        gProgressItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
        gProgressItem.enabled = NO;
        gProgressItem.hidden = YES;

        gQuitItem = [[NSMenuItem alloc] initWithTitle:@"Quit Limnium"
                                               action:@selector(onQuit:)
                                        keyEquivalent:@""];
        gQuitItem.target = gController;

        [menu addItem:gStatusLineItem];
        [menu addItem:gOpenItem];
        [menu addItem:gBackupItem];
        [menu addItem:gPauseItem];
        [menu addItem:gPauseOneHourItem];
        [menu addItem:gPauseUntilTomorrowItem];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:gProgressItem];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:gQuitItem];
        item.menu = menu;
        gStatusItem = item;
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"status item creation raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

static int LMLDestroyOnMain(void) {
    @try {
        if (gStatusItem != nil) {
            [[NSStatusBar systemStatusBar] removeStatusItem:gStatusItem];
        }
        gStatusItem = nil;
        gStatusLineItem = nil;
        gOpenItem = nil;
        gBackupItem = nil;
        gPauseItem = nil;
        gPauseOneHourItem = nil;
        gPauseUntilTomorrowItem = nil;
        gProgressItem = nil;
        gQuitItem = nil;
        LMLClearActions();
        LMLClearError();
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"status item removal raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

int limnium_status_abi_version(void) {
    return kLMLStatusAbiVersion;
}

int limnium_status_available(void) {
    return LMLRunOnMainSync(^int(void) {
        @try {
            if ([NSStatusBar systemStatusBar] == nil) {
                LMLSetError(@"status bar is unavailable");
                return 0;
            }
            LMLClearError();
            return 1;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"status bar probe raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

int limnium_status_create(void) {
    return LMLRunOnMainSync(^int(void) {
        return LMLCreateOnMain();
    });
}

int limnium_status_destroy(void) {
    return LMLRunOnMainSync(^int(void) {
        return LMLDestroyOnMain();
    });
}

int limnium_status_update(const char *title, const char *status_line, const char *progress_line,
                          const char *tooltip, int flags) {
    NSString *titleString = @"Limnium";
    if (title != NULL && title[0] != '\0') {
        titleString = [NSString stringWithUTF8String:title];
        if (titleString == nil) {
            LMLSetError(@"title is not valid UTF-8");
            return -3;
        }
    }
    NSString *statusString = @"";
    if (status_line != NULL) {
        statusString = [NSString stringWithUTF8String:status_line];
        if (statusString == nil) {
            LMLSetError(@"status line is not valid UTF-8");
            return -3;
        }
    }
    NSString *progressString = @"";
    if (progress_line != NULL) {
        progressString = [NSString stringWithUTF8String:progress_line];
        if (progressString == nil) {
            LMLSetError(@"progress line is not valid UTF-8");
            return -3;
        }
    }
    NSString *tooltipString = @"";
    if (tooltip != NULL) {
        tooltipString = [NSString stringWithUTF8String:tooltip];
        if (tooltipString == nil) {
            LMLSetError(@"tooltip is not valid UTF-8");
            return -3;
        }
    }
    if (tooltipString.length == 0) {
        tooltipString = titleString;
    }
    titleString = [titleString copy];
    statusString = [statusString copy];
    progressString = [progressString copy];
    tooltipString = [tooltipString copy];

    return LMLRunOnMainSync(^int(void) {
        @try {
            if (gStatusItem == nil) {
                LMLSetError(@"status item has not been created");
                return -1;
            }
            BOOL paused = (flags & LMLStatusFlagPaused) != 0;
            BOOL backingUp = (flags & LMLStatusFlagBackingUp) != 0;
            NSImage *icon = LMLStatusIcon(flags);
            if (icon != nil) {
                gStatusItem.button.image = icon;
                gStatusItem.button.imagePosition = NSImageOnly;
                gStatusItem.button.title = @"";
                gStatusItem.button.accessibilityLabel = titleString;
            } else {
                gStatusItem.button.title = titleString;
            }
            gStatusItem.button.toolTip = tooltipString;
            gStatusLineItem.title = statusString.length == 0 ? titleString : statusString;
            gPauseItem.title = paused ? @"Resume" : @"Pause";
            gProgressItem.title = progressString;
            gProgressItem.hidden = !backingUp || progressString.length == 0;
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"status update raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

int limnium_status_take_action(void) {
    return LMLPopAction();
}

int limnium_status_set_dock_visible(int visible) {
    return LMLRunOnMainSync(^int(void) {
        @try {
            NSApplication *app = [NSApplication sharedApplication];
            if (app == nil) {
                LMLSetError(@"NSApplication is unavailable");
                return -1;
            }
            NSApplicationActivationPolicy policy =
                visible ? NSApplicationActivationPolicyRegular
                        : NSApplicationActivationPolicyAccessory;
            if (![app setActivationPolicy:policy]) {
                LMLSetError(@"setActivationPolicy failed");
                return -2;
            }
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"setActivationPolicy raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

const char *limnium_status_last_error(void) {
    return gLastError;
}
