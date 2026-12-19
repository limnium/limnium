// LimniumQuickLook.m — thin C ABI shim over macOS Quick Look
// (QLPreviewView hosted in a small NSPanel), compiled by
// scripts/package-macos-app.sh into Contents/Frameworks/LimniumQuickLook.dylib
// and loaded at runtime by limnium-app/src/quicklook.rs via dlopen().
//
// One reusable panel hosts a QLPreviewView. preview() validates the path,
// assigns the file URL as the previewItem (NSURL conforms to QLPreviewItem),
// refreshes it, and orders the panel front. Repeated preview() calls update
// the same panel; close() tears it down. Missing paths, unavailable Quick
// Look classes, and raised AppKit exceptions return negative codes instead
// of crashing. AppKit work is marshalled to the main thread (dispatch_sync
// when called from another thread) and each thread carries its own
// last-error buffer.
//
// Return convention: 0 on success, 1 from available()/can_preview()/
// abi_version(), negative on failure with a human-readable explanation in
// limnium_quicklook_last_error().

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <QuickLookUI/QuickLookUI.h>
#import <dispatch/dispatch.h>

static const int kLMLQuickLookAbiVersion = 1;

static _Thread_local char gLastError[1024];

static NSPanel *gPanel = nil;
static QLPreviewView *gPreviewView = nil;
static NSString *gCurrentPath = nil;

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

static void LMLCloseOnMain(void) {
    if (gPreviewView != nil) {
        @try {
            [gPreviewView close];
        } @catch (__unused NSException *exception) {
            // Closing a preview view is best-effort during teardown.
        }
        gPreviewView.previewItem = nil;
        gPreviewView = nil;
    }
    if (gPanel != nil) {
        [gPanel orderOut:nil];
        gPanel = nil;
    }
    gCurrentPath = nil;
}

static int LMLEnsurePanelOnMain(void) {
    if (gPanel != nil && gPreviewView != nil) {
        return 0;
    }
    @try {
        // A command-line process without NSApplication cannot host a window;
        // sharedApplication creates the minimum process state needed.
        (void)[NSApplication sharedApplication];
        NSRect frame = NSMakeRect(0, 0, 720, 520);
        NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                  NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable;
        NSPanel *panel = [[NSPanel alloc] initWithContentRect:frame
                                                    styleMask:style
                                                      backing:NSBackingStoreBuffered
                                                        defer:NO];
        if (panel == nil) {
            LMLSetError(@"could not allocate the Quick Look panel");
            return -1;
        }
        panel.title = @"Quick Look";
        panel.releasedWhenClosed = NO;
        panel.hidesOnDeactivate = NO;
        QLPreviewView *view = [[QLPreviewView alloc] initWithFrame:panel.contentView.bounds
                                                             style:QLPreviewViewStyleNormal];
        if (view == nil) {
            LMLSetError(@"could not allocate QLPreviewView");
            return -1;
        }
        view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        // The panel is reused across previews; close it explicitly in
        // limnium_quicklook_close() instead of on every window close.
        view.shouldCloseWithWindow = NO;
        [panel.contentView addSubview:view];
        [panel center];
        gPanel = panel;
        gPreviewView = view;
        return 0;
    } @catch (NSException *exception) {
        LMLSetErrorWithFormat(@"Quick Look panel creation raised %@: %@", exception.name,
                              exception.reason);
        return -2;
    }
}

int limnium_quicklook_abi_version(void) {
    return kLMLQuickLookAbiVersion;
}

int limnium_quicklook_available(void) {
    return LMLRunOnMainSync(^int(void) {
        @try {
            if (NSClassFromString(@"QLPreviewView") == Nil) {
                LMLSetError(@"Quick Look UI is not available in this process");
                return 0;
            }
            LMLClearError();
            return 1;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"Quick Look probe raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

int limnium_quicklook_can_preview(const char *path) {
    if (path == NULL || path[0] == '\0') {
        LMLSetError(@"path is empty");
        return 0;
    }
    NSString *pathString = [NSString stringWithUTF8String:path];
    if (pathString == nil) {
        LMLSetError(@"path is not valid UTF-8");
        return -3;
    }
    pathString = [pathString copy];
    return LMLRunOnMainSync(^int(void) {
        @try {
            if (NSClassFromString(@"QLPreviewView") == Nil) {
                LMLSetError(@"Quick Look UI is not available in this process");
                return 0;
            }
            NSFileManager *manager = [NSFileManager defaultManager];
            BOOL isDirectory = NO;
            if (![manager fileExistsAtPath:pathString isDirectory:&isDirectory]) {
                LMLSetErrorWithFormat(@"path does not exist: %@", pathString);
                return 0;
            }
            if (![manager isReadableFileAtPath:pathString]) {
                LMLSetErrorWithFormat(@"path is not readable: %@", pathString);
                return 0;
            }
            LMLClearError();
            return 1;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"Quick Look availability check raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

int limnium_quicklook_preview(const char *path) {
    if (path == NULL || path[0] == '\0') {
        LMLSetError(@"path is empty");
        return -3;
    }
    NSString *pathString = [NSString stringWithUTF8String:path];
    if (pathString == nil) {
        LMLSetError(@"path is not valid UTF-8");
        return -3;
    }
    pathString = [pathString copy];
    return LMLRunOnMainSync(^int(void) {
        @try {
            if (NSClassFromString(@"QLPreviewView") == Nil) {
                LMLSetError(@"Quick Look UI is not available in this process");
                return -1;
            }
            NSFileManager *manager = [NSFileManager defaultManager];
            BOOL isDirectory = NO;
            if (![manager fileExistsAtPath:pathString isDirectory:&isDirectory]) {
                LMLSetErrorWithFormat(@"path does not exist: %@", pathString);
                return -4;
            }
            if (![manager isReadableFileAtPath:pathString]) {
                LMLSetErrorWithFormat(@"path is not readable: %@", pathString);
                return -4;
            }
            int ensured = LMLEnsurePanelOnMain();
            if (ensured != 0) {
                return ensured;
            }
            NSURL *url = [NSURL fileURLWithPath:pathString];
            if (url == nil) {
                LMLSetErrorWithFormat(@"cannot build a file URL for %@", pathString);
                return -4;
            }
            gPreviewView.previewItem = url;
            [gPreviewView refreshPreviewItem];
            gCurrentPath = pathString;
            [gPanel makeKeyAndOrderFront:nil];
            @try {
                NSApplication *app = [NSApplication sharedApplication];
                if (app != nil) {
                    [app activateIgnoringOtherApps:YES];
                }
            } @catch (__unused NSException *exception) {
                // Activation is best-effort; the preview panel is still shown.
            }
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"Quick Look preview raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

int limnium_quicklook_close(void) {
    return LMLRunOnMainSync(^int(void) {
        @try {
            LMLCloseOnMain();
            LMLClearError();
            return 0;
        } @catch (NSException *exception) {
            LMLSetErrorWithFormat(@"Quick Look close raised %@: %@", exception.name,
                                  exception.reason);
            return -2;
        }
    });
}

const char *limnium_quicklook_last_error(void) {
    return gLastError;
}
