// LimniumKeychain.m — thin C ABI shim over macOS Keychain generic-password
// APIs (Security.framework), compiled by scripts/package-macos-app.sh into
// Contents/Frameworks/LimniumKeychain.dylib and loaded at runtime by
// limnium-core/src/credentials.rs via dlopen(). No link-time dependency on
// Security.framework is needed by the Cargo build.
//
// Items are generic passwords keyed by (service, account):
//   kSecClassGenericPassword, kSecAttrService = service,
//   kSecAttrAccount = account.
// New items use kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly so a
// background daemon can read them after the first unlock and they are never
// synced to iCloud.
//
// Every entry point is thread-safe (Security.framework item calls are
// thread-safe; last-error text is thread-local). Return convention:
//   0 success / found / deleted, 1 not found, negative error with a
//   human-readable explanation in limnium_keychain_last_error().
// Values are copied into a malloc'd buffer owned by the caller and released
// with limnium_keychain_free().

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <malloc/malloc.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

static const int kLMLKeychainAbiVersion = 1;

static _Thread_local char gLastError[1024];

static void LMLClearError(void) {
    gLastError[0] = '\0';
}

static void LMLSetError(NSString *message) {
    const char *utf8 = message.UTF8String ?: "";
    snprintf(gLastError, sizeof(gLastError), "%s", utf8);
}

static void LMLSetErrorWithOSStatus(NSString *prefix, OSStatus status) {
    CFStringRef cfMessage = SecCopyErrorMessageString(status, NULL);
    NSString *detail = nil;
    if (cfMessage != NULL) {
        detail = (__bridge_transfer NSString *)cfMessage;
    } else {
        detail = @"unknown error";
    }
    LMLSetError([NSString stringWithFormat:@"%@: %@ (%d)", prefix, detail, (int)status]);
}

static NSDictionary *LMLBaseQuery(NSString *service, NSString *account) {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
    };
}

static BOOL LMLDecodeArgs(const char *service, const char *account, NSString **serviceString,
                          NSString **accountString) {
    if (service == NULL || account == NULL) {
        LMLSetError(@"service and account must not be NULL");
        return NO;
    }
    NSString *decodedService = [NSString stringWithUTF8String:service];
    NSString *decodedAccount = [NSString stringWithUTF8String:account];
    if (decodedService == nil || decodedAccount == nil) {
        LMLSetError(@"service or account is not valid UTF-8");
        return NO;
    }
    if (decodedService.length == 0 || decodedAccount.length == 0) {
        LMLSetError(@"service and account must not be empty");
        return NO;
    }
    *serviceString = decodedService;
    *accountString = decodedAccount;
    return YES;
}

int limnium_keychain_abi_version(void) {
    return kLMLKeychainAbiVersion;
}

int limnium_keychain_get(const char *service, const char *account, unsigned char **out_data,
                         size_t *out_len) {
    if (out_data == NULL || out_len == NULL) {
        LMLSetError(@"out_data and out_len must not be NULL");
        return -3;
    }
    *out_data = NULL;
    *out_len = 0;
    NSString *serviceString = nil;
    NSString *accountString = nil;
    if (!LMLDecodeArgs(service, account, &serviceString, &accountString)) {
        return -3;
    }
    NSMutableDictionary *query = [LMLBaseQuery(serviceString, accountString) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecItemNotFound) {
        LMLClearError();
        return 1;
    }
    if (status != errSecSuccess) {
        LMLSetErrorWithOSStatus(@"keychain lookup failed", status);
        return -1;
    }
    if (result == NULL) {
        LMLSetError(@"keychain returned no data");
        return -1;
    }
    id item = (__bridge_transfer id)result;
    if (![item isKindOfClass:[NSData class]]) {
        LMLSetError(@"keychain returned an unexpected item type");
        return -1;
    }
    NSData *data = (NSData *)item;
    NSUInteger length = data.length;
    if (length == 0) {
        LMLClearError();
        return 0;
    }
    unsigned char *buffer = malloc(length);
    if (buffer == NULL) {
        LMLSetError(@"out of memory");
        return -2;
    }
    memcpy(buffer, data.bytes, length);
    *out_data = buffer;
    *out_len = (size_t)length;
    LMLClearError();
    return 0;
}

void limnium_keychain_free(void *buffer) {
    if (buffer != NULL) {
        memset(buffer, 0, malloc_size(buffer));
        free(buffer);
    }
}

int limnium_keychain_set(const char *service, const char *account, const unsigned char *data,
                         size_t length) {
    if (data == NULL && length > 0) {
        LMLSetError(@"secret data must not be NULL");
        return -3;
    }
    NSString *serviceString = nil;
    NSString *accountString = nil;
    if (!LMLDecodeArgs(service, account, &serviceString, &accountString)) {
        return -3;
    }
    NSData *secretData = length == 0 ? [NSData data] : [NSData dataWithBytes:data length:length];
    NSDictionary *query = LMLBaseQuery(serviceString, accountString);
    NSDictionary *changes = @{(__bridge id)kSecValueData: secretData};
    OSStatus status =
        SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)changes);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *attributes = [query mutableCopy];
        attributes[(__bridge id)kSecValueData] = secretData;
        attributes[(__bridge id)kSecAttrAccessible] =
            (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        attributes[(__bridge id)kSecAttrLabel] = @"Limnium credential";
        status = SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
    }
    if (status != errSecSuccess) {
        LMLSetErrorWithOSStatus(@"keychain store failed", status);
        return -1;
    }
    LMLClearError();
    return 0;
}

int limnium_keychain_delete(const char *service, const char *account) {
    NSString *serviceString = nil;
    NSString *accountString = nil;
    if (!LMLDecodeArgs(service, account, &serviceString, &accountString)) {
        return -3;
    }
    NSDictionary *query = LMLBaseQuery(serviceString, accountString);
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
    if (status == errSecItemNotFound) {
        LMLClearError();
        return 1;
    }
    if (status != errSecSuccess) {
        LMLSetErrorWithOSStatus(@"keychain delete failed", status);
        return -1;
    }
    LMLClearError();
    return 0;
}

const char *limnium_keychain_last_error(void) {
    return gLastError;
}
