//
// LimniumFileProviderIPC.m — vault path resolution and JSON-line daemon IPC
// for the Limnium Finder File Provider extension (#161).
//

#import "LimniumFileProviderIPC.h"

#import <errno.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <sys/un.h>
#import <unistd.h>

NSString * const LMFPIPCErrorDomain = @"org.limnium.fileprovider.ipc";

static NSError *LMFPIPCMakeError(LMFPIPCErrorCode code, NSString *message) {
    return [NSError errorWithDomain:LMFPIPCErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSString *LMFPTrimmed(NSString *value) {
    if (![value isKindOfClass:[NSString class]]) {
        return @"";
    }
    return [value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static NSString *LMFPHomeDirectory(void) {
    NSString *home = NSHomeDirectory();
    return home.length > 0 ? home : @"/";
}

static NSString *LMFPExpandTilde(NSString *path) {
    if ([path isEqualToString:@"~"]) {
        return LMFPHomeDirectory();
    }
    if ([path hasPrefix:@"~/"]) {
        return [LMFPHomeDirectory() stringByAppendingPathComponent:[path substringFromIndex:2]];
    }
    return path;
}

static NSString *LMFPEnvPath(NSString *name) {
    const char *raw = getenv(name.UTF8String);
    if (raw == NULL) {
        return @"";
    }
    return LMFPTrimmed([NSString stringWithUTF8String:raw]);
}

NSString *LMFPVaultPath(void) {
    NSString *envVault = LMFPEnvPath(@"LIMNIUM_VAULT");
    if (envVault.length > 0) {
        return LMFPExpandTilde(envVault);
    }

    NSString *prefsPath = LMFPEnvPath(@"LIMNIUM_APP_PREFS");
    if (prefsPath.length == 0) {
        prefsPath = [LMFPHomeDirectory() stringByAppendingPathComponent:
            @".limnium/app-settings.json"];
    } else {
        prefsPath = LMFPExpandTilde(prefsPath);
    }
    NSData *prefsData = [NSData dataWithContentsOfFile:prefsPath];
    if (prefsData.length > 0) {
        id parsed = [NSJSONSerialization JSONObjectWithData:prefsData options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            id vault = ((NSDictionary *)parsed)[@"vault_path"];
            if ([vault isKindOfClass:[NSString class]]) {
                NSString *trimmed = LMFPTrimmed(vault);
                if (trimmed.length > 0) {
                    return LMFPExpandTilde(trimmed);
                }
            }
        }
    }

    return [LMFPHomeDirectory() stringByAppendingPathComponent:@".limnium/vault"];
}

static BOOL LMFPWriteAll(int fd, const uint8_t *bytes, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = write(fd, bytes + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return NO;
        }
        if (written == 0) {
            return NO;
        }
        offset += (size_t)written;
    }
    return YES;
}

id LMFPIPCRequestForVaultWithTimeout(NSString *vault,
                                     NSDictionary<NSString *, id> *request,
                                     int timeoutSecs,
                                     NSError **error) {
    if (![NSJSONSerialization isValidJSONObject:request]) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorProtocol, @"IPC request is not valid JSON");
        }
        return nil;
    }
    NSError *jsonError = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:request options:0 error:&jsonError];
    if (!json) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorProtocol,
                [NSString stringWithFormat:@"cannot serialize IPC request: %@",
                    jsonError.localizedDescription ?: @"unknown error"]);
        }
        return nil;
    }

    if (![vault isKindOfClass:[NSString class]] || vault.length == 0) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                @"Limnium vault path is empty");
        }
        return nil;
    }
    NSString *socketPath = [vault stringByAppendingPathComponent:@"limniumd.sock"];
    const char *socketRep = socketPath.fileSystemRepresentation;
    if (socketRep == NULL || strlen(socketRep) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                @"Limnium vault socket path is too long or invalid");
        }
        return nil;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                [NSString stringWithFormat:@"cannot create IPC socket: %s", strerror(errno)]);
        }
        return nil;
    }

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, socketRep, sizeof(address.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        int saved = errno;
        close(fd);
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                [NSString stringWithFormat:@"Limnium daemon is unreachable at %@: %s",
                    socketPath, strerror(saved)]);
        }
        return nil;
    }

    struct timeval timeout;
    timeout.tv_sec = timeoutSecs > 0 ? timeoutSecs : 1;
    timeout.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    NSMutableData *requestLine = [json mutableCopy];
    const uint8_t newline = '\n';
    [requestLine appendBytes:&newline length:1];
    if (!LMFPWriteAll(fd, requestLine.bytes, requestLine.length)) {
        int saved = errno;
        close(fd);
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                [NSString stringWithFormat:@"cannot write to Limnium daemon: %s", strerror(saved)]);
        }
        return nil;
    }

    NSMutableData *response = [NSMutableData data];
    BOOL sawNewline = NO;
    uint8_t buffer[4096];
    while (!sawNewline) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            close(fd);
            if (error) {
                BOOL timedOut = (saved == EAGAIN || saved == EWOULDBLOCK);
                *error = LMFPIPCMakeError(timedOut ? LMFPIPCErrorTimeout : LMFPIPCErrorUnreachable,
                    [NSString stringWithFormat:@"cannot read from Limnium daemon: %s",
                        strerror(saved)]);
            }
            return nil;
        }
        if (count == 0) {
            break;
        }
        const uint8_t *chunk = buffer;
        const uint8_t *newlinePos = memchr(chunk, '\n', (size_t)count);
        if (newlinePos != NULL) {
            [response appendBytes:chunk length:(NSUInteger)(newlinePos - chunk)];
            sawNewline = YES;
        } else {
            [response appendBytes:chunk length:(NSUInteger)count];
        }
    }
    close(fd);

    if (response.length == 0) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorUnreachable,
                @"Limnium daemon closed the connection without a reply");
        }
        return nil;
    }

    NSError *parseError = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:response options:0 error:&parseError];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorProtocol,
                [NSString stringWithFormat:@"limniumd reply is not a JSON object: %@",
                    parseError.localizedDescription ?: @"malformed reply"]);
        }
        return nil;
    }
    NSDictionary *reply = (NSDictionary *)parsed;
    id ok = reply[@"ok"];
    if (![ok isKindOfClass:[NSNumber class]] || ![ok boolValue]) {
        id daemonError = reply[@"error"];
        NSString *message = [daemonError isKindOfClass:[NSString class]]
            && [(NSString *)daemonError length] > 0
            ? (NSString *)daemonError
            : @"limniumd returned an error";
        if (error) {
            *error = LMFPIPCMakeError(LMFPIPCErrorDaemon, message);
        }
        return nil;
    }
    id result = reply[@"result"];
    if (result == nil || result == [NSNull null]) {
        return @{};
    }
    return result;
}

id LMFPIPCRequest(NSDictionary<NSString *, id> *request, NSError **error) {
    return LMFPIPCRequestForVaultWithTimeout(LMFPVaultPath(), request, 600, error);
}

NSString *LMFPBase64URLEncode(NSString *text) {
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (data == nil) {
        return @"";
    }
    NSString *encoded = [data base64EncodedStringWithOptions:0];
    encoded = [encoded stringByReplacingOccurrencesOfString:@"+" withString:@"-"];
    encoded = [encoded stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    encoded = [encoded stringByReplacingOccurrencesOfString:@"=" withString:@""];
    return encoded;
}

NSString *LMFPBase64URLDecode(NSString *encoded) {
    if (![encoded isKindOfClass:[NSString class]] || encoded.length == 0) {
        return nil;
    }
    if (encoded.length % 4 == 1) {
        return nil;
    }
    NSMutableString *base64 = [encoded mutableCopy];
    [base64 replaceOccurrencesOfString:@"-" withString:@"+"
                                options:0 range:NSMakeRange(0, base64.length)];
    [base64 replaceOccurrencesOfString:@"_" withString:@"/"
                                options:0 range:NSMakeRange(0, base64.length)];
    while (base64.length % 4 != 0) {
        [base64 appendString:@"="];
    }
    NSData *data = [[NSData alloc] initWithBase64EncodedString:base64 options:0];
    if (data == nil) {
        return nil;
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}
