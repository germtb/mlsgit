#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

// Prompt macOS Touch ID / Apple Watch / device owner authentication (works on unsigned binaries).
// Returns 0 on success, 1 on failure or user cancellation.
int mlsgit_macos_authenticate(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *error = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;
        if (![ctx canEvaluatePolicy:policy error:&error]) {
            return 1;
        }

        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"Unlock mlsgit repository keys";

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int result = 1;
        [ctx evaluatePolicy:policy
            localizedReason:reason
                      reply:^(BOOL success, NSError *evalError) {
                          (void)evalError;
                          result = success ? 0 : 1;
                          dispatch_semaphore_signal(sem);
                      }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        return result;
    }
}
