#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
@protocol ArmorPolicyControl
- (void)replacePolicy:(NSData *)envelope reply:(void (^)(BOOL accepted, NSString *status))reply;
@end
NS_ASSUME_NONNULL_END
