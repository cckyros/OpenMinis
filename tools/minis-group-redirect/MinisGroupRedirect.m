// MinisGroupRedirect.dylib
//
// Runtime App Group redirect for enterprise-signed Minis builds.
//
// The app hardcodes "group.com.openminis.app" but the signing profile only
// provisions a different group (e.g. "group.fumeijun.top"). This dylib is
// injected into Minis.app and each appex and intercepts the two APIs that
// consume the group identifier:
//
//   -[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]
//   -[NSUserDefaults initWithSuiteName:]
//
// Design: PREFER ORIGINAL, FALL BACK ON FAILURE.
//   containerURL: call the original group first; only when it returns nil
//   (group not in this signature's profile) retry with configured fallbacks.
//   This makes the dylib harmless if ever injected into an official build —
//   the original group resolves and nothing is rewritten.
//
//   initWithSuiteName: gives no failure signal, so the rewrite is gated by a
//   one-time probe: if the original group's containerURL resolves, suites are
//   left alone; otherwise app-group suite names are rewritten to the first
//   configured fallback.
//
// Configuration: optional MinisRedirect.plist at the .app bundle root:
//   { "GroupFallbacks": { "group.com.openminis.app": ["group.fumeijun.top"] } }
// When absent, a built-in default mapping for the current signing cert applies.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kDefaultSourceGroup = @"group.com.openminis.app";
static NSString *const kDefaultFallbackGroup = @"group.fumeijun.top";

static NSDictionary<NSString *, NSArray<NSString *> *> *g_fallbacks;
static BOOL g_origGroupProbeDone;
static BOOL g_origGroupAvailable;
static NSURL *(*g_origContainerURL)(id, SEL, NSString *);
static id (*g_origInitSuite)(id, SEL, NSString *);

static void minisLoadFallbacks(void) {
    NSString *path = [[NSBundle mainBundle] pathForResource:@"MinisRedirect" ofType:@"plist"];
    NSDictionary *root = path ? [NSDictionary dictionaryWithContentsOfFile:path] : nil;
    id map = [root isKindOfClass:[NSDictionary class]] ? root[@"GroupFallbacks"] : nil;
    NSMutableDictionary<NSString *, NSArray<NSString *> *> *out = [NSMutableDictionary dictionary];
    if ([map isKindOfClass:[NSDictionary class]]) {
        for (NSString *key in (NSDictionary *)map) {
            id value = ((NSDictionary *)map)[key];
            if ([value isKindOfClass:[NSString class]]) value = @[value];
            if ([value isKindOfClass:[NSArray class]]) {
                NSMutableArray<NSString *> *clean = [NSMutableArray array];
                for (id item in (NSArray *)value) {
                    if ([item isKindOfClass:[NSString class]] && ((NSString *)item).length) {
                        [clean addObject:item];
                    }
                }
                if (clean.count) out[key] = [clean copy];
            }
        }
    }
    if (!out[kDefaultSourceGroup]) {
        out[kDefaultSourceGroup] = @[kDefaultFallbackGroup];
    }
    g_fallbacks = [out copy];
}

static BOOL minisOrigGroupAvailable(void) {
    if (!g_origGroupProbeDone) {
        g_origGroupProbeDone = YES;
        if (g_origContainerURL) {
            NSURL *u = g_origContainerURL(
                [NSFileManager defaultManager],
                @selector(containerURLForSecurityApplicationGroupIdentifier:),
                kDefaultSourceGroup);
            g_origGroupAvailable = (u != nil);
        }
    }
    return g_origGroupAvailable;
}

static NSURL *minisContainerURLHook(id self, SEL _cmd, NSString *groupID) {
    NSURL *result = g_origContainerURL(self, _cmd, groupID);
    if (result == nil && [groupID isKindOfClass:[NSString class]] && groupID.length) {
        for (NSString *alt in g_fallbacks[groupID]) {
            if ([alt isEqualToString:groupID]) continue;
            result = g_origContainerURL(self, _cmd, alt);
            if (result != nil) break;
        }
    }
    return result;
}

static id minisInitSuiteHook(id self, SEL _cmd, NSString *suiteName) {
    if ([suiteName isKindOfClass:[NSString class]] && suiteName.length && !minisOrigGroupAvailable()) {
        NSArray<NSString *> *alts = g_fallbacks[suiteName];
        if (alts.count) suiteName = alts.firstObject;
    }
    return g_origInitSuite(self, _cmd, suiteName);
}

__attribute__((constructor))
static void minisGroupRedirectInstall(void) {
    @autoreleasepool {
        minisLoadFallbacks();

        Method m1 = class_getInstanceMethod(
            objc_getClass("NSFileManager"),
            @selector(containerURLForSecurityApplicationGroupIdentifier:));
        if (m1) {
            IMP old = method_setImplementation(m1, (IMP)minisContainerURLHook);
            g_origContainerURL = (NSURL *(*)(id, SEL, NSString *))old;
        }

        Method m2 = class_getInstanceMethod(
            objc_getClass("NSUserDefaults"),
            @selector(initWithSuiteName:));
        if (m2) {
            IMP old = method_setImplementation(m2, (IMP)minisInitSuiteHook);
            g_origInitSuite = (id (*)(id, SEL, NSString *))old;
        }
    }
}
