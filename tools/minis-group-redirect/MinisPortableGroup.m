// MinisPortableGroup.dylib
//
// Runtime compatibility shim for enterprise/third-party-signed Minis builds.
// Reimplements the approach of the reference MinisPortableGroup.dylib:
//
// 1) App Group redirect — the app hardcodes "group.com.openminis.app" (and a
//    legacy "group.c62c547e05ec8894.1"), but the signing profile provisions a
//    different group. Instead of hardcoding a fallback, this dylib reads the
//    process's REAL entitled groups at runtime via
//    SecTaskCopyValueForEntitlement(@"com.apple.security.application-groups"),
//    validates each candidate through the original containerURL API, and
//    redirects managed group IDs to the selected one. When NO group container
//    is provisioned at all, it falls back to a local directory so the main
//    app's file features keep working (degraded: not shared with appexes).
//
//    Intercepted APIs (same two the app uses):
//      -[NSFileManager containerURLForSecurityApplicationGroupIdentifier:]
//      -[NSUserDefaults initWithSuiteName:]
//
// 2) UIDocumentPickerViewController compatibility — the resigned build's
//    custom UTType declarations (.minisbak) may not resolve inside the picker,
//    and the chat attachment picker needs copy semantics plus a broadened
//    type list. Hooks the three open-mode initializers. Folder pickers are
//    forced to open IN PLACE (asCopy=NO) so the security-scoped URL can be
//    turned into a bookmark for external-folder mounts.
//
// Deliberately omitted vs. the reference build: the viewDidAppear alert and
// the MinisPickerDiagnostics.txt logging — no UI prompts, no log file.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

// SecTask SPI — exported by Security.framework but absent from public headers.
typedef const struct __SecTask *SecTaskRef;
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task,
                                              CFStringRef entitlement,
                                              CFErrorRef *error);

// MARK: - Constants

static NSString *const kManagedGroupA = @"group.com.openminis.app";
static NSString *const kManagedGroupB = @"group.c62c547e05ec8894.1";
static NSString *const kEntitlementKey = @"com.apple.security.application-groups";

static NSString *const kBackupTypeID1 = @"com.openminis.app.minisbak";
static NSString *const kBackupTypeID2 = @"com.openminis.app.sideload.minisbak";
static NSString *const kMinisbakExtension = @"minisbak";
static NSString *const kFolderTypeID = @"public.folder";

static NSString *const kLocalRootName = @"MinisPortableGroup";
static NSString *const kLegacyRootName = @"AppGroup";

// MARK: - Globals

static NSString *gSelectedGroup = nil;
static IMP gOrigContainer = NULL;
static IMP gOrigSuite = NULL;
static IMP gOrigPickerCopy = NULL;    // initForOpeningContentTypes:asCopy:
static IMP gOrigPickerTypes = NULL;   // initForOpeningContentTypes:
static IMP gOrigPickerLegacy = NULL;  // initWithDocumentTypes:inMode:

// MARK: - Small helpers

static inline id mpSend(id obj, SEL sel) {
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

/// Best-effort UTI string for a picker content-type element (UTType,
/// NSString, or anything responding to -identifier).
static NSString *mpTypeIdentifier(id type) {
    if ([type isKindOfClass:[UTType class]]) {
        return [(UTType *)type identifier];
    }
    if ([type isKindOfClass:[NSString class]]) {
        return type;
    }
    if ([type respondsToSelector:@selector(identifier)]) {
        id ident = mpSend(type, @selector(identifier));
        return [ident isKindOfClass:[NSString class]] ? ident : nil;
    }
    return nil;
}

// MARK: - Group selection

/// True when `group` looks like an app-group ID and its container actually
/// resolves to an existing, writable directory through the ORIGINAL API.
static BOOL mpGroupContainerValid(NSString *group) {
    if (![group isKindOfClass:[NSString class]]) return NO;
    if (![group hasPrefix:@"group."] || group.length < 7) return NO;
    if (!gOrigContainer) return NO;

    NSFileManager *fm = [NSFileManager defaultManager];
    SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
    NSURL *url = ((NSURL *(*)(id, SEL, NSString *))gOrigContainer)(fm, sel, group);
    if (![url isFileURL]) return NO;

    NSString *path = url.path;
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) return NO;
    return [fm isWritableFileAtPath:path];
}

/// Enumerate the app groups this process is actually entitled to.
static NSArray<NSString *> *mpEntitledGroups(void) {
    SecTaskRef task = SecTaskCreateFromSelf(NULL);
    if (!task) return nil;
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, (__bridge CFStringRef)kEntitlementKey, NULL);
    CFRelease(task);
    id groups = (__bridge_transfer id)value;
    return [groups isKindOfClass:[NSArray class]] ? groups : nil;
}

/// Two-pass selection: prefer the historically used group IDs, then accept
/// the first group.* that yields a real writable container.
static NSString *mpSelectGroup(void) {
    NSArray *groups = mpEntitledGroups();
    if (![groups isKindOfClass:[NSArray class]] || groups.count == 0) return nil;

    NSArray *preferred = @[kManagedGroupA, kManagedGroupB];
    for (id g in groups) {
        if ([preferred containsObject:g] && mpGroupContainerValid(g)) {
            return (NSString *)g;
        }
    }
    for (id g in groups) {
        if (mpGroupContainerValid(g)) return (NSString *)g;
    }
    return nil;
}

// MARK: - Local fallback roots

/// <Documents>/AppGroup — legacy location used by earlier portable builds.
static NSURL *mpExistingLegacyRoot(void) {
    NSURL *base = [[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    if (!base) return nil;
    NSURL *dir = [base URLByAppendingPathComponent:kLegacyRootName isDirectory:YES];
    if (!dir) return nil;
    NSString *path = dir.path;
    BOOL isDir = NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) return nil;
    return [fm isWritableFileAtPath:path] ? dir : nil;
}

/// <Application Support>/MinisPortableGroup — created on demand. Used when
/// the signature provisions no usable app group at all.
static NSURL *mpPrepareLocalRoot(void) {
    NSURL *legacy = mpExistingLegacyRoot();
    if (legacy) return legacy;

    NSURL *base = [[NSFileManager defaultManager]
        URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
    if (!base) return nil;
    NSURL *dir = [base URLByAppendingPathComponent:kLocalRootName isDirectory:YES];
    if (!dir) return nil;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;
    [fm createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:nil error:&error];
    if (error) return nil;

    NSString *path = dir.path;
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) return nil;
    return [fm isWritableFileAtPath:path] ? dir : nil;
}

// MARK: - Intercepted group IDs

static BOOL mpIsManagedGroup(NSString *groupID) {
    return [groupID isEqualToString:kManagedGroupA] ||
           [groupID isEqualToString:kManagedGroupB];
}

// MARK: - Swizzled implementations

static NSURL *mpContainerURLHook(id self, SEL _cmd, NSString *groupID) {
    if (![groupID isKindOfClass:[NSString class]] || !mpIsManagedGroup(groupID)) {
        return ((NSURL *(*)(id, SEL, NSString *))gOrigContainer)(self, _cmd, groupID);
    }

    // 1) legacy on-disk root wins if it already exists
    NSURL *legacy = mpExistingLegacyRoot();
    if (legacy) return legacy;

    // 2) selected group's real container, validated like the selector does
    if (gSelectedGroup.length && gOrigContainer) {
        NSFileManager *fm = [NSFileManager defaultManager];
        SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
        NSURL *url = ((NSURL *(*)(id, SEL, NSString *))gOrigContainer)(self, sel, gSelectedGroup);
        if ([url isFileURL]) {
            NSString *path = url.path;
            BOOL isDir = NO;
            if ([fm fileExistsAtPath:path isDirectory:&isDir] && isDir &&
                [fm isWritableFileAtPath:path]) {
                return url;
            }
        }
    }

    // 3) local fallback directory
    return mpPrepareLocalRoot();
}

static id mpInitSuiteHook(id self, SEL _cmd, NSString *suiteName) {
    if ([suiteName isKindOfClass:[NSString class]] && mpIsManagedGroup(suiteName) &&
        gSelectedGroup.length) {
        suiteName = gSelectedGroup;
    }
    return ((id (*)(id, SEL, NSString *))gOrigSuite)(self, _cmd, suiteName);
}

// MARK: - Picker content-type helpers

/// Backup (.minisbak) detection — superset of the reference logic: matches
/// the two custom UTType identifiers, the "minisbak" filename extension,
/// and plain NSString doc-type identifiers.
static BOOL mpIsBackupType(id type) {
    NSString *ident = mpTypeIdentifier(type);
    if (!ident.length) return NO;
    if ([ident isEqualToString:kBackupTypeID1] || [ident isEqualToString:kBackupTypeID2]) {
        return YES;
    }
    // For UTType objects also honor the filename extension route.
    if ([type isKindOfClass:[UTType class]]) {
        NSString *ext = [(UTType *)type preferredFilenameExtension];
        if ([ext isEqualToString:kMinisbakExtension]) return YES;
    }
    return NO;
}

/// The chat attachment picker requests exactly these 8 UTTypes. Detecting
/// the full set avoids touching unrelated pickers.
static BOOL mpIsAttachmentList(NSArray *types) {
    if (![types isKindOfClass:[NSArray class]] || types.count != 8) return NO;
    NSUInteger mask = 0;
    for (id t in types) {
        NSString *ident = mpTypeIdentifier(t);
        if ([ident isEqualToString:@"public.image"]) mask |= 1u << 0;
        else if ([ident isEqualToString:@"com.adobe.pdf"]) mask |= 1u << 1;
        else if ([ident isEqualToString:@"public.plain-text"]) mask |= 1u << 2;
        else if ([ident isEqualToString:@"public.json"]) mask |= 1u << 3;
        else if ([ident isEqualToString:@"public.source-code"]) mask |= 1u << 4;
        else if ([ident isEqualToString:@"public.presentation"]) mask |= 1u << 5;
        else if ([ident isEqualToString:@"public.spreadsheet"]) mask |= 1u << 6;
        else if ([ident isEqualToString:@"public.data"]) mask |= 1u << 7;
        else return NO;
    }
    return mask == 0xff;
}

/// When a backup type is present, append public.data so the picker still
/// offers the file even if the custom UTType can't be resolved.
static NSArray *mpCompatibleTypes(NSArray *types) {
    if (![types isKindOfClass:[NSArray class]]) return types;
    for (id t in types) {
        if (mpIsBackupType(t)) {
            UTType *data = [UTType typeWithIdentifier:@"public.data"];
            if (data) return [types arrayByAddingObject:data];
            return types;
        }
    }
    return types;
}

static BOOL mpListHasType(NSArray *types, NSString *uti) {
    for (id t in types) {
        if ([mpTypeIdentifier(t) isEqualToString:uti]) return YES;
    }
    return NO;
}

static BOOL mpListHasBackup(NSArray *types) {
    for (id t in types) {
        if (mpIsBackupType(t)) return YES;
    }
    return NO;
}

// MARK: - Swizzled picker initializers

static id mpPickerCopyHook(id self, SEL _cmd, NSArray *types, BOOL asCopy) {
    if (![types isKindOfClass:[NSArray class]] || types.count == 0) {
        return ((id (*)(id, SEL, id, BOOL))gOrigPickerCopy)(self, _cmd, types, asCopy);
    }

    BOOL backup = mpListHasBackup(types);
    BOOL attach = mpIsAttachmentList(types);
    BOOL folder = mpListHasType(types, kFolderTypeID);

    // Backup/attachment pickers: force copy + broadened type list (reference
    // behavior). Folder pickers: force IN-PLACE opening so the returned URL
    // carries a usable security scope for bookmark-based mounts. Everything
    // else passes through untouched.
    BOOL outCopy;
    if (backup || attach) {
        outCopy = YES;
    } else if (folder) {
        outCopy = NO;
    } else {
        outCopy = asCopy;
    }

    return ((id (*)(id, SEL, id, BOOL))gOrigPickerCopy)(
        self, _cmd, mpCompatibleTypes(types), outCopy);
}

static id mpPickerTypesHook(id self, SEL _cmd, NSArray *types) {
    if ([types isKindOfClass:[NSArray class]] && types.count && gOrigPickerCopy) {
        BOOL backup = mpListHasBackup(types);
        BOOL attach = mpIsAttachmentList(types);
        BOOL folder = !backup && !attach && mpListHasType(types, kFolderTypeID);
        if (backup || attach) {
            // Route through the designated asCopy initializer like the
            // reference build: copy semantics + compatible types.
            return ((id (*)(id, SEL, id, BOOL))gOrigPickerCopy)(
                self, @selector(initForOpeningContentTypes:asCopy:),
                mpCompatibleTypes(types), YES);
        }
        if (folder) {
            // Guarantee in-place opening for folder pickers (mount flow).
            return ((id (*)(id, SEL, id, BOOL))gOrigPickerCopy)(
                self, @selector(initForOpeningContentTypes:asCopy:), types, NO);
        }
    }
    return ((id (*)(id, SEL, id))gOrigPickerTypes)(self, _cmd, types);
}

static id mpPickerLegacyHook(id self, SEL _cmd, NSArray *types, NSInteger mode) {
    if ([types isKindOfClass:[NSArray class]] && types.count && mpListHasBackup(types)) {
        // Legacy string-based API: append the generic data UTI so .minisbak
        // files remain selectable.
        NSMutableArray *expanded = [types mutableCopy];
        if (![expanded containsObject:@"public.data"]) {
            [expanded addObject:@"public.data"];
        }
        types = expanded;
    }
    return ((id (*)(id, SEL, id, NSInteger))gOrigPickerLegacy)(self, _cmd, types, mode);
}

// MARK: - Install

static void mpSwizzlePicker(Class picker) {
    if (!picker) return;

    // Ensure UTType is available for typeWithIdentifier:.
    if (!NSClassFromString(@"UTType")) {
        dlopen("/System/Library/Frameworks/UniformTypeIdentifiers.framework/UniformTypeIdentifiers",
               RTLD_NOW);
    }

    Method m;
    m = class_getInstanceMethod(picker, @selector(initForOpeningContentTypes:asCopy:));
    if (m) {
        IMP old = method_setImplementation(m, (IMP)mpPickerCopyHook);
        gOrigPickerCopy = old;
    }
    m = class_getInstanceMethod(picker, @selector(initForOpeningContentTypes:));
    if (m) {
        IMP old = method_setImplementation(m, (IMP)mpPickerTypesHook);
        gOrigPickerTypes = old;
    }
    m = class_getInstanceMethod(picker, @selector(initWithDocumentTypes:inMode:));
    if (m) {
        IMP old = method_setImplementation(m, (IMP)mpPickerLegacyHook);
        gOrigPickerLegacy = old;
    }
}

__attribute__((constructor))
static void minisPortableGroupInstall(void) {
    @autoreleasepool {
        // 1) App-group redirect hooks
        Method m1 = class_getInstanceMethod(
            objc_getClass("NSFileManager"),
            @selector(containerURLForSecurityApplicationGroupIdentifier:));
        if (m1) {
            IMP old = method_setImplementation(m1, (IMP)mpContainerURLHook);
            gOrigContainer = old;
        }

        Method m2 = class_getInstanceMethod(
            objc_getClass("NSUserDefaults"),
            @selector(initWithSuiteName:));
        if (m2) {
            IMP old = method_setImplementation(m2, (IMP)mpInitSuiteHook);
            gOrigSuite = old;
        }

        // 2) Discover + select the real app group (needs gOrigContainer for
        //    validation), then warm the local fallback when nothing resolves.
        gSelectedGroup = mpSelectGroup();
        if (!gSelectedGroup.length) {
            mpPrepareLocalRoot();
        }

        // 3) Document-picker compatibility (no-op where UIKit/picker absent,
        //    e.g. inside appex processes).
        mpSwizzlePicker(NSClassFromString(@"UIDocumentPickerViewController"));
    }
}
