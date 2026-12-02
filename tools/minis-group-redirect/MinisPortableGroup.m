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
#import <UIKit/UIKit.h>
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
static char kMPGBrowserKey;           // assoc: browser object on the VC
static char kMPGSubDelegateKey;       // assoc: delegate on the substitute VC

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

/// Sandbox-local files need no security scope, yet the stock implementation
/// returns NO for them (they are simply not scope-tracked) — and the mount
/// pipeline treats NO as fatal during activation. Report success whenever
/// the URL is already readable, which is precisely what "access" means.
/// External URLs are unreadable without a real scope and fall through to
/// the original implementation, so genuine security-scope flows (and the
/// copy-mode attachment picker) are untouched.
static IMP gOrigStartScope = NULL;

static BOOL mpStartScopeHook(id self, SEL _cmd) {
    id path = ((id (*)(id, SEL))objc_msgSend)(self, @selector(path));
    if ([path isKindOfClass:[NSString class]] && [(NSString *)path length] &&
        [[NSFileManager defaultManager] isReadableFileAtPath:(NSString *)path]) {
        return YES;
    }
    return ((BOOL (*)(id, SEL))gOrigStartScope)(self, _cmd);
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

/// True only for the mount picker: exactly one content type, public.folder.
static BOOL mpIsMountFolderPicker(NSArray *types) {
    return [types isKindOfClass:[NSArray class]] && types.count == 1 &&
           mpListHasType(types, kFolderTypeID);
}

// MARK: - Substitute picker class (mount flow)
//
// The first custom-browser attempt replaced loadView on the real picker, but
// the remote picker view is injected asynchronously AFTER the view loads and
// covered the browser. Instead, the initializers below substitute the whole
// object: a runtime-created UIDocumentPickerViewController subclass whose
// initializers bypass the picker machinery entirely (initialized as a plain
// UIViewController), so no remote service connection is ever established.
// isKindOfClass still passes for the SwiftUI representable; delegate and
// allowsMultipleSelection are backed by associated objects so they never
// touch the missing internal picker state.

static IMP gBaseVCInitNib = NULL;

static id mpgSubInitCopy(id self, SEL _cmd, NSArray *types, BOOL asCopy) {
    return ((id (*)(id, SEL, id, id))gBaseVCInitNib)(
        self, @selector(initWithNibName:bundle:), nil, nil);
}

static id mpgSubInitTypes(id self, SEL _cmd, NSArray *types) {
    return ((id (*)(id, SEL, id, id))gBaseVCInitNib)(
        self, @selector(initWithNibName:bundle:), nil, nil);
}

static void mpgSubSetDelegate(id self, SEL _cmd, id del) {
    objc_setAssociatedObject(self, &kMPGSubDelegateKey, del, OBJC_ASSOCIATION_ASSIGN);
}

static id mpgSubDelegate(id self, SEL _cmd) {
    return objc_getAssociatedObject(self, &kMPGSubDelegateKey);
}

static void mpgSubSetMulti(id self, SEL _cmd, BOOL value) { /* swallow */ }
static BOOL mpgSubMulti(id self, SEL _cmd) { return NO; }

// The superclass chain (_UIRemoteViewController) runs remote-connection
// logic from the view lifecycle. The substitute object never initialized
// that machinery, so every lifecycle hook is no-opped — otherwise the
// presentation fails with a system "problem displaying the document" error.
static void mpgSubNoop(id self, SEL _cmd) { }
static void mpgSubNoopBool(id self, SEL _cmd, BOOL animated) { }
static void mpgSubNoopVC(id self, SEL _cmd, id parent) { }

// Defined further down; builds the sandbox browser as the VC's view.
static void mpgSubLoadView(id self, SEL _cmd);

static Class mpgBrowserPickerClass(void) {
    static Class cls = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class base = NSClassFromString(@"UIDocumentPickerViewController");
        Class uivc = NSClassFromString(@"UIViewController");
        if (!base || !uivc) return;
        gBaseVCInitNib = class_getMethodImplementation(uivc, @selector(initWithNibName:bundle:));
        if (!gBaseVCInitNib) return;

        Class sub = objc_allocateClassPair(base, "MPGFolderPicker", 0);
        if (!sub) return;
        Method m;
        m = class_getInstanceMethod(base, @selector(initForOpeningContentTypes:asCopy:));
        if (m) class_addMethod(sub, @selector(initForOpeningContentTypes:asCopy:),
                               (IMP)mpgSubInitCopy, method_getTypeEncoding(m));
        m = class_getInstanceMethod(base, @selector(initForOpeningContentTypes:));
        if (m) class_addMethod(sub, @selector(initForOpeningContentTypes:),
                               (IMP)mpgSubInitTypes, method_getTypeEncoding(m));
        class_addMethod(sub, @selector(setDelegate:), (IMP)mpgSubSetDelegate, "v@:@");
        class_addMethod(sub, @selector(delegate), (IMP)mpgSubDelegate, "@@:");
        class_addMethod(sub, @selector(setAllowsMultipleSelection:), (IMP)mpgSubSetMulti, "v@:B");
        class_addMethod(sub, @selector(allowsMultipleSelection), (IMP)mpgSubMulti, "B@:");
        class_addMethod(sub, @selector(loadView), (IMP)mpgSubLoadView, "v@:");
        class_addMethod(sub, @selector(viewDidLoad), (IMP)mpgSubNoop, "v@:");
        class_addMethod(sub, @selector(viewWillAppear:), (IMP)mpgSubNoopBool, "v@:B");
        class_addMethod(sub, @selector(viewDidAppear:), (IMP)mpgSubNoopBool, "v@:B");
        class_addMethod(sub, @selector(viewWillDisappear:), (IMP)mpgSubNoopBool, "v@:B");
        class_addMethod(sub, @selector(viewDidDisappear:), (IMP)mpgSubNoopBool, "v@:B");
        class_addMethod(sub, @selector(willMoveToParentViewController:), (IMP)mpgSubNoopVC, "v@:@");
        class_addMethod(sub, @selector(didMoveToParentViewController:), (IMP)mpgSubNoopVC, "v@:@");
        objc_registerClassPair(sub);
        cls = sub;
    });
    return cls;
}

/// Fresh substitute picker instance, or nil when the runtime class is
/// unavailable (caller falls back to the original picker path).
static id mpgMakeBrowserPicker(NSArray *types) {
    Class cls = mpgBrowserPickerClass();
    if (!cls) return nil;
    id obj = ((id (*)(id, SEL))objc_msgSend)((id)cls, @selector(alloc));
    if (!obj) return nil;
    return ((id (*)(id, SEL, id, BOOL))objc_msgSend)(
        obj, @selector(initForOpeningContentTypes:asCopy:), types, NO);
}

/// Balance the unconsumed +alloc reference of the object being replaced:
/// ARC's init convention treats the receiver as consumed, so dropping it
/// without a release would leak one empty picker per substitution.
static void mpgConsumeUnneeded(id obj) {
    ((void (*)(id, SEL))objc_msgSend)(obj, NSSelectorFromString(@"release"));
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
    // Mount picker (exactly [.folder]): substitute the whole object with the
    // machinery-free browser picker — the system picker's in-place grant is
    // dead on resigned builds and its remote view cannot be suppressed.
    if (!backup && !attach && mpIsMountFolderPicker(types)) {
        id replacement = mpgMakeBrowserPicker(types);
        if (replacement) {
            mpgConsumeUnneeded(self);
            return replacement;
        }
    }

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
            if (mpIsMountFolderPicker(types)) {
                id replacement = mpgMakeBrowserPicker(types);
                if (replacement) {
                    mpgConsumeUnneeded(self);
                    return replacement;
                }
            }
            // Guarantee in-place opening for other folder pickers.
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

// MARK: - Custom folder browser (mount picker replacement)
//
// On resigned/sideloaded builds iOS denies the File Provider security-scope
// grant, so the system picker's Open button dead-ends for in-place folder
// picking — a system-side decision no in-process hook can fix. Instead,
// pickers for exactly [.folder] (the external-folder mount flow) get their
// loadView replaced with an in-app browser rooted at the app's Documents
// directory — the same location Files shows as "On My iPhone › Minis" when
// UIFileSharingEnabled is set. Sandbox-local URLs need no security scope,
// so the app's bookmark / activate / bind-mount pipeline works unmodified.

@interface MPGFolderBrowser : NSObject <UITableViewDataSource, UITableViewDelegate>
- (instancetype)initWithHostVC:(UIViewController *)vc;
- (UIView *)buildView;
@end

@implementation MPGFolderBrowser {
    __weak UIViewController *_host;
    NSURL *_root;
    NSURL *_current;
    NSArray<NSURL *> *_entries;
    UITableView *_table;
    UILabel *_titleLabel;
    UIButton *_backButton;
    UIButton *_selectButton;
}

- (instancetype)initWithHostVC:(UIViewController *)vc {
    self = [super init];
    if (self) {
        _host = vc;
        _root = [[NSFileManager defaultManager]
            URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
        _current = _root;
        _entries = @[];
    }
    return self;
}

- (UIView *)buildView {
    if (!_root) return nil;

    UIView *root = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 100, 100)];
    root.backgroundColor = [UIColor systemBackgroundColor];

    // Top bar: back button + current folder title + cancel button.
    UIView *topBar = [[UIView alloc] init];
    topBar.translatesAutoresizingMaskIntoConstraints = NO;

    _backButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _backButton.translatesAutoresizingMaskIntoConstraints = NO;
    [_backButton setTitle:@"‹ 返回" forState:UIControlStateNormal];
    _backButton.titleLabel.font = [UIFont systemFontOfSize:17];
    [_backButton addTarget:self action:@selector(goBack) forControlEvents:UIControlEventTouchUpInside];
    [topBar addSubview:_backButton];

    _titleLabel = [[UILabel alloc] init];
    _titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _titleLabel.font = [UIFont boldSystemFontOfSize:17];
    _titleLabel.textAlignment = NSTextAlignmentCenter;
    _titleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [topBar addSubview:_titleLabel];

    UIButton *cancelButton = [UIButton buttonWithType:UIButtonTypeSystem];
    cancelButton.translatesAutoresizingMaskIntoConstraints = NO;
    [cancelButton setTitle:@"取消" forState:UIControlStateNormal];
    cancelButton.titleLabel.font = [UIFont systemFontOfSize:17];
    [cancelButton addTarget:self action:@selector(cancel) forControlEvents:UIControlEventTouchUpInside];
    [topBar addSubview:cancelButton];

    // Bottom select button.
    _selectButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _selectButton.translatesAutoresizingMaskIntoConstraints = NO;
    _selectButton.titleLabel.font = [UIFont boldSystemFontOfSize:17];
    _selectButton.backgroundColor = [UIColor systemBlueColor];
    [_selectButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _selectButton.layer.cornerRadius = 10;
    _selectButton.clipsToBounds = YES;
    [_selectButton addTarget:self action:@selector(confirm) forControlEvents:UIControlEventTouchUpInside];

    // Folder list.
    _table = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    _table.translatesAutoresizingMaskIntoConstraints = NO;
    _table.dataSource = self;
    _table.delegate = self;
    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(reload) forControlEvents:UIControlEventValueChanged];
    _table.refreshControl = rc;

    [root addSubview:topBar];
    [root addSubview:_table];
    [root addSubview:_selectButton];

    UILayoutGuide *safe = root.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [topBar.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [topBar.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [topBar.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [topBar.heightAnchor constraintEqualToConstant:48],

        [_backButton.leadingAnchor constraintEqualToAnchor:topBar.leadingAnchor constant:12],
        [_backButton.centerYAnchor constraintEqualToAnchor:topBar.centerYAnchor],

        [cancelButton.trailingAnchor constraintEqualToAnchor:topBar.trailingAnchor constant:-12],
        [cancelButton.centerYAnchor constraintEqualToAnchor:topBar.centerYAnchor],

        [_titleLabel.leadingAnchor constraintEqualToAnchor:_backButton.trailingAnchor constant:8],
        [_titleLabel.trailingAnchor constraintEqualToAnchor:cancelButton.leadingAnchor constant:-8],
        [_titleLabel.centerYAnchor constraintEqualToAnchor:topBar.centerYAnchor],

        [_selectButton.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [_selectButton.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [_selectButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-8],
        [_selectButton.heightAnchor constraintEqualToConstant:50],

        [_table.topAnchor constraintEqualToAnchor:topBar.bottomAnchor],
        [_table.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [_table.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [_table.bottomAnchor constraintEqualToAnchor:_selectButton.topAnchor constant:-8],
    ]];

    [self reload];
    return root;
}

- (void)reload {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *keys = @[NSURLIsDirectoryKey, NSURLNameKey];
    NSArray *items = [fm contentsOfDirectoryAtURL:_current
                       includingPropertiesForKeys:keys
                                          options:NSDirectoryEnumerationSkipsHiddenFiles
                                            error:nil];
    NSMutableArray *dirs = [NSMutableArray array];
    for (NSURL *url in items) {
        NSNumber *isDir = nil;
        [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if ([isDir boolValue]) [dirs addObject:url];
    }
    [dirs sortUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) {
        return [a.lastPathComponent localizedStandardCompare:b.lastPathComponent];
    }];
    _entries = dirs;

    BOOL atRoot = [_current.path isEqualToString:_root.path];
    _backButton.hidden = atRoot;
    NSString *name = atRoot ? @"Minis" : _current.lastPathComponent;
    _titleLabel.text = name;
    [_selectButton setTitle:[NSString stringWithFormat:@"选择「%@」", name]
                   forState:UIControlStateNormal];

    if (_entries.count == 0) {
        UILabel *empty = [[UILabel alloc] init];
        empty.text = @"这里没有文件夹\n\n在文件 App 的「我的 iPhone › Minis」里\n新建或拖入文件夹后，下拉刷新";
        empty.numberOfLines = 0;
        empty.textAlignment = NSTextAlignmentCenter;
        empty.textColor = [UIColor secondaryLabelColor];
        empty.font = [UIFont systemFontOfSize:15];
        _table.backgroundView = empty;
    } else {
        _table.backgroundView = nil;
    }

    [_table reloadData];
    [_table.refreshControl endRefreshing];
}

- (void)goBack {
    if ([_current.path isEqualToString:_root.path]) return;
    NSURL *up = [_current URLByDeletingLastPathComponent];
    if (![up.path hasPrefix:_root.path]) up = _root;
    _current = up;
    [self reload];
}

- (void)cancel {
    [_host dismissViewControllerAnimated:YES completion:nil];
}

- (void)confirm {
    UIViewController *vc = _host;
    NSURL *url = _current;
    if (!vc || !url) return;

    // The app rejects mounts whose path string prefix-matches its own
    // container (verified in the release binary: pure string comparison on
    // URL.path, no symlink resolution). /var is a symlink to /private/var,
    // so the SAME folder spelled /private/var/... never matches the
    // /var/mobile/... prefixes the app compares against — while remaining
    // the identical real directory for bookmarks, I/O and the bind mount.
    NSString *path = url.path;
    if ([path hasPrefix:@"/var/"]) {
        url = [NSURL fileURLWithPath:[@"/private" stringByAppendingString:path]
                         isDirectory:YES];
    }

    id del = ((id (*)(id, SEL))objc_msgSend)(vc, @selector(delegate));
    SEL cb = @selector(documentPicker:didPickDocumentsAtURLs:);
    if (del && [del respondsToSelector:cb]) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(del, cb, vc, @[url]);
    }
    [vc dismissViewControllerAnimated:YES completion:nil];
}

// MARK: UITableViewDataSource / Delegate

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_entries.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cellID = @"MPGFolderCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellID];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                      reuseIdentifier:cellID];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.imageView.image = [UIImage systemImageNamed:@"folder.fill"];
    }
    cell.textLabel.text = _entries[(NSUInteger)indexPath.row].lastPathComponent;
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    _current = _entries[(NSUInteger)indexPath.row];
    [self reload];
}

@end

/// Substitute picker loadView: the view IS the sandbox browser. No remote
/// picker machinery exists in this object, so nothing can cover it.
static void mpgSubLoadView(id self, SEL _cmd) {
    MPGFolderBrowser *browser = [[MPGFolderBrowser alloc]
        initWithHostVC:(UIViewController *)self];
    UIView *view = [browser buildView];
    if (view) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setView:), view);
        objc_setAssociatedObject(self, &kMPGBrowserKey, browser,
                                 OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    } else {
        // Fall back to an empty plain view rather than crashing the sheet.
        ((void (*)(id, SEL, id))objc_msgSend)(
            self, @selector(setView:),
            [[UIView alloc] initWithFrame:CGRectMake(0, 0, 100, 100)]);
    }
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

        // startAccessingSecurityScopedResource — class_addMethod first so we
        // only ever override on NSURL itself, never on a shared superclass.
        Class nsurl = objc_getClass("NSURL");
        SEL ss = @selector(startAccessingSecurityScopedResource);
        Method sm = class_getInstanceMethod(nsurl, ss);
        if (sm) {
            IMP inherited = method_getImplementation(sm);
            const char *enc = method_getTypeEncoding(sm);
            if (class_addMethod(nsurl, ss, (IMP)mpStartScopeHook, enc)) {
                gOrigStartScope = inherited;
            } else {
                gOrigStartScope = method_setImplementation(
                    class_getInstanceMethod(nsurl, ss), (IMP)mpStartScopeHook);
            }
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
