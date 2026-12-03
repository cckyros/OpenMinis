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
#import <xpc/xpc.h>
#import <Security/Security.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

// Private but stable syscall wrapper — inode→path resolution that ignores
// directory-listing permissions entirely (the same primitive WQFiles uses).
extern ssize_t fsgetpath(char *buf, size_t bufsize, fsid_t *fsid, uint64_t objid);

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

// One-shot pass-through flag: the browser's own "import from system" button
// must create a REAL system picker without re-triggering the substitution.
// Set right before alloc+init, consumed by the next hook invocation.
static BOOL mpgBypassPickerHook = NO;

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

// MARK: - worse_query filesystem escalation (iOS 26/27)
//
// containermanagerd issues a REAL read/write sandbox extension for the
// resolved path of a container "part" without verifying the resolution
// stayed inside the container. Swapping our own app-group Library/Caches
// for a symlink to an arbitrary path therefore yields a kernel-level
// extension for that path — ordinary file APIs then just work on it.
// Technique: forcequitOS/worse_query (GPL-3.0), reimplemented here.
// Unsupported versions reject the query; we degrade silently.

typedef void *(*mpCQCreate)(void);
typedef void (*mpCQSetClass)(void *, uint64_t);
typedef void (*mpCQSetIds)(void *, xpc_object_t);
typedef void (*mpCQSetFlags)(void *, uint64_t);
typedef void (*mpCQSetPart)(void *, uint64_t);
typedef void *(*mpCQSingleResult)(void *);
typedef void (*mpCQFree)(void *);
typedef const char *(*mpCGetPath)(void *);
typedef char *(*mpCMCopyToken)(void *);
typedef int64_t (*mpExtConsume)(const char *);

static int64_t mpgWorseQuery(NSString *target, NSString *group, BOOL altFlags) {
    if (!gOrigContainer) return -1;
    NSFileManager *fm = [NSFileManager defaultManager];
    SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
    NSURL *groupRoot = ((NSURL *(*)(id, SEL, NSString *))gOrigContainer)(fm, sel, group);
    if (!groupRoot) return -1;
    NSString *library = [[groupRoot URLByAppendingPathComponent:@"Library"] path];
    // The group container may have no Library at all — the symlink creation
    // below fails silently without it.
    [fm createDirectoryAtPath:library withIntermediateDirectories:YES
                   attributes:nil error:nil];
    NSString *caches = [[groupRoot URLByAppendingPathComponent:@"Library/Caches"] path];

    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                       RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return -2;
    mpCQCreate qcreate = (mpCQCreate)dlsym(mgr, "container_query_create");
    mpCQSetClass qsetclass = (mpCQSetClass)dlsym(mgr, "container_query_set_class");
    mpCQSetIds qsetids = (mpCQSetIds)dlsym(mgr, "container_query_set_group_identifiers");
    mpCQSetFlags qsetflags = (mpCQSetFlags)dlsym(mgr, "container_query_operation_set_flags");
    mpCQSetPart qsetpart = (mpCQSetPart)dlsym(mgr, "container_query_operation_set_part");
    mpCQSingleResult qresult = (mpCQSingleResult)dlsym(mgr, "container_query_get_single_result");
    mpCQFree qfree = (mpCQFree)dlsym(mgr, "container_query_free");
    mpCMCopyToken copytoken = (mpCMCopyToken)dlsym(mgr, "container_copy_sandbox_token");
    mpExtConsume consume = (mpExtConsume)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!qcreate || !qsetclass || !qsetids || !qsetflags || !qsetpart ||
        !qresult || !qfree || !copytoken || !consume) {
        dlclose(mgr);
        return -2;
    }

    void *query = qcreate();
    if (!query) { dlclose(mgr); return -3; }
    qsetclass(query, 7);                              // MCM class 7 = app group
    xpc_object_t ident = xpc_string_create(group.UTF8String);
    qsetids(query, ident);
    qsetpart(query, 3);                               // part 3 = Library/Caches
    qsetflags(query, altFlags ? 0x0000000800000000ULL   // iOS 26.x
                              : 0x0000008000000000ULL); // iOS 27

    [fm removeItemAtPath:caches error:nil];
    if (![fm createSymbolicLinkAtPath:caches withDestinationPath:target error:nil]) {
        qfree(query);
        dlclose(mgr);
        return -4;
    }
    void *result = qresult(query);
    // Always restore Caches regardless of outcome.
    [fm removeItemAtPath:caches error:nil];
    [fm createDirectoryAtPath:caches withIntermediateDirectories:NO
                   attributes:nil error:nil];
    if (!result) { qfree(query); dlclose(mgr); return -5; }
    char *token = copytoken(result);
    if (!token) { qfree(query); dlclose(mgr); return -6; }
    int64_t handle = consume(token);
    qfree(query);
    free(token);
    dlclose(mgr);
    return handle;
}

static BOOL mpgEscalatedFS = NO;
static int mpgWQSuccessCount = 0;
static int mpgWQLastErr = 0;   // last mpgWorseQuery failure stage (diagnostic)
static NSMutableSet *mpgConsumedPaths = nil;
static NSString *mpgWQGroup = nil;
static BOOL mpgWQAltFlags = NO;

/// Strip `/private` from `/private/var/...` so prefix comparisons match
/// regardless of whether a path came through the `/var` symlink.
static NSString *mpgCanonicalVarPath(NSString *path) {
    if ([path hasPrefix:@"/private/var/"]) {
        return [path substringFromIndex:8];
    }
    return path;
}

/// True when path is already inside a consumed extension's subtree.
static BOOL mpgPathCovered(NSString *path) {
    NSString *norm = mpgCanonicalVarPath(path);
    for (NSString *c in mpgConsumedPaths) {
        if ([norm isEqualToString:c] ||
            [norm hasPrefix:[c stringByAppendingString:@"/"]]) return YES;
    }
    return NO;
}

/// Reduce a deep path to its container-level root — extensions validate
/// "is a container path", so AppGroup/<uuid>/sub/dir must be requested as
/// AppGroup/<uuid>.
static NSString *mpgContainerRoot(NSString *path) {
    static NSArray *bases = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        bases = @[@"/var/mobile/Containers/Data/Application",
                  @"/var/mobile/Containers/Shared/AppGroup",
                  @"/var/mobile/Containers/Data/PluginKitPlugin",
                  @"/var/mobile/Containers/Data/InternalDaemon",
                  @"/var/containers/Shared/SystemGroup",
                  @"/var/containers/Data/System",
                  @"/var/containers/Bundle/Application",
                  @"/var/mobile/Containers/Bundle/Application"];
    });
    NSString *norm = mpgCanonicalVarPath(path);
    for (NSString *b in bases) {
        NSString *prefix = [b stringByAppendingString:@"/"];
        if ([norm hasPrefix:prefix]) {
            NSString *rest = [norm substringFromIndex:prefix.length];
            NSString *first = [rest componentsSeparatedByString:@"/"].firstObject;
            if (first.length) return [prefix stringByAppendingString:first];
        }
    }
    return norm;
}

static NSString *mpgGroupRootPath(void) {
    if (!gOrigContainer || !mpgWQGroup) return nil;
    NSFileManager *fm = [NSFileManager defaultManager];
    SEL sel = @selector(containerURLForSecurityApplicationGroupIdentifier:);
    NSURL *u = ((NSURL *(*)(id, SEL, NSString *))gOrigContainer)(fm, sel, mpgWQGroup);
    return u.path;
}

/// Sandbox extensions are per-process. Every path verified here is appended
/// to a shared ledger in the group container so the OTHER injected
/// processes (FileProvider etc.) can escalate the same targets at their own
/// dylib-load time — browsing happens in the app, but file serving may not.
static NSString *mpgLedgerFile(void) {
    NSString *root = mpgGroupRootPath();
    if (!root) return nil;
    [[NSFileManager defaultManager] createDirectoryAtPath:
        [root stringByAppendingPathComponent:@"Library"]
                     withIntermediateDirectories:YES attributes:nil error:nil];
    return [root stringByAppendingPathComponent:@"Library/mpg-extra-targets.txt"];
}

static void mpgLedgerRecord(NSString *path) {
    NSString *f = mpgLedgerFile();
    if (!f) return;
    NSString *existing = [NSString stringWithContentsOfFile:f
        encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if ([existing containsString:path]) return;
    NSString *line = [path stringByAppendingString:@"\n"];
    NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:f];
    if (h) {
        [h seekToEndOfFile];
        [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [h closeFile];
    } else {
        [line writeToFile:f atomically:YES
               encoding:NSUTF8StringEncoding error:nil];
    }
}

/// Request + consume a worse_query extension for ONE container path, then
/// VERIFY by actually reading it — consume() returning positive proves
/// nothing (the token may cover the symlink's unresolved target).
/// worse_query only issues extensions for MCM-managed container paths —
/// anything else can never verify, and bogus entries (e.g. "/" from an
/// older build's stat-based false positive) would poison mpgPathCovered.
static BOOL mpgIsContainerPath(NSString *path) {
    return [path hasPrefix:@"/var/mobile/Containers/"] ||
           [path hasPrefix:@"/var/containers/"];
}

static void mpgEscalatePath(NSString *path) {
    if (!mpgWQGroup || !path.length) return;
    path = mpgCanonicalVarPath(path);
    if (!mpgIsContainerPath(path)) return;
    if (!mpgConsumedPaths) mpgConsumedPaths = [NSMutableSet set];
    if (mpgPathCovered(path)) return;
    int64_t h = mpgWorseQuery(path, mpgWQGroup, mpgWQAltFlags);
    if (h <= 0) h = mpgWorseQuery(path, mpgWQGroup, !mpgWQAltFlags);
    if (h <= 0) { mpgWQLastErr = (int)h; return; }
    // Verification probe: a real directory listing through the extension
    // (fileExistsAtPath can succeed via stat even when listing is denied).
    if ([[NSFileManager defaultManager] contentsOfDirectoryAtPath:path
                                                          error:nil] != nil) {
        [mpgConsumedPaths addObject:path];
        mpgWQSuccessCount++;
        mpgEscalatedFS = YES;
        mpgLedgerRecord(path);
    }
}

/// One-shot escalation for the fixed container roots worse_query supports.
/// Per README only *container* paths can be extended: Application/*,
/// AppGroup (+children on iOS 27), SystemGroup, InternalDaemon, PluginKit.
/// "/" and /var/mobile/Library can NEVER be granted — don't waste queries.
/// Individual app containers are escalated lazily on navigation.
static void mpgTryEscalate(void) {
    // Group resolution MUST stay outside dispatch_once: at dyld time it can
    // race containermanagerd and return nil — an early return inside once
    // would permanently disable escalation for the process (seen live:
    // subtitle stuck at "未生效 (0)"). Retry cheaply until it resolves.
    if (!mpgWQGroup) {
        NSString *group = mpSelectGroup();
        if (!group) group = mpEntitledGroups().firstObject;
        if (group) mpgWQGroup = group;
    }
    if (!mpgWQGroup) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSOperatingSystemVersion v = [[NSProcessInfo processInfo] operatingSystemVersion];
        mpgWQAltFlags = (v.majorVersion == 26);
        NSArray *targets = @[@"/var/mobile/Containers/Shared/AppGroup",
                             @"/var/containers/Shared/SystemGroup",
                             @"/var/containers/Data/System",
                             @"/var/containers/Bundle/Application",
                             @"/var/mobile/Containers/Bundle/Application"];
        for (NSString *t in targets) mpgEscalatePath(t);
        // Ledger replay: containers the app's browser verified earlier are
        // re-escalated in THIS process (extensions never cross processes).
        NSString *list = [NSString stringWithContentsOfFile:mpgLedgerFile()
            encoding:NSUTF8StringEncoding error:nil];
        for (NSString *line in [list componentsSeparatedByString:@"\n"]) {
            if (line.length) mpgEscalatePath(line);
        }
    });
}

/// Resolved path of the Files app's "On My iPhone" loose-items root
/// (<AppGroup>/.../File Provider Storage) — nil until located.
static NSString *mpgLocalStoragePath = nil;

/// Loose folders the user creates at the root of "On My iPhone" live in the
/// system app group group.com.apple.FileProvider.LocalStorage, under
/// "File Provider Storage". Resolve it once: try a plain MCM path query for
/// the foreign group (path disclosure, no exploit flags), then fall back to
/// scanning AppGroup parents for the well-known child name.
static void mpgFindLocalStorage(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *gid = @"group.com.apple.FileProvider.LocalStorage";
        NSString *fpName = @"File Provider Storage";
        NSFileManager *fm = [NSFileManager defaultManager];
        NSURL *groupRoot = nil;

        void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                           RTLD_NOW | RTLD_LOCAL);
        if (mgr) {
            mpCQCreate qcreate = (mpCQCreate)dlsym(mgr, "container_query_create");
            mpCQSetClass qsetclass = (mpCQSetClass)dlsym(mgr, "container_query_set_class");
            mpCQSetIds qsetids = (mpCQSetIds)dlsym(mgr, "container_query_set_group_identifiers");
            mpCQSingleResult qresult = (mpCQSingleResult)dlsym(mgr, "container_query_get_single_result");
            mpCGetPath cgetpath = (mpCGetPath)dlsym(mgr, "container_get_path");
            mpCQFree qfree = (mpCQFree)dlsym(mgr, "container_query_free");
            if (qcreate && qsetclass && qsetids && qresult && cgetpath && qfree) {
                void *query = qcreate();
                if (query) {
                    qsetclass(query, 7);
                    xpc_object_t ident = xpc_string_create(gid.UTF8String);
                    qsetids(query, ident);
                    void *result = qresult(query);
                    const char *p = result ? cgetpath(result) : NULL;
                    if (p) groupRoot = [NSURL fileURLWithPath:@(p) isDirectory:YES];
                    qfree(query);
                }
            }
            dlclose(mgr);
        }

        if (!groupRoot) {
            NSString *parent = @"/var/mobile/Containers/Shared/AppGroup";
            for (NSString *child in [fm contentsOfDirectoryAtPath:parent error:nil] ?: @[]) {
                NSString *cand = [[parent stringByAppendingPathComponent:child]
                                  stringByAppendingPathComponent:fpName];
                BOOL dir = NO;
                if ([fm fileExistsAtPath:cand isDirectory:&dir] && dir) {
                    groupRoot = [NSURL fileURLWithPath:
                        [parent stringByAppendingPathComponent:child] isDirectory:YES];
                    break;
                }
            }
        }

        if (groupRoot) {
            NSURL *fp = [groupRoot URLByAppendingPathComponent:fpName isDirectory:YES];
            BOOL dir = NO;
            if ([fm fileExistsAtPath:fp.path isDirectory:&dir] && dir) {
                mpgLocalStoragePath = fp.path;
            } else {
                mpgLocalStoragePath = groupRoot.path;
            }
        }
    });
}

/// Inode→path enumeration of direct children under a container parent.
// fsgetpath is a vnode lookup — it ignores readdir permission entirely,
// which is exactly what the kernel denies on container parents. The fsid
// comes from OUR OWN container (always stat-able, same data volume); the
// inode ceiling is a fresh file's object id — APFS ids increase
// monotonically, so every pre-existing container sits below it.
static NSArray<NSString *> *mpgPathLeak(NSString *base) {
    NSString *probeDir = [[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject.path;
    struct statfs sfs;
    if (!probeDir.length || statfs(probeDir.fileSystemRepresentation, &sfs) != 0)
        return nil;
    fsid_t fsid = sfs.f_fsid;

    uint64_t maxIno = 0;
    NSString *probe = [probeDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@".mpg-ino-%d", getpid()]];
    if ([[NSFileManager defaultManager] createFileAtPath:probe contents:nil attributes:nil]) {
        struct stat st;
        if (stat(probe.fileSystemRepresentation, &st) == 0)
            maxIno = (uint64_t)st.st_ino;
        [[NSFileManager defaultManager] removeItemAtPath:probe error:nil];
    }
    if (!maxIno) return nil;

    NSString *prefix = [base hasSuffix:@"/"]
        ? [base substringToIndex:base.length - 1] : base;
    const char *pfx = prefix.UTF8String;
    size_t plen = strlen(pfx);
    NSMutableArray *out = [NSMutableArray array];
    char buf[PATH_MAX];
    for (uint64_t ino = 1; ino <= maxIno; ino++) {
        if (fsgetpath(buf, sizeof(buf), &fsid, ino) <= 0) continue;
        if (strncmp(buf, pfx, plen) != 0) continue;
        if (buf[plen] != '/' || strchr(buf + plen + 1, '/')) continue;
        NSString *s = @(buf);
        if (s.length > plen + 1) [out addObject:s];
    }
    return out;
}

// Resolve an app's DATA container from its bundle identifier via a plain
/// MCM path query (no exploit flags). The right container class is probed
/// once and cached — candidate values cover the known MCM class space.
static NSString *mpgResolveAppContainer(NSString *bid) {
    static int cachedClass = -1;
    if (!bid.length) return nil;
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib",
                       RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return nil;
    mpCQCreate qcreate = (mpCQCreate)dlsym(mgr, "container_query_create");
    mpCQSetClass qsetclass = (mpCQSetClass)dlsym(mgr, "container_query_set_class");
    mpCQSetIds qsetids = (mpCQSetIds)dlsym(mgr, "container_query_set_identifiers");
    mpCQSingleResult qresult = (mpCQSingleResult)dlsym(mgr, "container_query_get_single_result");
    mpCGetPath cgetpath = (mpCGetPath)dlsym(mgr, "container_get_path");
    mpCQFree qfree = (mpCQFree)dlsym(mgr, "container_query_free");
    NSString *found = nil;
    if (qcreate && qsetclass && qsetids && qresult && cgetpath && qfree) {
        int classes[] = {2, 3, 1, 8, 9};
        for (int i = -1; i < 5 && !found; i++) {
            int cls = (i == -1) ? cachedClass : classes[i];
            if (cls < 0) continue;
            void *query = qcreate();
            if (!query) break;
            qsetclass(query, (uint64_t)cls);
            xpc_object_t ids = xpc_array_create(NULL, 0);
            xpc_array_set_string(ids, XPC_ARRAY_APPEND, bid.UTF8String);
            qsetids(query, ids);
            void *result = qresult(query);
            const char *p = result ? cgetpath(result) : NULL;
            if (p && strstr(p, "/Data/Application/")) {
                found = @(p);
                cachedClass = cls;
            }
            qfree(query);
        }
    }
    dlclose(mgr);
    return found;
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
    if (mpgBypassPickerHook) {
        mpgBypassPickerHook = NO;
        return ((id (*)(id, SEL, id, BOOL))gOrigPickerCopy)(self, _cmd, types, asCopy);
    }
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
    if (mpgBypassPickerHook) {
        mpgBypassPickerHook = NO;
        return ((id (*)(id, SEL, id))gOrigPickerTypes)(self, _cmd, types);
    }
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

@interface MPGFolderBrowser : NSObject <UITableViewDataSource, UITableViewDelegate, UIDocumentPickerDelegate>
- (instancetype)initWithHostVC:(UIViewController *)vc;
- (UIView *)buildView;
@end

// Sentinel URL for the synthetic "On My iPhone" aggregate view — never a
// real path; reload/didSelect/cellForRow special-case it.
static NSString * const kMPGAppsView = @"/.mpg-apps-view";
// Pseudo-path prefix carrying a bundle ID — resolved to the real data
// container lazily on tap.
static NSString * const kMPGBidPrefix = @"/.mpg-bid/";

@implementation MPGFolderBrowser {
    __weak UIViewController *_host;
    NSURL *_root;
    NSURL *_current;
    NSArray<NSURL *> *_entries;   // folders first, then files — both sorted
    NSMutableDictionary *_appNameMap;  // path (real or pseudo) -> display name
    UITableView *_table;
    UILabel *_titleLabel;
    UILabel *_pathLabel;
    UIButton *_backButton;
    UIButton *_selectButton;
    BOOL _escalated;              // worse_query extension consumed — full FS access
    BOOL _pathleakRunning;        // inode scan in flight for the aggregate view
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

- (UIButton *)makePill:(NSString *)title symbol:(NSString *)symbol action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *cfg = [UIButtonConfiguration tintedButtonConfiguration];
    cfg.title = title;
    cfg.image = [UIImage systemImageNamed:symbol];
    cfg.imagePadding = 6;
    cfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    b.configuration = cfg;
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (UIView *)buildView {
    if (!_root) return nil;
    mpgTryEscalate();
    mpgFindLocalStorage();
    _escalated = mpgEscalatedFS;

    UIView *root = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 100, 100)];
    root.backgroundColor = [UIColor systemGroupedBackgroundColor];

    // ---- navigation bar ----
    UIView *navBar = [[UIView alloc] init];
    navBar.translatesAutoresizingMaskIntoConstraints = NO;
    navBar.backgroundColor = [UIColor systemBackgroundColor];

    UIView *hairline = [[UIView alloc] init];
    hairline.translatesAutoresizingMaskIntoConstraints = NO;
    hairline.backgroundColor = [UIColor separatorColor];
    [navBar addSubview:hairline];

    _backButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _backButton.translatesAutoresizingMaskIntoConstraints = NO;
    [_backButton setImage:[UIImage systemImageNamed:@"chevron.left"] forState:UIControlStateNormal];
    _backButton.contentEdgeInsets = UIEdgeInsetsMake(8, 8, 8, 8);
    [_backButton addTarget:self action:@selector(goBack) forControlEvents:UIControlEventTouchUpInside];
    [navBar addSubview:_backButton];

    UIButton *cancelButton = [UIButton buttonWithType:UIButtonTypeSystem];
    cancelButton.translatesAutoresizingMaskIntoConstraints = NO;
    [cancelButton setTitle:@"取消" forState:UIControlStateNormal];
    cancelButton.titleLabel.font = [UIFont systemFontOfSize:16];
    [cancelButton addTarget:self action:@selector(cancel) forControlEvents:UIControlEventTouchUpInside];
    [navBar addSubview:cancelButton];

    _titleLabel = [[UILabel alloc] init];
    _titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    _titleLabel.textAlignment = NSTextAlignmentCenter;
    _titleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;

    _pathLabel = [[UILabel alloc] init];
    _pathLabel.font = [UIFont systemFontOfSize:11];
    _pathLabel.textColor = [UIColor secondaryLabelColor];
    _pathLabel.textAlignment = NSTextAlignmentCenter;
    _pathLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;

    UIStackView *titleStack = [[UIStackView alloc] initWithArrangedSubviews:@[_titleLabel, _pathLabel]];
    titleStack.axis = UILayoutConstraintAxisVertical;
    titleStack.alignment = UIStackViewAlignmentCenter;
    titleStack.spacing = 1;
    titleStack.translatesAutoresizingMaskIntoConstraints = NO;
    [navBar addSubview:titleStack];

    // ---- toolbar: new folder + import ----
    UIButton *newFolderBtn = [self makePill:@"新建文件夹" symbol:@"folder.badge.plus" action:@selector(newFolder)];
    UIButton *importBtn = [self makePill:@"从系统导入" symbol:@"square.and.arrow.down" action:@selector(importFromSystem)];

    UIStackView *toolbar = [[UIStackView alloc] initWithArrangedSubviews:@[newFolderBtn, importBtn]];
    toolbar.axis = UILayoutConstraintAxisHorizontal;
    toolbar.distribution = UIStackViewDistributionFillEqually;
    toolbar.spacing = 10;
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;

    // ---- file list ----
    _table = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    _table.translatesAutoresizingMaskIntoConstraints = NO;
    _table.backgroundColor = [UIColor clearColor];
    _table.dataSource = self;
    _table.delegate = self;
    _table.rowHeight = 52;
    UIRefreshControl *rc = [[UIRefreshControl alloc] init];
    [rc addTarget:self action:@selector(reload) forControlEvents:UIControlEventValueChanged];
    _table.refreshControl = rc;

    // ---- bottom select button ----
    _selectButton = [UIButton buttonWithType:UIButtonTypeSystem];
    _selectButton.translatesAutoresizingMaskIntoConstraints = NO;
    _selectButton.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    _selectButton.backgroundColor = [UIColor systemBlueColor];
    [_selectButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _selectButton.layer.cornerRadius = 14;
    _selectButton.clipsToBounds = YES;
    [_selectButton addTarget:self action:@selector(confirm) forControlEvents:UIControlEventTouchUpInside];

    [root addSubview:navBar];
    [root addSubview:toolbar];
    [root addSubview:_table];
    [root addSubview:_selectButton];

    UILayoutGuide *safe = root.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [navBar.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [navBar.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [navBar.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [navBar.heightAnchor constraintEqualToConstant:56],

        [hairline.leadingAnchor constraintEqualToAnchor:navBar.leadingAnchor],
        [hairline.trailingAnchor constraintEqualToAnchor:navBar.trailingAnchor],
        [hairline.bottomAnchor constraintEqualToAnchor:navBar.bottomAnchor],
        [hairline.heightAnchor constraintEqualToConstant:0.5],

        [_backButton.leadingAnchor constraintEqualToAnchor:navBar.leadingAnchor constant:10],
        [_backButton.centerYAnchor constraintEqualToAnchor:navBar.centerYAnchor],
        [_backButton.widthAnchor constraintEqualToConstant:36],

        [cancelButton.trailingAnchor constraintEqualToAnchor:navBar.trailingAnchor constant:-14],
        [cancelButton.centerYAnchor constraintEqualToAnchor:navBar.centerYAnchor],

        [titleStack.centerXAnchor constraintEqualToAnchor:navBar.centerXAnchor],
        [titleStack.centerYAnchor constraintEqualToAnchor:navBar.centerYAnchor],
        [titleStack.leadingAnchor constraintGreaterThanOrEqualToAnchor:_backButton.trailingAnchor constant:8],
        [titleStack.trailingAnchor constraintLessThanOrEqualToAnchor:cancelButton.leadingAnchor constant:-8],

        [toolbar.topAnchor constraintEqualToAnchor:navBar.bottomAnchor constant:10],
        [toolbar.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [toolbar.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [toolbar.heightAnchor constraintEqualToConstant:36],

        [_selectButton.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:16],
        [_selectButton.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-16],
        [_selectButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-10],
        [_selectButton.heightAnchor constraintEqualToConstant:50],

        [_table.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:6],
        [_table.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [_table.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [_table.bottomAnchor constraintEqualToAnchor:_selectButton.topAnchor constant:-10],
    ]];

    [self reload];
    return root;
}

// Aggregate view data source: try LaunchServices first, then
// MobileInstallationLookup (the jailbreak-tool standard) — both enumerate
// installed apps without needing any directory listing.
static int mpgLSProxyCount = 0;
static int mpgMIAppCount = 0;

- (NSArray<NSURL *> *)mpgInstalledAppContainers {
    NSMutableArray *urls = [NSMutableArray array];
    NSMutableDictionary *names = [NSMutableDictionary dictionary];
    mpgLSProxyCount = 0;
    mpgMIAppCount = 0;

    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    id ws = wsCls ? ((id (*)(id, SEL))objc_msgSend)(
        wsCls, NSSelectorFromString(@"defaultWorkspace")) : nil;
    NSArray *apps = ws ? ((id (*)(id, SEL))objc_msgSend)(
        ws, NSSelectorFromString(@"allApplications")) : nil;
    mpgLSProxyCount = (int)apps.count;
    for (id proxy in apps ?: @[]) {
        NSURL *u = [proxy valueForKey:@"dataContainerURL"];
        if (![u isKindOfClass:[NSURL class]] || !u.path.length) continue;
        if (names[u.path]) continue;
        NSString *name = [proxy valueForKey:@"localizedName"];
        NSString *bid = [proxy valueForKey:@"bundleIdentifier"];
        if (![name isKindOfClass:[NSString class]] || !name.length)
            name = ([bid isKindOfClass:[NSString class]] && bid.length)
                   ? bid : u.lastPathComponent;
        [urls addObject:u];
        names[u.path] = name;
    }

    if (urls.count == 0) {
        // Fallback: MobileInstallation.framework — installd's own registry.
        void *mi = dlopen("/System/Library/PrivateFrameworks/MobileInstallation.framework/MobileInstallation",
                          RTLD_NOW | RTLD_LOCAL);
        typedef CFTypeRef (*mpMILookup)(CFTypeRef);
        mpMILookup lookup = (mpMILookup)(mi ? dlsym(mi, "MobileInstallationLookup") : NULL);
        if (lookup) {
            NSDictionary *dict = CFBridgingRelease(lookup(NULL));
            for (NSString *bid in dict ?: @{}) {
                NSDictionary *info = dict[bid];
                if (![info isKindOfClass:[NSDictionary class]]) continue;
                NSString *c = info[@"Container"];
                if (![c isKindOfClass:[NSString class]] || !c.length) continue;
                mpgMIAppCount++;
                NSURL *u = [NSURL fileURLWithPath:c isDirectory:YES];
                if (names[u.path]) continue;
                NSString *name = info[@"CFBundleDisplayName"];
                if (![name isKindOfClass:[NSString class]] || !name.length) name = bid;
                [urls addObject:u];
                names[u.path] = name;
            }
        }
        if (mi) dlclose(mi);
    }

    if (urls.count == 0) {
        // Last resort: read every app bundle's Info.plist inside the Bundle
        // containers (reachable via the bundle-container extension). Entries
        // carry pseudo URLs; the data container is resolved lazily on tap.
        NSFileManager *fm = [NSFileManager defaultManager];
        NSArray *bases = @[@"/var/containers/Bundle/Application",
                           @"/var/mobile/Containers/Bundle/Application"];
        for (NSString *base in bases) {
            for (NSString *uuid in [fm contentsOfDirectoryAtPath:base error:nil] ?: @[]) {
                NSString *dir = [base stringByAppendingPathComponent:uuid];
                for (NSString *leaf in [fm contentsOfDirectoryAtPath:dir error:nil] ?: @[]) {
                    if (![leaf.pathExtension isEqualToString:@"app"]) continue;
                    NSString *pl = [[dir stringByAppendingPathComponent:leaf]
                                    stringByAppendingPathComponent:@"Info.plist"];
                    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:pl];
                    NSString *bid = info[@"CFBundleIdentifier"];
                    if (!bid.length) continue;
                    NSString *name = info[@"CFBundleDisplayName"];
                    if (![name isKindOfClass:[NSString class]] || !name.length)
                        name = info[@"CFBundleName"];
                    if (![name isKindOfClass:[NSString class]] || !name.length) name = bid;
                    NSString *fake = [kMPGBidPrefix stringByAppendingString:bid];
                    if (names[fake]) continue;
                    [urls addObject:[NSURL fileURLWithPath:fake]];
                    names[fake] = name;
                    mpgMIAppCount++;
                }
            }
        }
    }

    _appNameMap = names;
    return [urls sortedArrayUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) {
        return [names[a.path] localizedStandardCompare:names[b.path]];
    }];
}

- (NSString *)relativePath {
    NSString *root = _root.path;
    NSString *cur = _current.path;
    if ([cur isEqualToString:kMPGAppsView]) return @"所有 App";
    if (mpgLocalStoragePath) {
        if ([cur isEqualToString:mpgLocalStoragePath]) return @"我的 iPhone 根目录";
        NSString *lsPrefix = [mpgLocalStoragePath stringByAppendingString:@"/"];
        if ([cur hasPrefix:lsPrefix]) {
            NSString *rel = [[cur substringFromIndex:lsPrefix.length]
                stringByReplacingOccurrencesOfString:@"/" withString:@" › "];
            return [NSString stringWithFormat:@"我的 iPhone 根目录 › %@", rel];
        }
    }
    for (NSString *p in _appNameMap) {
        if ([cur isEqualToString:p]) return _appNameMap[p];
        NSString *prefix = [p stringByAppendingString:@"/"];
        if ([cur hasPrefix:prefix]) {
            NSString *rel = [[cur substringFromIndex:prefix.length]
                stringByReplacingOccurrencesOfString:@"/" withString:@" › "];
            return [NSString stringWithFormat:@"%@ › %@", _appNameMap[p], rel];
        }
    }
    if ([cur isEqualToString:root]) return @"我的 iPhone › Minis";
    NSString *prefix = [root stringByAppendingString:@"/"];
    if ([cur hasPrefix:prefix]) {
        NSString *rel = [cur substringFromIndex:prefix.length];
        rel = [rel stringByReplacingOccurrencesOfString:@"/" withString:@" › "];
        return [NSString stringWithFormat:@"Minis › %@", rel];
    }
    if ([cur isEqualToString:@"/"]) return @"整个文件系统";
    return cur;  // escalated browsing outside the sandbox — show the real path
}

- (void)reload {
    // Synthetic aggregate view — no filesystem enumeration at all.
    if ([_current.path isEqualToString:kMPGAppsView]) {
        _entries = [self mpgInstalledAppContainers];
        _backButton.hidden = NO;
        _titleLabel.text = @"所有 App";
        _pathLabel.text = [NSString stringWithFormat:@"%lu 个 App", (unsigned long)_entries.count];
        [_selectButton setTitle:@"请进入一个 App 文件夹" forState:UIControlStateNormal];
        _selectButton.enabled = NO;
        if (_entries.count == 0) {
            UILabel *empty = [[UILabel alloc] init];
            empty.text = [NSString stringWithFormat:
                @"未获取到 App 列表\n（LS:%d 项 / MI:%d 项）",
                mpgLSProxyCount, mpgMIAppCount];
            empty.numberOfLines = 0;
            empty.textAlignment = NSTextAlignmentCenter;
            empty.textColor = [UIColor secondaryLabelColor];
            empty.font = [UIFont systemFontOfSize:14];
            _table.backgroundView = empty;
        } else {
            _table.backgroundView = nil;
        }
        [_table reloadData];
        [_table.refreshControl endRefreshing];

        // Last resort when every registry lookup fails: brute-force inodes
        // on the data volume via fsgetpath (ignores readdir permission).
        // Runs off-main — millions of syscalls take seconds.
        if (_entries.count == 0 && !_pathleakRunning) {
            _pathleakRunning = YES;
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                NSArray *paths = mpgPathLeak(@"/var/mobile/Containers/Data/Application");
                dispatch_async(dispatch_get_main_queue(), ^{
                    _pathleakRunning = NO;
                    if (![_current.path isEqualToString:kMPGAppsView]) return;
                    if (paths.count) {
                        NSMutableArray *u = [NSMutableArray array];
                        for (NSString *p in paths)
                            [u addObject:[NSURL fileURLWithPath:p isDirectory:YES]];
                        _entries = u;
                        _table.backgroundView = nil;
                        _pathLabel.text = [NSString stringWithFormat:
                            @"%lu 个 App（inode 枚举）", (unsigned long)_entries.count];
                        [_table reloadData];
                    }
                });
            });
        }
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *keys = @[NSURLIsDirectoryKey, NSURLNameKey, NSURLFileSizeKey];
    NSArray *items = [fm contentsOfDirectoryAtURL:_current
                       includingPropertiesForKeys:keys
                                          options:NSDirectoryEnumerationSkipsHiddenFiles
                                            error:nil];
    NSMutableArray *dirs = [NSMutableArray array];
    NSMutableArray *files = [NSMutableArray array];
    for (NSURL *url in items) {
        NSNumber *isDir = nil;
        [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if ([isDir boolValue]) [dirs addObject:url]; else [files addObject:url];
    }
    NSComparator cmp = ^NSComparisonResult(NSURL *a, NSURL *b) {
        return [a.lastPathComponent localizedStandardCompare:b.lastPathComponent];
    };
    [dirs sortUsingComparator:cmp];
    [files sortUsingComparator:cmp];
    NSMutableArray *all = [dirs mutableCopy];
    [all addObjectsFromArray:files];

    BOOL atRoot = [_current.path isEqualToString:_root.path];
    if (atRoot && _escalated) {
        // Gateway rows — only paths worse_query can actually extend:
        // container roots per the PoC README. Insertion order is reversed.
        [all insertObject:[NSURL fileURLWithPath:@"/var/containers/Shared/SystemGroup" isDirectory:YES] atIndex:0];
        [all insertObject:[NSURL fileURLWithPath:@"/var/mobile/Containers/Shared/AppGroup" isDirectory:YES] atIndex:0];
        [all insertObject:[NSURL fileURLWithPath:kMPGAppsView] atIndex:0];
        if (mpgLocalStoragePath) {
            [all insertObject:[NSURL fileURLWithPath:mpgLocalStoragePath isDirectory:YES] atIndex:0];
        }
    }
    _entries = all;

    _backButton.hidden = atRoot;
    NSString *name = atRoot ? @"Minis" : _current.lastPathComponent;
    if ([_current.path isEqualToString:@"/"]) name = @"文件系统";
    _titleLabel.text = name;
    if (atRoot) {
        _pathLabel.text = _escalated
            ? [NSString stringWithFormat:@"我的 iPhone › Minis · 扩展已验证 ×%d", mpgWQSuccessCount]
            : [NSString stringWithFormat:@"我的 iPhone › Minis · 扩展未生效 (%d)", mpgWQLastErr];
    } else {
        _pathLabel.text = [self relativePath];
    }
    [_selectButton setTitle:[NSString stringWithFormat:@"选择「%@」", name]
                   forState:UIControlStateNormal];
    _selectButton.enabled = YES;

    if (_entries.count == 0) {
        // Plain full-frame label: UITableView.backgroundView fills the table
        // bounds, so centered text lands in the middle without autolayout.
        UILabel *empty = [[UILabel alloc] init];
        empty.text = @"空文件夹\n\n在文件 App 的「我的 iPhone › Minis」里\n整理文件夹后下拉刷新\n或点「从系统导入」直接挂载外部文件夹";
        empty.numberOfLines = 0;
        empty.textAlignment = NSTextAlignmentCenter;
        empty.textColor = [UIColor secondaryLabelColor];
        empty.font = [UIFont systemFontOfSize:14];
        _table.backgroundView = empty;
    } else {
        _table.backgroundView = nil;
    }

    [_table reloadData];
    [_table.refreshControl endRefreshing];
}

- (void)goBack {
    if ([_current.path isEqualToString:_root.path]) return;
    if ([_current.path isEqualToString:kMPGAppsView] ||
        (mpgLocalStoragePath && [_current.path isEqualToString:mpgLocalStoragePath])) {
        _current = _root;
        [self reload];
        return;
    }
    NSURL *up = [_current URLByDeletingLastPathComponent];
    // The container parent can't be listed — bounce to the aggregate view.
    if ([up.path isEqualToString:@"/var/mobile/Containers/Data/Application"] ||
        [up.path isEqualToString:@"/private/var/mobile/Containers/Data/Application"]) {
        up = [NSURL fileURLWithPath:kMPGAppsView];
    } else if ([up.path isEqualToString:_current.path]) {
        // Filesystem ceiling — nowhere higher to go.
        up = _root;
    } else if (![up.path hasPrefix:_root.path] &&
               !mpgPathCovered(up.path)) {
        // Intermediate dirs outside any consumed extension are unlistable
        // dead zones — never climb into them, bounce straight home.
        up = _root;
    }
    _current = up;
    [self reload];
}

- (void)cancel {
    [_host dismissViewControllerAnimated:YES completion:nil];
}

- (void)newFolder {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"新建文件夹"
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"文件夹名称";
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"创建" style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        MPGFolderBrowser *s = weakSelf;
        if (!s) return;
        NSString *name = alert.textFields.firstObject.text;
        name = [name stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (name.length == 0 || [name containsString:@"/"]) return;
        NSURL *dst = [s->_current URLByAppendingPathComponent:name];
        [[NSFileManager defaultManager] createDirectoryAtURL:dst
                                 withIntermediateDirectories:NO
                                                  attributes:nil
                                                       error:nil];
        [s reload];
    }]];
    [_host presentViewController:alert animated:YES completion:nil];
}

- (void)importFromSystem {
    UTType *folder = [UTType typeWithIdentifier:@"public.folder"];
    if (!folder) return;
    // In-place system picking (asCopy=NO): the URL points at the ORIGINAL
    // folder — no copying, edits stay in sync. The bypass flag keeps our own
    // substitution hook from intercepting this picker (its type list is
    // exactly [public.folder], which would otherwise match mount detection).
    mpgBypassPickerHook = YES;
    UIDocumentPickerViewController *picker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[folder]
                                                                    asCopy:NO];
    mpgBypassPickerHook = NO;
    if (!picker) return;
    picker.allowsMultipleSelection = NO;
    picker.delegate = self;
    [_host presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller
    didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    // Hand the original in-place URL straight back to the mount entry point —
    // identical handoff to picking a sandbox folder in this browser. The
    // picker grants security scope before returning, so the mount flow's
    // immediate bookmark creation happens under the best conditions.
    UIViewController *vc = _host;
    id del = ((id (*)(id, SEL))objc_msgSend)(vc, @selector(delegate));
    SEL cb = @selector(documentPicker:didPickDocumentsAtURLs:);
    if (del && [del respondsToSelector:cb]) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(del, cb, vc, @[url]);
    }
    [vc dismissViewControllerAnimated:YES completion:nil];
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

- (BOOL)mpgIsDir:(NSURL *)url {
    NSNumber *isDir = nil;
    [url getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
    return [isDir boolValue];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_entries.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cellID = @"MPGFolderCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cellID];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                      reuseIdentifier:cellID];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:12];
    }
    NSURL *url = _entries[(NSUInteger)indexPath.row];
    BOOL sentinel = [url.path isEqualToString:kMPGAppsView];
    BOOL pseudoBid = [url.path hasPrefix:kMPGBidPrefix];
    BOOL isDir = sentinel || pseudoBid || [self mpgIsDir:url];
    NSString *name = _appNameMap[url.path] ?: url.lastPathComponent;
    BOOL fsRoot = [url.path isEqualToString:@"/"];
    BOOL iCloud = [url.path containsString:@"Mobile Documents"];
    BOOL appData = [url.path hasSuffix:@"Data/Application"];
    BOOL localStore = mpgLocalStoragePath && [url.path isEqualToString:mpgLocalStoragePath];
    cell.textLabel.text = sentinel ? @"所有 App"
                        : localStore ? @"我的 iPhone 根目录"
                        : fsRoot ? @"整个文件系统"
                        : iCloud ? @"iCloud Drive"
                        : appData ? @"原始 App 容器"
                        : name;

    if (sentinel || fsRoot || iCloud || appData || localStore) {
        cell.imageView.image = [UIImage systemImageNamed:
            sentinel ? @"app.fill" :
            localStore ? @"iphone" :
            fsRoot ? @"externaldrive.fill" : iCloud ? @"icloud.fill" : @"square.grid.2x2.fill"];
        cell.imageView.tintColor = [UIColor systemGreenColor];
        cell.textLabel.textColor = [UIColor labelColor];
        cell.detailTextLabel.text = sentinel ? @"各 App 的文档与数据（按名称）"
                                  : localStore ? @"Files 首页的自建文件和文件夹"
                                  : fsRoot ? @"浏览并挂载任意文件夹"
                                  : iCloud ? @"iCloud 云盘本地文件"
                                  : @"按容器 UUID 浏览";
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    } else if (isDir) {
        BOOL isApp = (_appNameMap[url.path] != nil);
        cell.imageView.image = [UIImage systemImageNamed:isApp ? @"app.fill" : @"folder.fill"];
        cell.imageView.tintColor = isApp ? [UIColor systemIndigoColor] : [UIColor systemBlueColor];
        cell.textLabel.textColor = [UIColor labelColor];
        if (pseudoBid) {
            cell.detailTextLabel.text = [url.path substringFromIndex:kMPGBidPrefix.length];
        } else {
            NSArray *children = [[NSFileManager defaultManager]
                contentsOfDirectoryAtURL:url includingPropertiesForKeys:nil
                                 options:NSDirectoryEnumerationSkipsHiddenFiles
                                   error:nil];
            cell.detailTextLabel.text = children == nil
                ? @"点击打开"
                : (children.count
                   ? [NSString stringWithFormat:@"%lu 项", (unsigned long)children.count]
                   : @"空");
        }
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    } else {
        cell.imageView.image = [UIImage systemImageNamed:@"doc"];
        cell.imageView.tintColor = [UIColor secondaryLabelColor];
        cell.textLabel.textColor = [UIColor secondaryLabelColor];
        NSNumber *size = nil;
        [url getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
        cell.detailTextLabel.text =
            [NSByteCountFormatter stringFromByteCount:[size longLongValue]
                                           countStyle:NSByteCountFormatterCountStyleFile];
        cell.accessoryType = UITableViewCellAccessoryNone;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSURL *url = _entries[(NSUInteger)indexPath.row];
    BOOL sentinel = [url.path isEqualToString:kMPGAppsView];
    // Pseudo bundle-ID entries: resolve the real data container via MCM,
    // then fall through to normal escalation + navigation.
    if ([url.path hasPrefix:kMPGBidPrefix]) {
        NSString *bid = [url.path substringFromIndex:kMPGBidPrefix.length];
        NSString *real = mpgResolveAppContainer(bid);
        if (!real.length) return;
        NSString *disp = _appNameMap[url.path];
        url = [NSURL fileURLWithPath:real isDirectory:YES];
        if (disp.length) _appNameMap[url.path] = disp;
    }
    // Lazy escalation BEFORE the isDir probe: without the extension even
    // stat may be denied on foreign containers. Extensions are subtree-
    // scoped, so normalize to the container-level root first.
    if (!sentinel && ![url.path hasPrefix:_root.path]) {
        mpgEscalatePath(mpgContainerRoot(url.path));
    }
    if (!sentinel && ![self mpgIsDir:url]) return;
    _current = url;
    [self reload];
    // inode-enumerated containers show UUIDs — resolve a display name from
    // the container's own metadata plist (readable once its extension is on).
    if ([url.path containsString:@"/Containers/Data/Application/"] &&
        !_appNameMap[url.path]) [self mpgNameContainer:url];
}

- (void)mpgNameContainer:(NSURL *)url {
    NSString *mp = [url.path stringByAppendingPathComponent:
        @".com.apple.mobile_container_manager.metadata.plist"];
    NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:mp];
    NSString *bid = meta[@"MCMMetadataIdentifier"];
    if (![bid isKindOfClass:[NSString class]] || !bid.length) return;
    Class proxyCls = NSClassFromString(@"LSApplicationProxy");
    id proxy = proxyCls ? ((id (*)(id, SEL, id))objc_msgSend)(proxyCls,
        NSSelectorFromString(@"applicationProxyForIdentifier:"), bid) : nil;
    NSString *name = [proxy valueForKey:@"localizedName"];
    if ([name isKindOfClass:[NSString class]] && name.length)
        _appNameMap[url.path] = name;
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

        // 4) worse_query escalation in EVERY injected process — extensions
        //    are per-process, so each binary needs its own tokens.
        mpgTryEscalate();
    }
}
