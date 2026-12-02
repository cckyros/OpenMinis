#!/usr/bin/env python3
"""Patch MinisFileProvider.appex Info.plist inside an unsigned Minis IPA.

Points NSExtensionFileProviderDocumentGroup at the app group that the signing
profile actually provisions, so fileproviderd hands the FileProvider domain
the right container. This is an IPA-level plist edit — safe, no code signing
involved. Run BEFORE LCSign injection + signing.

Usage: python patch_ipa.py <input.ipa> <output.ipa> [group_id]
"""
import plistlib
import sys
import zipfile

if len(sys.argv) < 3:
    sys.exit("Usage: python patch_ipa.py <input.ipa> <output.ipa> [group_id]")

SRC = sys.argv[1]
DST = sys.argv[2]
NEW_GROUP = sys.argv[3] if len(sys.argv) > 3 else "group.fumeijun.top"
TARGET = "Payload/Minis.app/PlugIns/MinisFileProvider.appex/Info.plist"
KEY = "NSExtensionFileProviderDocumentGroup"

patched = False
binpatched = False

# Mount-folder validation bypass.
#
# The release binary validates picked mount paths against Minis's own
# container prefixes (pure string canonicalization + prefix compare, no
# symlink resolution, no case folding) and rejects with enum codes:
#   w0=0 ok / 1 /Volumes / 2 inside own data / 3 contains own data.
# The validator is an internal Swift function — not hookable at runtime —
# but the IPA is ours before signing, so neuter it statically:
# replace the first two instructions with `mov w0, #0; ret` (always pass).
# LCSign re-signs afterwards, so the static patch is legitimate.
# Exact for Minis 1.17 (15); verified against the unsigned binary.
MAIN_BINARY = "Payload/Minis.app/Minis"
VAL_OFFSET = 0x20358C  # file offset of the validator in 1.17(15) arm64
VAL_EXPECT = bytes.fromhex("ff8302d1fc6f04a9")  # sub sp,sp,#0xa0; stp x28,x27,...
VAL_PATCH = bytes.fromhex("00008052c0035fd6")  # mov w0, #0 ; ret

with zipfile.ZipFile(SRC) as zin, zipfile.ZipFile(DST, "w") as zout:
    for item in zin.infolist():
        data = zin.read(item.filename)
        if item.filename == TARGET:
            plist = plistlib.loads(data)
            ext = plist.get("NSExtension")
            if isinstance(ext, dict) and KEY in ext:
                old = ext[KEY]
                ext[KEY] = NEW_GROUP
                fmt = plistlib.FMT_BINARY if data[:8] == b"bplist00" else plistlib.FMT_XML
                data = plistlib.dumps(plist, fmt=fmt, sort_keys=False)
                patched = True
                print(f"patched {KEY}: {old} -> {NEW_GROUP}")
            else:
                print(f"warning: {KEY} not found in {TARGET}", file=sys.stderr)
        elif item.filename == MAIN_BINARY:
            if data[:4] != bytes.fromhex("cffaedfe"):
                sys.exit("main binary is not thin arm64 — refusing to patch")
            actual = data[VAL_OFFSET:VAL_OFFSET + 8]
            if actual != VAL_EXPECT:
                sys.exit(
                    f"validator bytes mismatch at {VAL_OFFSET:#x}: "
                    f"{actual.hex()} != {VAL_EXPECT.hex()} — binary version "
                    "differs from 1.17(15), patch offsets invalid"
                )
            data = data[:VAL_OFFSET] + VAL_PATCH + data[VAL_OFFSET + 8:]
            binpatched = True
            print(f"patched mount validation at {VAL_OFFSET:#x}: always pass")
        zout.writestr(item, data)

if not patched:
    sys.exit("target plist not found — IPA layout may differ")
if not binpatched:
    sys.exit("main binary not found — IPA layout may differ")
print(f"wrote {DST}")
