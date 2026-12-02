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

SRC = sys.argv[1]
DST = sys.argv[2]
NEW_GROUP = sys.argv[3] if len(sys.argv) > 3 else "group.fumeijun.top"
TARGET = "Payload/Minis.app/PlugIns/MinisFileProvider.appex/Info.plist"
KEY = "NSExtensionFileProviderDocumentGroup"

patched = False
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
        zout.writestr(item, data)

if not patched:
    sys.exit("target plist not found — IPA layout may differ")
print(f"wrote {DST}")
