#!/bin/bash
# Build MinisPortableGroup.dylib for iOS arm64.
# Requires macOS with Xcode command line tools (iPhoneOS SDK).
set -euo pipefail
cd "$(dirname "$0")"

OUT="${1:-MinisPortableGroup.dylib}"

xcrun -sdk iphoneos clang \
    -target arm64-apple-ios15.0 \
    -fobjc-arc -O2 -dynamiclib \
    -framework Foundation \
    -framework Security \
    -framework UniformTypeIdentifiers \
    -framework UIKit \
    -framework CoreGraphics \
    -install_name @rpath/MinisPortableGroup.dylib \
    -o "$OUT" \
    MinisPortableGroup.m

# Ad-hoc sign so the binary is well-formed; LCSign re-signs on injection anyway.
codesign -s - "$OUT" 2>/dev/null || true

echo "built: $OUT"
file "$OUT" 2>/dev/null || true
