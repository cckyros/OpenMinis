#!/bin/bash
# Build MinisGroupRedirect.dylib for iOS arm64.
# Requires macOS with Xcode command line tools (iPhoneOS SDK).
set -euo pipefail
cd "$(dirname "$0")"

OUT="${1:-MinisGroupRedirect.dylib}"

xcrun -sdk iphoneos clang \
    -target arm64-apple-ios15.0 \
    -fobjc-arc -O2 -dynamiclib \
    -framework Foundation \
    -install_name @rpath/MinisGroupRedirect.dylib \
    -o "$OUT" \
    MinisGroupRedirect.m

# Ad-hoc sign so the binary is well-formed; LCSign re-signs on injection anyway.
codesign -s - "$OUT" 2>/dev/null || true

echo "built: $OUT"
file "$OUT" 2>/dev/null || true
