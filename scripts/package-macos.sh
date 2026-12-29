#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

: "${VERSION:?VERSION is required}"
: "${QT_ROOT:?QT_ROOT is required}"

export PATH="$QT_ROOT/bin:$PATH"

build_dir="$repo_root/build/release-ui"
dist_dir="$repo_root/dist"
stage="$dist_dir/stage-macos"
app="$stage/vpslv-ui.app"
archive="$dist_dir/vpslv-ui_${VERSION}_macos-universal.zip"
core_dir="$dist_dir/release-core"

rm -rf "$build_dir" "$stage" "$archive" "$core_dir"
mkdir -p "$dist_dir" "$core_dir"

cmake_args=(
    -S ui
    -B "$build_dir"
    -G Ninja
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_PREFIX_PATH="$QT_ROOT"
    -DCMAKE_OSX_ARCHITECTURES="x86_64;arm64"
    -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0
    -DVPSLV_MACOS_BUNDLE=ON
    -DVPSLV_UI_VERSION="$VERSION"
)
if [ -n "${VPSLV_OSX_SYSROOT:-}" ]; then
    cmake_args+=("-DCMAKE_OSX_SYSROOT=$VPSLV_OSX_SYSROOT")
fi

cmake "${cmake_args[@]}"
cmake --build "$build_dir" --parallel

for arch in amd64 arm64; do
    (
        cd core
        GOOS=darwin GOARCH="$arch" CGO_ENABLED=0 go build \
            -trimpath \
            -ldflags="-s -w -X main.version=${VERSION}" \
            -o "../dist/release-core/vpslv-core-${arch}" ./cmd/vpslv-core
    )
done
lipo -create \
    "$core_dir/vpslv-core-amd64" \
    "$core_dir/vpslv-core-arm64" \
    -output "$core_dir/vpslv-core"

check_universal() {
    local binary="$1"
    local archs
    archs="$(lipo -archs "$binary")"
    local wanted
    for wanted in x86_64 arm64; do
        if [[ " $archs " != *" $wanted "* ]]; then
            echo "missing architecture $wanted in $binary (got: $archs)"
            exit 1
        fi
    done
}

check_universal "$core_dir/vpslv-core"
check_universal "$build_dir/vpslv-ui.app/Contents/MacOS/vpslv-ui"

cmake --install "$build_dir" --prefix "$stage"
rm -rf "$stage/share"

test -d "$app"
test -x "$app/Contents/MacOS/vpslv-ui"
test -f "$app/Contents/Resources/LICENSE"
test -f "$app/Contents/Resources/THIRD_PARTY_NOTICES.md"
test -f "$app/Contents/Resources/LICENSES/LGPL-3.0-only.txt"
plist="$app/Contents/Info.plist"
for key in CFBundleShortVersionString CFBundleVersion; do
    actual="$(/usr/libexec/PlistBuddy -c "Print :${key}" "$plist")"
    if [ "$actual" != "$VERSION" ]; then
        echo "Info.plist ${key} mismatch: got [$actual], want [$VERSION]"
        exit 1
    fi
done

cp "$core_dir/vpslv-core" "$app/Contents/MacOS/vpslv-core"
chmod +x "$app/Contents/MacOS/vpslv-core"

core_out="$("$app/Contents/MacOS/vpslv-core" version)"
core_want="vpslv-core ${VERSION} (schema 0.1)"
if [ "$core_out" != "$core_want" ]; then
    echo "core smoke failed: got [$core_out], want [$core_want]"
    exit 1
fi
echo "core smoke: $core_out"

cp LICENSE "$stage/LICENSE"
cp THIRD_PARTY_NOTICES.md "$stage/THIRD_PARTY_NOTICES.md"
mkdir -p "$stage/LICENSES"
cp LICENSES/LGPL-3.0-only.txt "$stage/LICENSES/LGPL-3.0-only.txt"

"$QT_ROOT/bin/macdeployqt" "$app" -always-overwrite

test -d "$app/Contents/Frameworks/QtWidgets.framework"
cocoa_plugin="$(find "$app/Contents/PlugIns" -name 'libqcocoa.dylib' -print -quit)"
if [ -z "$cocoa_plugin" ]; then
    echo "missing cocoa platform plugin after macdeployqt"
    exit 1
fi
offscreen_src="$QT_ROOT/plugins/platforms/libqoffscreen.dylib"
if [ ! -f "$offscreen_src" ]; then
    echo "missing Qt offscreen platform plugin"
    exit 1
fi
cp "$offscreen_src" "$app/Contents/PlugIns/platforms/libqoffscreen.dylib"

tmp_dir=""
keychain=""
cleanup() {
    if [ -n "$keychain" ]; then
        security delete-keychain "$keychain" >/dev/null 2>&1 || true
    fi
    if [ -n "$tmp_dir" ]; then
        rm -rf "$tmp_dir"
    fi
}
trap cleanup EXIT

sign_identity=""
if [ -n "${MACOS_CERTIFICATE:-}" ]; then
    tmp_dir="$(mktemp -d)"
    keychain="$tmp_dir/signing.keychain-db"
    keychain_pwd="${MACOS_KEYCHAIN_PWD:-$(openssl rand -hex 24)}"
    p12="$tmp_dir/cert.p12"
    openssl base64 -d -out "$p12" <<< "$MACOS_CERTIFICATE"
    security create-keychain -p "$keychain_pwd" "$keychain"
    security set-keychain-settings -lut 21600 "$keychain"
    security unlock-keychain -p "$keychain_pwd" "$keychain"
    security import "$p12" -P "${MACOS_CERTIFICATE_PWD:?MACOS_CERTIFICATE_PWD is required}" \
        -A -t cert -f pkcs12 -k "$keychain"
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
        -k "$keychain_pwd" "$keychain" >/dev/null
    security list-keychains -d user -s "$keychain"
    identities="$(security find-identity -v -p codesigning "$keychain")"
    sign_identity="$(awk -F'"' '/Developer ID Application/ {print $2; exit}' <<< "$identities")"
    if [ -z "$sign_identity" ]; then
        echo "Developer ID Application identity not found in signing certificate"
        exit 1
    fi
    echo "using Developer ID identity for signing"
fi

/usr/bin/xattr -cr "$app"
if [ -n "$sign_identity" ]; then
    codesign --force --deep --options runtime --timestamp --sign "$sign_identity" "$app"
else
    codesign --force --deep --sign - "$app"
fi
codesign --verify --deep --strict --verbose=2 "$app"

if [ -n "$sign_identity" ] && [ -n "${APPLE_ID:-}" ] \
    && [ -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ]; then
    notary_zip="$tmp_dir/notarize.zip"
    ditto -c -k --sequesterRsrc --keepParent "$app" "$notary_zip"
    xcrun notarytool submit "$notary_zip" \
        --apple-id "$APPLE_ID" \
        --password "$APPLE_APP_SPECIFIC_PASSWORD" \
        --team-id "$APPLE_TEAM_ID" \
        --wait
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
elif [ -n "$sign_identity" ]; then
    echo "notarization credentials not set; signed without notarization"
else
    echo "signing certificate not set; using ad-hoc signature"
fi

ditto -c -k --norsrc --noextattr "$stage" "$archive"

listing="$(unzip -Z1 "$archive")"
for entry in \
    "vpslv-ui.app/Contents/MacOS/vpslv-ui" \
    "vpslv-ui.app/Contents/MacOS/vpslv-core" \
    "vpslv-ui.app/Contents/Resources/LICENSES/LGPL-3.0-only.txt" \
    "LICENSE" \
    "THIRD_PARTY_NOTICES.md" \
    "LICENSES/LGPL-3.0-only.txt"; do
    if ! grep -Fqx -- "$entry" <<< "$listing"; then
        echo "archive missing entry: $entry"
        exit 1
    fi
done

QT_QPA_PLATFORM=offscreen "$app/Contents/MacOS/vpslv-ui" >/dev/null 2>&1 &
ui_pid=$!
sleep 3
if ! kill -0 "$ui_pid" 2>/dev/null; then
    wait "$ui_pid" || true
    echo "packaged macOS UI exited before smoke timeout"
    exit 1
fi
kill "$ui_pid" 2>/dev/null || true
wait "$ui_pid" 2>/dev/null || true
echo "UI smoke: packaged app stayed alive offscreen"

ls -l "$archive"
