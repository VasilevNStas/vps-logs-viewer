#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

: "${VERSION:?VERSION is required}"
: "${QT_ROOT:?QT_ROOT is required}"

build_dir="$repo_root/build/release-ui"
appdir="$repo_root/build/AppDir"
tools_dir="$repo_root/build/linuxdeploy-tools"
dist_dir="$repo_root/dist"
tar_file="$dist_dir/vpslv-ui_${VERSION}_linux-x86_64.tar.gz"
appimage="$dist_dir/vpslv-ui_${VERSION}_linux-x86_64.AppImage"

download_verified() {
    local url="$1"
    local want="$2"
    local dest="$3"
    if [ ! -f "$dest" ]; then
        curl -fsSL --retry 3 --connect-timeout 20 -o "$dest" "$url"
    fi
    local actual
    actual="$(sha256sum "$dest" | awk '{print $1}')"
    if [ "$actual" != "$want" ]; then
        echo "checksum mismatch for $dest: got $actual, want $want"
        exit 1
    fi
    chmod +x "$dest"
}

mkdir -p "$tools_dir" "$dist_dir"
download_verified \
    "https://github.com/linuxdeploy/linuxdeploy/releases/download/1-alpha-20251107-1/linuxdeploy-x86_64.AppImage" \
    "c20cd71e3a4e3b80c3483cef793cda3f4e990aca14014d23c544ca3ce1270b4d" \
    "$tools_dir/linuxdeploy-x86_64.AppImage"
download_verified \
    "https://github.com/linuxdeploy/linuxdeploy-plugin-qt/releases/download/1-alpha-20250213-1/linuxdeploy-plugin-qt-x86_64.AppImage" \
    "15106be885c1c48a021198e7e1e9a48ce9d02a86dd0a1848f00bdbf3c1c92724" \
    "$tools_dir/linuxdeploy-plugin-qt-x86_64.AppImage"
download_verified \
    "https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage" \
    "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0" \
    "$tools_dir/appimagetool-x86_64.AppImage"

linuxdeploy="$tools_dir/linuxdeploy-x86_64.AppImage"
appimagetool="$tools_dir/appimagetool-x86_64.AppImage"

rm -rf "$build_dir" "$appdir" "$dist_dir/smoke-linux" "$tar_file" "$appimage"

cmake -S ui -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$QT_ROOT" \
    -DCMAKE_INSTALL_PREFIX="$appdir/usr" \
    -DVPSLV_UI_VERSION="$VERSION"
cmake --build "$build_dir" --parallel
cmake --install "$build_dir"

(
    cd core
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
        -trimpath \
        -ldflags="-s -w -X main.version=${VERSION}" \
        -o "../build/AppDir/usr/bin/vpslv-core" ./cmd/vpslv-core
)

test -x "$appdir/usr/bin/vpslv-ui"
test -x "$appdir/usr/bin/vpslv-core"
test -f "$appdir/usr/share/doc/vpslv-ui/LICENSE"
test -f "$appdir/usr/share/doc/vpslv-ui/THIRD_PARTY_NOTICES.md"
test -f "$appdir/usr/share/doc/vpslv-ui/LICENSES/LGPL-3.0-only.txt"

core_out="$("$appdir/usr/bin/vpslv-core" version)"
core_want="vpslv-core ${VERSION} (schema 0.1)"
if [ "$core_out" != "$core_want" ]; then
    echo "core smoke failed: got [$core_out], want [$core_want]"
    exit 1
fi
echo "core smoke: $core_out"

export PATH="$QT_ROOT/bin:$tools_dir:$PATH"
export QMAKE="$QT_ROOT/bin/qmake"
export LD_LIBRARY_PATH="$QT_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export EXTRA_PLATFORM_PLUGINS="libqoffscreen.so"
export APPIMAGE_EXTRACT_AND_RUN=1
export ARCH=x86_64

"$linuxdeploy" --appdir "$appdir" \
    --executable "$build_dir/vpslv-ui" \
    --desktop-file "$repo_root/ui/packaging/vpslv-ui.desktop" \
    --icon-file "$repo_root/ui/packaging/vpslv-ui.svg" \
    --plugin qt

qt_core="$(find "$appdir/usr" -name 'libQt6Core.so*' -print -quit)"
if [ -z "$qt_core" ]; then
    echo "Qt libraries were not deployed into AppDir"
    exit 1
fi
qt_lib_rel="${qt_core#"$appdir"/}"
qt_lib_dir_rel="$(dirname "$qt_lib_rel")"

qxcb="$(find "$appdir/usr" -name 'libqxcb.so' -print -quit)"
if [ -z "$qxcb" ]; then
    echo "xcb platform plugin was not deployed into AppDir"
    exit 1
fi
qt_plugins_rel="$(dirname "$(dirname "${qxcb#"$appdir"/}")")"

if [ ! -f "$appdir/$qt_plugins_rel/platforms/libqoffscreen.so" ]; then
    cp "$QT_ROOT/plugins/platforms/libqoffscreen.so" \
        "$appdir/$qt_plugins_rel/platforms/libqoffscreen.so"
fi

cp LICENSE "$appdir/LICENSE"
cp THIRD_PARTY_NOTICES.md "$appdir/THIRD_PARTY_NOTICES.md"
mkdir -p "$appdir/LICENSES"
cp LICENSES/LGPL-3.0-only.txt "$appdir/LICENSES/LGPL-3.0-only.txt"

apprun="$appdir/AppRun"
rm -f "$apprun"
cat > "$apprun" <<EOF
#!/bin/sh
HERE="\$(dirname "\$(readlink -f "\$0")")"
export LD_LIBRARY_PATH="\$HERE/${qt_lib_dir_rel}\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="\$HERE/${qt_plugins_rel}"
export QT_QPA_PLATFORM_PLUGIN_PATH="\$HERE/${qt_plugins_rel}/platforms"
exec "\$HERE/usr/bin/vpslv-ui" "\$@"
EOF
chmod +x "$apprun"

tar -czf "$tar_file" -C "$appdir" .
"$appimagetool" "$appdir" "$appimage"
chmod +x "$appimage"

assert_ui_stays_alive() {
    local timeout_sec="$1"
    shift
    local rc=0
    set +e
    timeout "$timeout_sec" "$@" >/dev/null 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 124 ]; then
        echo "UI smoke failed: expected timeout, got exit $rc ($*)"
        exit 1
    fi
}

smoke_tar="$dist_dir/smoke-linux/tar"
mkdir -p "$smoke_tar"
tar -xzf "$tar_file" -C "$smoke_tar"
test -x "$smoke_tar/AppRun"
test -x "$smoke_tar/usr/bin/vpslv-core"
test -f "$smoke_tar/THIRD_PARTY_NOTICES.md"
tar_core_out="$("$smoke_tar/usr/bin/vpslv-core" version)"
if [ "$tar_core_out" != "$core_want" ]; then
    echo "tar core smoke failed: got [$tar_core_out], want [$core_want]"
    exit 1
fi
QT_QPA_PLATFORM=offscreen assert_ui_stays_alive 5 "$smoke_tar/AppRun"
echo "tar smoke: extracted AppDir launched offscreen"

smoke_appimage="$dist_dir/smoke-linux/appimage"
mkdir -p "$smoke_appimage"
(
    cd "$smoke_appimage"
    "$appimage" --appimage-extract >/dev/null
)
extracted="$smoke_appimage/squashfs-root"
test -x "$extracted/AppRun"
test -x "$extracted/usr/bin/vpslv-core"
image_core_out="$("$extracted/usr/bin/vpslv-core" version)"
if [ "$image_core_out" != "$core_want" ]; then
    echo "AppImage core smoke failed: got [$image_core_out], want [$core_want]"
    exit 1
fi
QT_QPA_PLATFORM=offscreen assert_ui_stays_alive 5 "$extracted/AppRun"
QT_QPA_PLATFORM=offscreen APPIMAGE_EXTRACT_AND_RUN=1 \
    assert_ui_stays_alive 10 "$appimage"
echo "AppImage smoke: runtime and extracted app launched offscreen"

ls -l "$tar_file" "$appimage"
