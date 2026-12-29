#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

: "${VERSION:?VERSION is required}"
: "${QT_ROOT:?QT_ROOT is required}"

build_dir="$repo_root/build/release-ui"
dist_dir="$repo_root/dist"
stage="$dist_dir/stage-windows"
smoke="$dist_dir/smoke-windows"
archive="$dist_dir/vpslv-ui_${VERSION}_windows-x64.zip"

rm -rf "$build_dir" "$stage" "$smoke" "$archive"
mkdir -p "$dist_dir"

cmake -S ui -B "$build_dir" -G "Visual Studio 17 2022" -A x64 \
    -DCMAKE_PREFIX_PATH="$QT_ROOT" \
    -DCMAKE_INSTALL_BINDIR=. \
    -DVPSLV_UI_VERSION="$VERSION"
cmake --build "$build_dir" --config Release --parallel
cmake --install "$build_dir" --config Release --prefix "$(cygpath -m "$stage")"

rm -rf "$stage/share"

(
    cd core
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build \
        -trimpath \
        -ldflags="-s -w -X main.version=${VERSION}" \
        -o "../dist/stage-windows/vpslv-core.exe" ./cmd/vpslv-core
)

windeployqt="$QT_ROOT/bin/windeployqt.exe"
if [ ! -f "$windeployqt" ]; then
    echo "windeployqt not found at $windeployqt"
    exit 1
fi

if [ -z "${VCINSTALLDIR:-}" ]; then
    vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe"
    if [ -f "$vswhere" ]; then
        vs_path="$("$vswhere" -latest -products '*' \
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 \
            -property installationPath | tr -d '\r')"
        if [ -n "$vs_path" ]; then
            vs_path="${vs_path//\\//}"
            VCINSTALLDIR="$vs_path/VC"
            export VCINSTALLDIR
        fi
    fi
fi
if [ -z "${VCINSTALLDIR:-}" ]; then
    echo "VCINSTALLDIR is not set and Visual Studio was not found via vswhere"
    exit 1
fi

"$windeployqt" --release --no-translations --compiler-runtime \
    --dir "$(cygpath -w "$stage")" "$(cygpath -w "$stage/vpslv-ui.exe")"

redist_root="$(cygpath -u "$VCINSTALLDIR")/Redist/MSVC"
crt_dirs=()
while IFS= read -r dir; do
    crt_dirs+=("$dir")
done < <(find "$redist_root" -maxdepth 3 -type d -path '*/x64/Microsoft.VC*.CRT' | sort -V)
if [ "${#crt_dirs[@]}" -eq 0 ]; then
    echo "MSVC CRT redist directory not found under $redist_root"
    exit 1
fi
crt_dir="${crt_dirs[${#crt_dirs[@]}-1]}"
for dll in "$crt_dir"/*.dll; do
    if [ -f "$dll" ]; then
        cp "$dll" "$stage/"
    fi
done
rm -f "$stage/vc_redist.x64.exe"

if [ -f "$QT_ROOT/plugins/platforms/qoffscreen.dll" ] \
    && [ ! -f "$stage/platforms/qoffscreen.dll" ]; then
    cp "$QT_ROOT/plugins/platforms/qoffscreen.dll" "$stage/platforms/qoffscreen.dll"
fi

cp LICENSE "$stage/LICENSE"
cp THIRD_PARTY_NOTICES.md "$stage/THIRD_PARTY_NOTICES.md"
mkdir -p "$stage/LICENSES"
cp LICENSES/LGPL-3.0-only.txt "$stage/LICENSES/LGPL-3.0-only.txt"

for file in \
    vpslv-ui.exe \
    vpslv-core.exe \
    Qt6Core.dll \
    Qt6Gui.dll \
    Qt6Widgets.dll \
    platforms/qwindows.dll \
    platforms/qoffscreen.dll \
    vcruntime140.dll \
    msvcp140.dll \
    LICENSE \
    THIRD_PARTY_NOTICES.md \
    LICENSES/LGPL-3.0-only.txt; do
    if [ ! -f "$stage/$file" ]; then
        echo "missing staged file: $file"
        find "$stage" -maxdepth 2 -type f | sort
        exit 1
    fi
done

archive_win="$(cygpath -w "$archive")"
smoke_win="$(cygpath -w "$smoke")"
export UI_ZIP="$archive_win"
export UI_SMOKE_DIR="$smoke_win"

pwsh -NoProfile -Command "Compress-Archive -Path 'dist/stage-windows/*' -DestinationPath \$env:UI_ZIP -Force"
pwsh -NoProfile -Command "Expand-Archive -Path \$env:UI_ZIP -DestinationPath \$env:UI_SMOKE_DIR -Force"

for file in \
    vpslv-ui.exe \
    vpslv-core.exe \
    Qt6Core.dll \
    Qt6Gui.dll \
    Qt6Widgets.dll \
    platforms/qwindows.dll \
    platforms/qoffscreen.dll \
    vcruntime140.dll \
    msvcp140.dll \
    LICENSE \
    THIRD_PARTY_NOTICES.md \
    LICENSES/LGPL-3.0-only.txt; do
    if [ ! -f "$smoke/$file" ]; then
        echo "archive missing file: $file"
        exit 1
    fi
done

core_out="$("$smoke/vpslv-core.exe" version)"
core_want="vpslv-core ${VERSION} (schema 0.1)"
if [ "$core_out" != "$core_want" ]; then
    echo "core smoke failed: got [$core_out], want [$core_want]"
    exit 1
fi
echo "core smoke: $core_out"

UI_SMOKE_EXE="$(cygpath -w "$smoke/vpslv-ui.exe")"
export UI_SMOKE_EXE
pwsh -NoProfile -Command - <<'POWERSHELL'
$env:QT_QPA_PLATFORM = "offscreen"
$p = Start-Process -FilePath $env:UI_SMOKE_EXE -PassThru
Start-Sleep -Seconds 3
if ($p.HasExited) {
  Write-Error "vpslv-ui exited early with code $($p.ExitCode)"
  exit 1
}
Stop-Process -Id $p.Id -Force
POWERSHELL
echo "UI smoke: packaged app stayed alive offscreen"

ls -l "$archive"
