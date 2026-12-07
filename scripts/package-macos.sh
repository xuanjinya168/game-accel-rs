#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

skip_build=0
force=0
dry_run=0
name_suffix=""

usage() {
    cat <<'EOF'
用法: scripts/package-macos.sh [选项]

  --skip-build    跳过 cargo build，复用已有的 target/release/game-accel
  --name <后缀>   给 DMG 文件名追加后缀，生成独立文件名（例如 --name r3）
  --force         允许覆盖 dist/ 中已存在的同名 DMG
  --dry-run       只打印将要写入的 DMG 路径并检查冲突，不构建也不打包
  -h, --help      显示本帮助

默认行为：若 dist/ 中已存在同名 DMG，脚本直接报错退出，避免覆盖回退镜像。
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-build)
            skip_build=1
            shift
            ;;
        --name)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "--name 需要一个后缀参数" >&2
                exit 2
            fi
            name_suffix="$2"
            shift 2
            ;;
        --force)
            force=1
            shift
            ;;
        --dry-run)
            dry_run=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "未知参数: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$(uname -s)" != Darwin ] || [ "$(uname -m)" != arm64 ]; then
    echo "Build this package on an Apple Silicon Mac." >&2
    exit 1
fi

version="$(awk -F '"' '/^version = "/ { print $2; exit }' Cargo.toml)"
# Keep Apple's numeric marketing version and encode the RC in the build identifier.
marketing_version="${version%%-*}"
build_version="$marketing_version"
if [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-rc\.([1-9][0-9]?)$ ]]; then
    build_version="${marketing_version}fc${BASH_REMATCH[1]}"
elif [[ "$version" != "$marketing_version" ]]; then
    echo "不支持的 macOS 预发布版本号：$version" >&2
    exit 1
fi
dmg="GameAccel-${version}-macOS-arm64-network${name_suffix:+-$name_suffix}.dmg"
target="dist/$dmg"

# 交付要求保留现有 DMG 供回退，因此默认拒绝覆盖同名镜像。
if [ -e "$target" ] && [ "$force" -eq 0 ]; then
    echo "目标镜像已存在，拒绝覆盖：$target" >&2
    echo "请用 --name <后缀> 生成独立文件名，或加 --force 明确允许覆盖。" >&2
    exit 1
fi

if [ "$dry_run" -eq 1 ]; then
    echo "将写入: $target"
    if [ -e "$target" ]; then
        echo "冲突: 目标已存在（已指定 --force，实际运行会覆盖）"
    else
        echo "无冲突: dist/ 中不存在同名镜像"
    fi
    exit 0
fi

if [ "$skip_build" -eq 0 ]; then
    cargo build --locked --release -p game-accel-gui
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/gameaccel-package.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/image/GameAccel.app"
iconset="$stage/GameAccel.iconset"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$iconset" dist
install -m 755 target/release/game-accel "$app/Contents/MacOS/game-accel"

/usr/bin/sips -s format png crates/gui/assets/app.ico --out "$stage/icon.png" >/dev/null
# macOS 图标规范：内容只占画布约 80%（1024 画布里 824 的圆角方块），四周留透明边。
# app.ico 的图案铺满整个画布，直接缩放会让 Dock 里的图标比原生图标大一圈。
/usr/bin/sips -z 824 824 "$stage/icon.png" --out "$stage/icon-content.png" >/dev/null
/usr/bin/sips --padToHeightWidth 1024 1024 "$stage/icon-content.png" \
    --out "$stage/icon-padded.png" >/dev/null
for size in 16 32 128 256 512; do
    /usr/bin/sips -z "$size" "$size" "$stage/icon-padded.png" \
        --out "$iconset/icon_${size}x${size}.png" >/dev/null
    /usr/bin/sips -z "$((2 * size))" "$((2 * size))" "$stage/icon-padded.png" \
        --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$iconset" -o "$app/Contents/Resources/GameAccel.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>GameAccel</string>
    <key>CFBundleDisplayName</key><string>GameAccel</string>
    <key>CFBundleIdentifier</key><string>local.game-accel.GameAccel</string>
    <key>CFBundleExecutable</key><string>game-accel</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$marketing_version</string>
    <key>CFBundleVersion</key><string>$build_version</string>
    <key>CFBundleIconFile</key><string>GameAccel.icns</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
ln -s /Applications "$stage/image/Applications"
/usr/bin/hdiutil create -srcfolder "$stage/image" -volname 'GameAccel' -format UDZO "$stage/$dmg"
/usr/bin/hdiutil verify "$stage/$dmg"
mv "$stage/$dmg" "$target"
