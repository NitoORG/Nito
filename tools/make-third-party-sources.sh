#!/bin/sh
set -eu

if [ "$#" -lt 2 ]; then
    echo "Usage: $0 <version> <bundle.tar.gz> [<bundle-part-2.tar.gz> ...]" >&2
    exit 2
fi
version=$1; shift
case "$version" in *[!0-9.]*|'') echo "Invalid version: $version" >&2; exit 2;; esac

name="Nito-$version-third-party-sources"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

for bundle in "$@"; do
    tar -xzf "$bundle" -C "$work" \
        --exclude='Nito/third_party/qt6/6.*' \
        --exclude='Nito/third_party/linux/linux-*' \
        --exclude='Nito/third_party/openpgp/prebuilt' \
        --exclude='Nito/third_party/network/prebuilt' \
        --exclude='Nito/third_party/openssl/windows-*' \
        --exclude='Nito/third_party/nsis/linux-*' \
        --exclude='Nito/third_party/nsis/share' \
        --exclude='Nito/third_party/keygen/windows-*' \
        --wildcards 'Nito/third_party/*'
    tar -xzf "$bundle" -C "$work" --wildcards 'Nito/third_party/qt6/6.*/*/licenses/*' 2>/dev/null || true
done

[ -d "$work/Nito/third_party" ] || { echo "No Nito/third_party folder in the bundle." >&2; exit 1; }
mkdir "$work/$name"
mv "$work/Nito/third_party" "$work/$name/third_party"
cat > "$work/$name/README.txt" <<EOF
Nito $version - third-party source package

Corresponding source code, patches, licence texts and manifests of the
third-party software used by Nito $version (https://nito.org).
Prebuilt binaries are left out; they are part of the Nito downloads.
Each component folder lists its versions, origins and SHA-256 values in
its JSON manifests (SOURCE.json, SOURCES.json, PATCHES.json, FILES.json).
EOF

tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime='2026-01-01 00:00:00Z' -cf - "$name" | gzip -n -9 > "$name.tar.gz"
sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"
du -h "$name.tar.gz"
cat "$name.tar.gz.sha256"
