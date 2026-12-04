#!/usr/bin/env bash
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."

target=${1:?usage: package-release.sh OS ARCH VERSION [OUT]}
arch=${2:?architecture}
version=${3:?version}
out=${4:-dist}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
case "$arch" in
  amd64) machine=x86_64 ;;
  arm64) machine=aarch64 ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 2 ;;
esac

mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name=lanboat-allinone
case "$target" in
  linux) binary="$stage/root/usr/bin/$name"; docs="$stage/root/usr/share/doc/$name" ;;
  darwin) binary="$stage/root/usr/local/bin/$name"; docs="$stage/root/usr/local/share/doc/$name" ;;
  windows) binary="$stage/$name.exe" ;;
  *) echo "Unsupported operating system: $target" >&2; exit 2 ;;
esac

mkdir -p "$(dirname "$binary")"
if [[ "$target" != windows ]]; then
  mkdir -p "$docs"
  install -m644 LICENSE README.md README.en.md examples/independent-{client,server,tun}.json "$docs"
fi
GOWORK=off CGO_ENABLED=0 GOOS="$target" GOARCH="$arch" go build -mod=readonly \
  -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/zatxm/lanboat-allinone/v26/internal/nativecmd.version=$version" \
  -o "$binary" ./cmd/lanboat-allinone

case "$target" in
  linux)
    mkdir "$stage/root/DEBIAN"
    cat > "$stage/root/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Maintainer: zatxm <zatxm120@gmail.com>
Section: net
Priority: optional
Homepage: https://github.com/zatxm/lanboat-allinone
Description: Multiprotocol network client and server with TUN, DNS and routing
EOF
    dpkg-deb --root-owner-group --build "$stage/root" "$out/${name}_${version}_$arch.deb"
    export ARCH=$arch LANBOAT_VERSION=$version
    cp packaging/linux/nfpm.yaml "$stage/root/"
    (
      cd "$stage/root"
      nfpm package --config nfpm.yaml --packager rpm --target "$out/$name-$version-1.$machine.rpm"
      nfpm package --config nfpm.yaml --packager archlinux --target "$out/$name-$version-1-$machine.pkg.tar.zst"
    )
    portable="$name-$version-linux-$arch"
    mv "$stage/root/usr" "$stage/$portable"
    tar --owner=0 --group=0 -czf "$out/$portable.tar.gz" -C "$stage" "$portable"
    ;;
  windows)
    mv "$binary" "$out/$name-$version-windows-$arch.exe"
    ;;
  darwin)
    codesign --force --sign - "$binary"
    pkgbuild --root "$stage/root" --install-location / --ownership recommended \
      --identifier io.github.zatxm.lanboat-allinone --version "$version" "$out/$name-$version-macos-$arch.pkg"
    ;;
esac
