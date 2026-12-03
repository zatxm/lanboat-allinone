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
  windows) binary="$stage/$name.exe"; docs="$stage/doc" ;;
  *) echo "Unsupported operating system: $target" >&2; exit 2 ;;
esac

mkdir -p "$(dirname "$binary")" "$docs"
install -m644 LICENSE README.md README.en.md examples/independent-{client,server,tun}.json "$docs"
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
    curl -fsSL --retry 3 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$stage/wintun.zip"
    echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $stage/wintun.zip" | sha256sum -c -
    unzip -p "$stage/wintun.zip" "wintun/bin/$arch/wintun.dll" > "$stage/wintun.dll"
    unzip -p "$stage/wintun.zip" wintun/LICENSE.txt > "$docs/Wintun-LICENSE.txt"
    makensis -NOCD -V2 "-DVERSION=$version" "-DPAYLOAD=$stage" \
      "-DOUTPUT=$out/$name-$version-windows-$arch-setup.exe" packaging/windows/setup.nsi
    ;;
  darwin)
    codesign --force --sign - "$binary"
    pkgbuild --root "$stage/root" --install-location / --ownership recommended \
      --identifier io.github.zatxm.lanboat-allinone --version "$version" "$out/$name-$version-macos-$arch.pkg"
    ;;
esac
