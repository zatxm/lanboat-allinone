#!/usr/bin/env bash
set -euo pipefail

arch=${1:?architecture}
version=${2:?version}
packages=$(cd "${3:?installer directory}" && pwd)
case "$arch" in
  amd64) machine=x86_64; arch_image=archlinux:base ;;
  arm64) machine=aarch64; arch_image=ghcr.io/menci/archlinuxarm:base ;;
  *) exit 2 ;;
esac
[[ $(uname -m) == "$machine" ]]
cd "$(dirname "$0")/.."

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
# Minimal images can omit installed documentation. Verify each package's payload directly.
example=usr/share/doc/lanboat-allinone/independent-client.json
deb="$packages/lanboat-allinone_${version}_$arch.deb"
[[ $(dpkg-deb -f "$deb" Architecture) == "$arch" && $(dpkg-deb -f "$deb" Version) == "$version" ]]
dpkg-deb -x "$deb" "$stage"
cmp examples/independent-client.json "$stage/$example"
python3 tests/check-release.py "$stage/usr/bin/lanboat-allinone" "$version"
portable="lanboat-allinone-$version-linux-$arch"
tar -xzf "$packages/$portable.tar.gz" -C "$stage"
cmp "$stage/$portable/bin/lanboat-allinone" "$stage/usr/bin/lanboat-allinone"
cmp examples/independent-client.json "$stage/$portable/${example#usr/}"
tar --zstd -xOf "$packages/lanboat-allinone-$version-1-$machine.pkg.tar.zst" "$example" | cmp examples/independent-client.json -

for image in ubuntu:24.04 fedora:44 opensuse/tumbleweed:latest "$arch_image"; do
  echo "Testing $image/$arch"
  docker run --rm -i --platform "linux/$arch" --mount "type=bind,src=$packages,dst=/packages,readonly" \
    "$image" bash -euo pipefail -s -- "$image" "$arch" "$machine" "$version" "$example" <<'TEST'
image=$1 arch=$2 machine=$3 version=$4 example=$5
trap 'echo "Installer test failed in $image at line $LINENO: $BASH_COMMAND" >&2' ERR
[[ $(uname -m) == "$machine" ]]
case "$image" in
  ubuntu:*) dpkg -i "/packages/lanboat-allinone_${version}_$arch.deb" ;;
  fedora:*|opensuse/*)
    package="/packages/lanboat-allinone-$version-1.$machine.rpm"
    files=$(rpm -qlp --dump "$package")
    example_size=0
    while read -r path size _; do
      if [[ $path == "/$example" ]]; then
        example_size=$size
        break
      fi
    done <<< "$files"
    ((example_size > 0))
    rpm -i "$package"
    ;;
  *)
    flags=(--noconfirm)
    # Docker on the ARM runner does not allow pacman's nested Landlock sandbox.
    if [[ $arch == arm64 ]]; then flags+=(--disable-sandbox-filesystem); fi
    pacman -U "${flags[@]}" "/packages/lanboat-allinone-$version-1-$machine.pkg.tar.zst"
    ;;
esac
[[ $(lanboat-allinone version) == "lanboat-allinone $version" ]]
case "$image" in
  ubuntu:*) dpkg --purge lanboat-allinone ;;
  fedora:*|opensuse/*) rpm -e lanboat-allinone ;;
  *) pacman -R --noconfirm lanboat-allinone ;;
esac
test ! -e /usr/bin/lanboat-allinone
TEST
done
