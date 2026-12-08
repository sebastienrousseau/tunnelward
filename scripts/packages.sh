#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds the Linux packages and installs each in its distribution:
#
#   scripts/packages.sh            # deb, rpm, AUR, winget and the Nix flake
#
# The binary is this checkout's build on Linux; elsewhere (macOS, where
# Docker runs Linux in a VM) the previous release's static binary for
# the VM's architecture, checked against its SHA256SUMS. Each package is
# built twice and must be the same bytes, installed with the
# distribution's own tool, run, verified against its digests and
# removed, leaving nothing behind. The rpm is also signed with a throwaway
# key and must verify, refuse a damaged signature and install with rpm
# alone. Needs Docker, curl, openssl, jq and gpg.
set -euo pipefail
cd "$(dirname "$0")/.."

ARCH='archlinux:latest@sha256:7ce4d7b3fadf988721f261c0905557907eaa30f6edc3ada279b0515cdfe567bc'
DEBIAN='debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab'
NIX='nixos/nix:latest@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470'
FEDORA='fedora:latest@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c'

fail() {
  echo "packages: $*" >&2
  exit 1
}

# Under target/, which Docker can mount on macOS (Colima shares $HOME).
work="$PWD/target/pkg-test"
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT

case "$(docker info --format '{{.Architecture}}')" in
  x86_64 | amd64) arch=x86_64 deb_arch=amd64 ;;
  aarch64 | arm64) arch=aarch64 deb_arch=arm64 ;;
  *) fail "no package for Docker's architecture" ;;
esac

cargo build -q --locked -p tunnelward
gen="$PWD/target/debug/tunnelward"
if [[ "$(uname -s)" == Linux && "$(uname -m)" == "$arch" ]]; then
  bin="$gen"
else
  current="$("$gen" --version | cut -d' ' -f2)"
  previous="0.0.$((${current##*.} - 1))"
  release="https://github.com/sebastienrousseau/tunnelward/releases/download/v$previous"
  archive="tunnelward-$previous-$arch-unknown-linux-musl.tar.gz"
  curl -fsSL -o "$work/$archive" "$release/$archive"
  curl -fsSL -o "$work/SHA256SUMS" "$release/SHA256SUMS"
  want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")"
  [[ "$(openssl dgst -sha256 -r "$work/$archive" | cut -d' ' -f1)" == "$want" ]] ||
    fail "$archive does not match SHA256SUMS"
  tar -xzf "$work/$archive" -C "$work"
  bin="$work/tunnelward-$previous-$arch-unknown-linux-musl/tunnelward"
fi
version="$(docker run --rm -v "$bin:/tunnelward:ro" "$DEBIAN" /tunnelward --version | cut -d' ' -f2)"
make -s install DESTDIR="$work/stage" PREFIX=/usr BIN="$bin" GEN="$gen" >/dev/null

# build <writer> <arch> <file>: twice, the same bytes.
build() {
  SOURCE_DATE_EPOCH=1700000000 python3 -I "scripts/pkg/$1.py" "$work/stage" "$version" "$2" "$work/$3"
  SOURCE_DATE_EPOCH=1700000000 python3 -I "scripts/pkg/$1.py" "$work/stage" "$version" "$2" "$work/again"
  cmp -s "$work/$3" "$work/again" || fail "$3 is not reproducible"
  rm "$work/again"
}
build deb "$deb_arch" tunnelward.deb
build rpm "$arch" tunnelward.rpm

# The release signs the rpm with the maintainer's key (TW_GPG_KEY); here a
# throwaway Ed25519 key in its own keyring signs it the same way.
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch -q --passphrase '' --quick-gen-key 'Tunnelward packages test <test@invalid>' ed25519 sign never 2>/dev/null
gpg --batch -q --armor --export test@invalid >"$work/test-key.asc"
SOURCE_DATE_EPOCH=1700000000 TW_GPG_KEY=test@invalid \
  python3 -I scripts/pkg/rpm.py "$work/stage" "$version" "$arch" "$work/signed.rpm"
# A copy whose signature packet is damaged: rpm must call it BAD.
python3 -I -c '
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[data.index(b"\x88", 96 + 16) + 20] ^= 0xFF
open(sys.argv[2], "wb").write(data)
' "$work/signed.rpm" "$work/corrupt.rpm"

docker run --rm -v "$work:/pkg:ro" "$DEBIAN" sh -euc "
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -qq -y /pkg/tunnelward.deb >/dev/null
  test \"\$(tunnelward --version)\" = 'tunnelward $version'
  dpkg -V tunnelward | grep -v '^missing .*/usr/share/\\(doc\\|man\\)/' | grep . && exit 1
  apt-get remove -qq -y tunnelward >/dev/null
  test ! -e /usr/bin/tunnelward
" || fail "the deb did not install, run and remove cleanly in Debian"
echo "packages: deb installs, runs, verifies and removes in Debian"

docker run --rm -v "$work:/pkg:ro" "$FEDORA" sh -euc "
  rpm -Kv /pkg/tunnelward.rpm | grep -q 'Header SHA256 digest: OK'
  rpm -Kv /pkg/tunnelward.rpm | grep -q 'Payload SHA256 digest: OK'
  dnf install -y -q /pkg/tunnelward.rpm >/dev/null 2>&1
  test \"\$(tunnelward --version)\" = 'tunnelward $version'
  rpm -V tunnelward
  dnf remove -y -q tunnelward >/dev/null 2>&1
  test ! -e /usr/bin/tunnelward && test ! -e /usr/share/doc/tunnelward
  # Signed: refused before its key is imported, then installed by rpm alone.
  ! rpm -i /pkg/signed.rpm 2>/dev/null
  rpm --import /pkg/test-key.asc
  rpm -Kv /pkg/signed.rpm | grep -q 'Header OpenPGP V4 EdDSA/SHA256 signature, key fingerprint: .*: OK'
  ! rpm -K /pkg/corrupt.rpm >/dev/null 2>&1
  rpm -Kv /pkg/corrupt.rpm 2>/dev/null | grep -q 'signature, key fingerprint: .*: BAD'
  rpm -i /pkg/signed.rpm
  test \"\$(tunnelward --version)\" = 'tunnelward $version'
  rpm -V tunnelward
  rpm -e tunnelward
  test ! -e /usr/bin/tunnelward
" || fail "the rpm did not install, run and remove cleanly in Fedora"
echo "packages: rpm installs, runs, verifies and removes in Fedora, unsigned and signed"

# --- AUR and winget: rendered from the previous release's archives -----
# Both download what they describe, so they describe a published release.
current="$("$gen" --version | cut -d' ' -f2)"
published="0.0.$((${current##*.} - 1))"
mkdir -p "$work/dist"
gh release download "v$published" -R sebastienrousseau/tunnelward -D "$work/dist" \
  -p '*-unknown-linux-musl.tar.gz' -p '*-pc-windows-msvc.zip' -p SHA256SUMS
(cd "$work/dist" && sha256sum --check --ignore-missing --quiet SHA256SUMS 2>/dev/null ||
  shasum -a 256 --check --ignore-missing --quiet SHA256SUMS) || fail "the $published archives do not match SHA256SUMS"
SOURCE_DATE_EPOCH=1700000000 bash scripts/render-packages.sh "$published" "$work/dist" "$work/rendered" >/dev/null

# Arch is x86_64 only; elsewhere Docker emulates it, where pacman's
# download sandbox cannot start, hence --disable-sandbox there.
docker run --rm --platform linux/amd64 -v "$work/rendered/aur:/aur:ro" "$ARCH" bash -euo pipefail -c '
  sandbox=$(pacman -Sy --noconfirm >/dev/null 2>&1 || echo --disable-sandbox)
  pacman -Sy $sandbox --noconfirm --needed -q fakeroot binutils >/dev/null 2>&1
  sed -i "/^NoExtract/d" /etc/pacman.conf   # install every file, docs included
  useradd -m builder && cp /aur/PKGBUILD /aur/.SRCINFO /home/builder/ && chown -R builder /home/builder
  cd /home/builder
  su builder -c "makepkg --printsrcinfo" >generated
  [ "$(sha256sum <.SRCINFO)" = "$(sha256sum <generated)" ] || { cat generated; exit 1; }
  su builder -c "makepkg -f --noconfirm" >build.log 2>&1 || { tail -20 build.log; exit 1; }
  pacman -U $sandbox --noconfirm tunnelward-bin-*.pkg.tar.zst >/dev/null
  test "$(tunnelward --version)" = "tunnelward '"$published"'"
  test -s /usr/share/man/man1/tunnelward.1.gz
  pacman -Qkk tunnelward-bin >/dev/null
  pacman -R --noconfirm tunnelward-bin >/dev/null
  test ! -e /usr/bin/tunnelward
' || fail "the AUR package did not build, install, run and remove cleanly in Arch"
echo "packages: AUR builds, installs, runs, verifies and removes in Arch"

# winget runs only on Windows: check what it reads, the identity and
# version in every manifest and the installer's URL and checksum.
manifests="$work/rendered/winget"
id=SebastienRousseau.Tunnelward
for f in "$id.yaml" "$id.installer.yaml" "$id.locale.en-US.yaml"; do
  grep -qx "PackageIdentifier: $id" "$manifests/$f" || fail "$f: wrong PackageIdentifier"
  grep -qx "PackageVersion: $published" "$manifests/$f" || fail "$f: wrong PackageVersion"
  grep -qx 'ManifestVersion: 1.9.0' "$manifests/$f" || fail "$f: wrong ManifestVersion"
done
zip="tunnelward-$published-x86_64-pc-windows-msvc.zip"
want="$(openssl dgst -sha256 -r "$work/dist/$zip" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')"
grep -qx "    InstallerSha256: $want" "$manifests/$id.installer.yaml" || fail "winget: wrong InstallerSha256"
grep -qx "    InstallerUrl: https://github.com/sebastienrousseau/tunnelward/releases/download/v$published/$zip" \
  "$manifests/$id.installer.yaml" || fail "winget: wrong InstallerUrl"
exe="$(grep 'RelativeFilePath:' "$manifests/$id.installer.yaml" | sed 's/.*RelativeFilePath: //; s/\\/\//g')"
unzip -l "$work/dist/$zip" | grep -q " $exe\$" || fail "winget: $exe is not in $zip"
echo "packages: winget manifests name $zip, its checksum and the executable in it"

# --- Nix: the flake builds this source --------------------------------
# A copy of the tracked files, since a flake in a git worktree sees only
# what git tracks, and target/ would be copied into the store.
src="$work/nix-src"
mkdir -p "$src"
git ls-files -co --exclude-standard | grep -v '^target/' | tar -cf - -T - | tar -xf - -C "$src"
docker run --rm -v "$src:/src" "$NIX" sh -euc '
  cd /src
  nix --extra-experimental-features "nix-command flakes" build path:/src >build.log 2>&1 ||
    { tail -30 build.log; exit 1; }
  test "$(./result/bin/tunnelward --version)" = "tunnelward '"$current"'"
  test -s result/share/man/man1/tunnelward.1.gz
  test -s result/share/bash-completion/completions/tunnelward.bash
  test -s result/share/zsh/site-functions/_tunnelward
  test -s result/share/fish/vendor_completions.d/tunnelward.fish
' || fail "the Nix flake did not build a working tunnelward"
echo "packages: the Nix flake builds tunnelward $current with its manual page and completions"
