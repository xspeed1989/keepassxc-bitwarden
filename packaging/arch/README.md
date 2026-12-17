# Arch Linux Packaging (`keepassxc-bitwarden`)

This directory contains Arch Linux packaging files for **KeePassXC-Bitwarden**, a fork of KeePassXC 2.8.0 with native Bitwarden / Vaultwarden storage backend support.

- [PKGBUILD](PKGBUILD) & [.SRCINFO](.SRCINFO): Tagged release package (`keepassxc-bitwarden`).
- [aur-git/PKGBUILD](aur-git/PKGBUILD) & [aur-git/.SRCINFO](aur-git/.SRCINFO): VCS package tracking the `develop` branch (`keepassxc-bitwarden-git`).

Both packages provide `keepassxc` and `org.freedesktop.secrets`, conflict with `keepassxc`, and install the standard `/usr/bin/keepassxc`, `/usr/bin/keepassxc-cli`, and `/usr/bin/keepassxc-proxy` binaries so KeePassXC-Browser and existing desktop integrations work seamlessly.

## Build Features

- Qt 6 + compiled `.qm` translations (`qt6-tools`)
- Browser integration & Passkeys (`KPXC_FEATURE_BROWSER=ON`)
- SSH Agent (`KPXC_FEATURE_SSHAGENT=ON`)
- Freedesktop Secret Service (`KPXC_FEATURE_FDOSECRETS=ON`)
- Networking / Bitwarden API & favicons (`KPXC_FEATURE_NETWORK=ON`)
- X11 AutoType (`WITH_X11=ON`) and hardware keys (`pcsclite`, `libusb`)
- Automatic update checks disabled (`KPXC_FEATURE_UPDATES=OFF`, per Arch packaging guidelines)
- Offline AsciiDoc docs disabled (`KPXC_FEATURE_DOCS=OFF`, avoiding a Ruby/asciidoctor build dependency)

## Local & CI Build Contract

To build a `.pkg.tar.zst` from a local git checkout or inside CI (`archlinux:latest`) without needing a published GitHub release tarball first:

```bash
WORKDIR=/tmp/arch-pkg-build
TAG="v2.8.0"                     # e.g. Git tag (or fallback v2.8.0)
PKGVER="${TAG#v}"
PKGVER="${PKGVER//-/.}"          # Arch pkgver cannot contain '-'

rm -rf "$WORKDIR" && mkdir -p "$WORKDIR"
cp packaging/arch/PKGBUILD "$WORKDIR/"
sed -i "s/^pkgver=.*/pkgver=${PKGVER}/" "$WORKDIR/PKGBUILD"
sed -i "s/^_tag=.*/_tag=\"${TAG}\"/" "$WORKDIR/PKGBUILD"

git archive --format=tar.gz \
  --prefix="keepassxc-bitwarden-${TAG#v}/" \
  HEAD -o "$WORKDIR/keepassxc-bitwarden-${PKGVER}.tar.gz"

(cd "$WORKDIR" && makepkg -s --noconfirm --skipchecksums)
```

> **Note:** On Arch Linux with default `/etc/makepkg.conf`, `makepkg` also emits a separate `keepassxc-bitwarden-debug-*.pkg.tar.zst` package unless `OPTIONS+=(!debug)` is passed (e.g. `makepkg -s --noconfirm --skipchecksums` and selecting `keepassxc-bitwarden-${PKGVER}-*.pkg.tar.zst`, or `PKGDEST=...` with `sed` / `OPTIONS`).

Install the resulting package locally with:

```bash
sudo pacman -U /tmp/arch-pkg-build/keepassxc-bitwarden-*-x86_64.pkg.tar.zst
```

## Publishing to the AUR (`aur.archlinux.org`)

Both `keepassxc-bitwarden` and `keepassxc-bitwarden-git` are currently **unclaimed** on the AUR (`rpc/v5/info` returns 0 results).

### Prerequisites (one-time setup)

1. Create or log into an AUR account at <https://aur.archlinux.org/register>.
2. Generate or select an SSH keypair (e.g. `~/.ssh/aur`) and add the public key (`~/.ssh/aur.pub`) in **My Account → SSH Public Key** on `aur.archlinux.org`.
3. Add an SSH host entry to `~/.ssh/config`:
   ```sshconfig
   Host aur.archlinux.org
     IdentityFile ~/.ssh/aur
     User aur
   ```
4. Trust the AUR SSH host key and verify access:
   ```bash
   ssh -T aur@aur.archlinux.org help
   ssh aur@aur.archlinux.org list-repos
   ```

### Publish `keepassxc-bitwarden` (after pushing GitHub release tag `v2.8.0`)

```bash
git clone ssh://aur@aur.archlinux.org/keepassxc-bitwarden.git /tmp/aur-keepassxc-bitwarden
cp packaging/arch/PKGBUILD /tmp/aur-keepassxc-bitwarden/
cd /tmp/aur-keepassxc-bitwarden

# Download the published GitHub tag tarball and replace sha256sums=('SKIP') with the real SHA-256
updpkgsums
makepkg --printsrcinfo > .SRCINFO

git add PKGBUILD .SRCINFO
git commit -m "Initial import: keepassxc-bitwarden 2.8.0-1"
git push -u origin master
```

### Publish `keepassxc-bitwarden-git` (can be published anytime from `develop`)

```bash
git clone ssh://aur@aur.archlinux.org/keepassxc-bitwarden-git.git /tmp/aur-keepassxc-bitwarden-git
cp packaging/arch/aur-git/PKGBUILD packaging/arch/aur-git/.SRCINFO /tmp/aur-keepassxc-bitwarden-git/
cd /tmp/aur-keepassxc-bitwarden-git

git add PKGBUILD .SRCINFO
git commit -m "Initial import: keepassxc-bitwarden-git"
git push -u origin master
```
