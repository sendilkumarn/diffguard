# Packaging

## Homebrew tap (macOS & Linux)

The tap lives at [sendilkumarn/homebrew-tap](https://github.com/sendilkumarn/homebrew-tap),
so `brew install sendilkumarn/tap/diffguard` works on both macOS (built from source) and
Linux (prebuilt ARM64 & x86_64 binaries).

To update the formula after a release is published:

```bash
./packaging/brew-formula.sh 0.6.0 > ../homebrew-tap/Formula/diffguard.rb
cd ../homebrew-tap && git commit -am "diffguard 0.6.0" && git push
```

`brew-formula.sh` reads `SHA256SUMS` and the tagged source tarball from the published GitHub
release, so run it only once that release is published.

```bash
brew install sendilkumarn/tap/diffguard
brew test sendilkumarn/tap/diffguard
brew audit --formula sendilkumarn/tap/diffguard
```

## Linux `.deb` and `.rpm` packages (nFPM)

`packaging/nfpm.yaml` builds `.deb` and `.rpm` packages for `amd64` and `arm64` during
`.github/workflows/release.yml` and attaches them to each GitHub Release alongside `SHA256SUMS`.

To build locally:

```bash
NFPM_ARCH=amd64 VERSION=0.5.0 BINARY=target/release/diffguard \
  nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
NFPM_ARCH=amd64 VERSION=0.5.0 BINARY=target/release/diffguard \
  nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/
```

## Flatpak

The Flatpak manifest and AppStream metadata live in `packaging/flatpak/`:

- `packaging/flatpak/io.github.sendilkumarn.diffguard.yml`
- `packaging/flatpak/io.github.sendilkumarn.diffguard.metainfo.xml`

To build and install locally:

```bash
flatpak-builder --user --install --force-clean build-dir \
  packaging/flatpak/io.github.sendilkumarn.diffguard.yml
flatpak run io.github.sendilkumarn.diffguard --version
```

For Flathub submissions, generate `cargo-sources.json` with `flatpak-cargo-generator.py` and point
the manifest at a tagged release archive.

## Snap

`snap/snapcraft.yaml` builds a `core24` Snap package (`amd64` and `arm64`) with `classic`
confinement (required so diffguard can inspect host agent configs, project scripts, and `/proc`
listening ports):

```bash
snapcraft pack
sudo snap install --classic --dangerous diffguard_*.snap
```

## Arch Linux (AUR)

`packaging/aur/PKGBUILD` builds `diffguard` from the tagged source tarball:

```bash
cd packaging/aur
updpkgsums
makepkg -si
```

## Nix

`flake.nix` at the repository root provides `packages.default`, `apps.default`, and
`devShells.default` for Linux and macOS (`x86_64` and `aarch64`):

```bash
nix run github:sendilkumarn/diffguard -- explain 'rm -rf /'
nix profile install github:sendilkumarn/diffguard
```

## Windows (Scoop, Winget, and PowerShell installer)

- **PowerShell installer**: `install.ps1` downloads `diffguard-<arch>-pc-windows-msvc.zip` and
  verifies it against `SHA256SUMS`.
- **Scoop**: `packaging/scoop/diffguard.json` (ready for a Scoop bucket, with `autoupdate` wired
  to `SHA256SUMS`).
- **Winget**: `packaging/winget/sendilkumarn.diffguard*.yaml` (fill in the release zip SHA256
  checksums when submitting to `microsoft/winget-pkgs`).

## macOS `.pkg` installer

`packaging/macos/build-pkg.sh` builds native macOS `.pkg` installers (`arm64` and `x86_64`) during
`.github/workflows/release.yml` and attaches them to each GitHub Release alongside `SHA256SUMS`.

To build locally on macOS:

```bash
VERSION=0.5.0 ARCH=arm64 BINARY=target/release/diffguard OUT_DIR=dist \
  sh packaging/macos/build-pkg.sh
```

## npm / `npx` (`@sendilkumarn/diffguard`)

`packaging/npm/` is a zero-dependency wrapper package that downloads the matching prebuilt binary
for macOS, Linux, or Windows from GitHub Releases and verifies it against `SHA256SUMS`.

When `NPM_TOKEN` is set as a repository secret, `.github/workflows/release.yml` publishes it
automatically (`latest` for stable tags, `next` for `v*-*` prereleases):

```bash
npx @sendilkumarn/diffguard explain 'rm -rf ./data'
npm install -g @sendilkumarn/diffguard
```

## Nightly channel

`.github/workflows/nightly.yml` builds Linux, macOS, and Windows archives daily at `02:00 UTC`
(and on manual dispatch), attaches `SHA256SUMS` + build provenance attestations, and updates the
rolling `nightly` prerelease.

## Other routes

- `mise use -g ubi:sendilkumarn/diffguard` pulls directly from GitHub Releases.
- `cargo binstall diffguard-cli` needs no packaging work: the metadata lives in
  `crates/diffguard-cli/Cargo.toml` and points at the release `.tar.gz` (Linux/macOS) and `.zip`
  (Windows) archives.
- `install.sh` (Linux & macOS) and `install.ps1` (Windows) are served from `main`, so a change to
  them reaches people immediately, before the next release. Treat them as released code.
