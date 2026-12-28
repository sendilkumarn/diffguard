# Packaging

## Homebrew tap

`brew install sendilkumarn/diffguard/diffguard` needs a tap repository, which Homebrew requires to
be named `homebrew-diffguard` and to hold the formula at `Formula/diffguard.rb`. Create it once:

```bash
gh repo create sendilkumarn/homebrew-diffguard --public \
  --description "Homebrew tap for diffguard"
git clone https://github.com/sendilkumarn/homebrew-diffguard
mkdir -p homebrew-diffguard/Formula
```

Then after each release, regenerate the formula from the published checksums and push it:

```bash
./packaging/brew-formula.sh 0.4.0 > homebrew-diffguard/Formula/diffguard.rb
cd homebrew-diffguard && git commit -am "diffguard 0.4.0" && git push
```

`brew-formula.sh` reads `SHA256SUMS` from the release, so run it only once that release is
published. It fails rather than guessing if a target is missing from it, which is what happens
when the optional macOS build did not get a runner.

## Other routes

- `cargo binstall diffguard-cli` needs no packaging work: the metadata lives in
  `crates/diffguard-cli/Cargo.toml` and points at the release tarballs. It has to keep matching
  what `release.yml` packages, which is `diffguard-<target>/diffguard` inside
  `diffguard-<target>.tar.gz`.
- `install.sh` is served from `main`, so a change to it reaches people immediately, before the
  next release. Treat it as released code.
