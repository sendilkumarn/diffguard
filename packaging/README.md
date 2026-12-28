# Packaging

## Homebrew tap

The tap lives at [sendilkumarn/homebrew-diffguard](https://github.com/sendilkumarn/homebrew-diffguard)
and currently serves 0.3.0, so `brew install sendilkumarn/diffguard/diffguard` works today.

After each release, regenerate the formula from the published checksums and push it:

```bash
./packaging/brew-formula.sh 0.4.0 > homebrew-diffguard/Formula/diffguard.rb
cd homebrew-diffguard && git commit -am "diffguard 0.4.0" && git push
```

`brew-formula.sh` reads `SHA256SUMS` from the release, so run it only once that release is
published. It fails rather than guessing if a target is missing from it, which is what happens
when the optional macOS build did not get a runner.

Check the result before trusting it, because neither of the two bugs the first version had could
be seen by reading it:

```bash
brew install sendilkumarn/diffguard/diffguard
brew test sendilkumarn/diffguard/diffguard
brew audit --formula sendilkumarn/diffguard/diffguard
```

If `brew install` serves an old formula, the local tap is behind: `brew update`, or pull it in
`$(brew --repository)/Library/Taps/sendilkumarn/homebrew-diffguard`.

## Other routes

- `cargo binstall diffguard-cli` needs no packaging work: the metadata lives in
  `crates/diffguard-cli/Cargo.toml` and points at the release tarballs. It has to keep matching
  what `release.yml` packages, which is `diffguard-<target>/diffguard` inside
  `diffguard-<target>.tar.gz`.
- `install.sh` is served from `main`, so a change to it reaches people immediately, before the
  next release. Treat it as released code.
