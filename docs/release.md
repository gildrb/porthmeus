# Release

1. Review the changes since the previous release. Write the annotation in reader-facing groups: behavior, required actions, and limits. Omit internal churn.
2. Set `version` in `Cargo.toml` to the new `X.Y.Z`; run `cargo check` to update `Cargo.lock`.
3. Run `cargo fmt --check`, `sh scripts/check-style.sh`,
   `cargo clippy --all-targets --locked -- -D warnings`, the affected tests,
   `actionlint`, and `shellcheck install.sh scripts/check-style.sh`.
4. Commit and push `main` to the publishing remote. A normal GitHub clone uses `origin`; use the repository's configured GitHub remote if it differs.

```sh
git push origin main
```

Wait for Linux and macOS CI to pass. Then annotate and push the matching tag:

```sh
git tag -a porthmeus-vX.Y.Z -m "Reader-facing release notes"
git push origin porthmeus-vX.Y.Z
```

`.github/workflows/release.yml`:

- checks two-space formatting, the hard 100-character Rust line limit, Clippy,
  and the tag's match with `Cargo.toml`;
- creates a draft from the tag's annotation, or resumes the existing draft on a rerun; an already-published release is never replaced;
- runs tests and builds natively on Linux x64/arm64 and macOS x64/arm64;
- checks both binaries' versions and uploads four
  `porthmeus-X.Y.Z-{linux-x64,linux-arm64,darwin-arm64,darwin-x64}.tar.gz` archives, each containing
  `porthmeus`, `porthmeus-publisher`, and the `p` symlink; neither binary may be set-ID;
- publishes latest only after all four archives, `SHA256SUMS`, and `install.sh` are attached.

`https://porthmeus.com/install` redirects to `releases/latest/download/install.sh`.
Verify the published assets before updating any declarative installation pin.
Install a pinned release in a temporary directory, confirm `p --version`, and run `p skill` before deploying it.
