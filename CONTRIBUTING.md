# Contributing to NotifyWizard

Thanks for helping! This guide keeps contributions smooth and the codebase secure.

## Ground rules

- Be respectful; see the [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues **privately** (see [SECURITY.md](SECURITY.md)).
- For larger changes, open an issue or discussion first so we can agree on the design.

## Development setup

```bash
git clone https://github.com/mrhass2319/NotifyWizard.git && cd NotifyWizard
cargo build --workspace
```

Requirements: Rust stable (1.85+) and Python 3 with OpenSSL (for the end-to-end test). Release builds also need [zig](https://ziglang.org) and `cargo install cargo-zigbuild`.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                          # if you changed dependencies
python3 scripts/e2e_smoke.py --tls        # if you touched hub/connector/TLS
```

CI runs all of these plus CodeQL, dependency review and shellcheck. A PR cannot merge until they pass.

## Coding standards

- **No `unsafe`.** The workspace sets `unsafe_code = forbid`.
- **No panics on untrusted input.** `clippy::unwrap_used` is enabled; return errors instead.
- **Secrets** must never be logged, formatted with `Debug`, or written unencrypted to disk. Use `secrecy::SecretString` and the encrypted object store.
- **New dependencies** must have permissive licenses accepted by `deny.toml` and be actively maintained. Prefer rustls-based crates.
- **Tests:** add focused tests for new behaviour and bug fixes in the crate's existing test modules.
- **Docs:** update `README.md`, `docs/`, the crate READMEs and `CHANGELOG.md` (*Unreleased*) when behaviour or configuration changes.

## Commits and pull requests

- Use clear, imperative commit subjects (for example, "Add Gotify priority mapping").
- Keep each PR focused on one change.
- Fill in the PR template, including how you tested.
- Sign off your commits (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).

## Releasing (maintainers)

1. Bump `version` in `Cargo.toml` and move the *Unreleased* changelog entries under the new version.
2. Merge to `main`, then tag: `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.
3. The `release` workflow builds the static binaries and publishes the GitHub release, with checksums, an SBOM and provenance attestations.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
