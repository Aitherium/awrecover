# Changelog

All notable changes to `awrecover` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added
- CLI `-V` / `--version` flag reporting the installed `awrecover` version.
- Version-truth tests verifying `pyproject.toml`, `awrecover.__version__`, and `awrecover --version` remain in sync.
- `CHANGELOG.md` documenting release history.

### Changed
- Promoted `awrecover` to stable `1.0.0` release:
  - Labelled directory snapshots backed by `awshare` with atomic all-or-nothing staged restores (`--discard-replaced` opt-in).
  - Restorability-by-restoration `verify` with stale verify scratch-directory sweeping.
  - Incremental content-addressed tree snapshots (`--incremental`, `history`, `find`), pooled remote object stores (`--objects strata:<tier>`), and optional cryptographic manifest sealing (`--seal` via `awseal`).
  - Passphrase-encrypted git remote `push`, `pull`, and `remote-list` (`AES-GCM` via `cryptography`) with `AWRECOVER_PASSPHRASE` / interactive prompt (never argv).
  - Built-in `--self-test` (local + remote encryption/authenticity/refusal/redaction arms) and `doctor` stack diagnostics.

## [0.3.2] - 2026-11-23

### Fixed
- CI brick sync lane release tagging and clean-runner `cryptography>=41` dependency declaration.

## [0.1.0] - 2026-09-08

### Added
- Initial public release of `awrecover` with labelled directory snapshots, `verify`, atomic `restore`, `list`, `drop`, and `--self-test`.
