# Changelog

All notable changes to PromptGuard are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [0.2.0] - Unreleased

### Changed

- Upgraded the detection core to `@khushwant.r/secret-detect` `^0.2.0`. The
  core now allowlists published documentation example credentials, detects
  connection-string passwords and unquoted secret assignments, no longer flags
  publishable keys (`pk_live_…`), and retunes high-entropy detection.
- Prompt scanning explicitly enables bare-token scanning, so keys pasted into
  prose without quotes are checked regardless of the core default.
- The CLI loads only the module each command needs (`scan` no longer loads
  install code; `--help`/`--version` no longer load the detection core).
  Hook latency remains dominated by Node.js process startup (~90 ms median);
  see "Performance" in the README.
- `--aggressive` now broadens the secret-name list; assignments to strong
  secret names are always checked by the core.

### Added

- Split-secret detection: a known provider key split with spaces, newlines or
  dashes is rejoined and blocked when the rejoined text exactly matches a
  known provider format. Normal prose is guarded against false blocks and
  covered by regression tests.
- Strict mode now fails closed on Claude Code as well as Cursor. Claude Code
  has no `failClosed` setting, so the installed hook command carries
  `--strict` and PromptGuard itself blocks (exit 2, reason on stderr) on a
  scan error or malformed hook payload. Cursor keeps `failClosed: true` and
  also gets `--strict`.
- Regression tests for docs-example prompts passing, real-format secrets
  blocking, split secrets, prose false-block guards, strict mode, and
  install/uninstall wiring.
- `CONTRIBUTING.md`, `SECURITY.md`, this changelog, ESLint + Prettier
  configuration, `typecheck`/`lint`/`format` scripts, and CI on Node 20 and
  22 (install, typecheck, lint, test, build).

### Fixed

- Documentation example credentials (for example the AWS docs example key)
  no longer block prompts, including when followed by ordinary prose.
- The installer's "try it" example no longer suggests a documentation example
  key that the allowlist now (correctly) lets through.

## [0.1.1]

- Published to npm. Note: the repository `package.json` was not bumped for
  this release and still said `0.1.0`; 0.2.0 supersedes both.

## [0.1.0]

- Initial release: Cursor `beforeSubmitPrompt` and Claude Code
  `UserPromptSubmit` hooks, install/uninstall, fail-open by default with
  Cursor `--strict` fail-closed, and `--aggressive` name matching.
