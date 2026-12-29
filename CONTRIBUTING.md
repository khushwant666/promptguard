# Contributing to PromptGuard

Pull requests are welcome. Please read this first so your change can be
reviewed quickly.

## Who merges

Only the maintainer, [@khushwant666](https://github.com/khushwant666), merges
pull requests. `.github/CODEOWNERS` requests maintainer review on every file.
Anyone may open an issue or a pull request.

## Setup

You need Node.js 20 or 22 (the versions CI runs; the published package
supports Node.js 18+).

```bash
npm install
npm run typecheck
npm run lint
npm test
npm run build
```

All four must pass before you open a pull request. `npm run format` applies
the project formatting (Prettier); `npm run lint` runs ESLint plus a Prettier
check.

## Making changes

- Keep changes focused: one fix or feature per pull request.
- Detection behaviour mostly lives in the shared
  `@khushwant.r/secret-detect` core. If a change belongs there (a new provider
  format, entropy tuning), say so in the issue/PR instead of duplicating
  detection logic here. Prompt-level behaviour (hook contracts, split-secret
  rejoining, strict mode, install/uninstall) lives in this repo.
- Every detection change needs regression tests in `test/run-tests.js`,
  including **false-block cases**: normal prose that must still pass. A change
  that catches more secrets but blocks ordinary prompts is not an improvement.
- Do not break the hook contracts: Cursor blocks via
  `{"continue": false, "user_message": …}` on stdout, Claude Code blocks via
  exit code 2 with the reason on stderr, and exit 2 is used for blocks on
  both. Default mode fails open; `--strict` fails closed on both platforms.
- Update `README.md` and `CHANGELOG.md` (under "Unreleased") when behaviour,
  flags or limitations change. Document limitations honestly rather than
  implying coverage that does not exist.

## Never include real secrets

Do not put a real API key, token or password in code, tests, issues or pull
requests — even your own, even if you plan to rotate it. Assemble fake
secrets in real provider formats from parts in tests, as the existing tests
do, so secret scanners do not flag the repository. If you accidentally post a
real secret, rotate it immediately and tell the maintainer.

## Licence note

This project is not open source; see [LICENSE](LICENSE). By submitting a pull
request you agree that your contribution may be used under the project's
licence terms.
