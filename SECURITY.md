# Security Policy

PromptGuard is a local secret-scanning hook. It makes no network calls and
stores nothing, but a bug in it could let a secret through or block prompts
incorrectly, so security reports are taken seriously.

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue:

- Use GitHub's private vulnerability reporting for this repository:
  <https://github.com/khushwant666/promptguard/security/advisories/new>

Include:

- What the issue is and what an attacker (or an accidental paste) could get
  past the hook, or how prompts could be wrongly blocked.
- The PromptGuard version (`promptguard --version`), the tool (Cursor or
  Claude Code), and whether `--strict` / `--aggressive` were in use.
- A minimal reproduction using a **fake** secret in a real provider format.
  Never send a real secret in a report.

You should get an acknowledgement from the maintainer. Please give a
reasonable window for a fix before disclosing publicly.

## Scope

In scope: bypasses of the prompt scan (secrets that should block but do not),
fail-open behaviour in `--strict` mode, install/uninstall corrupting Cursor
or Claude Code configuration, and anything that causes PromptGuard to send
prompt contents anywhere.

Out of scope: the documented limitations in the README (for example,
base64-encoded or reversed secrets are not decoded, and split-secret
rejoining only covers known provider formats). Reports that a documented
limitation can be extended into real coverage are welcome as feature
requests.

## Supported versions

Only the latest published version is supported. Please upgrade before
reporting if you are on an older release.
