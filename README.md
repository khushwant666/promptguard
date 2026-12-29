# PromptGuard

A secret firewall for your AI prompts.

When you're deep in a coding session, it's easy to paste a real API key, token, or
`.env` value straight into a Cursor or Claude Code prompt — "here's my key, go run
this for me." The moment you hit send, that secret leaves your machine and lands in
a chat history you don't control.

PromptGuard sits in front of that send button. It scans every prompt locally,
and if it spots something that looks like a secret, it blocks the prompt before it
ever hits the network. The secret never leaves your laptop.

## How it works

PromptGuard isn't an extension — extensions can't read the chat box. Instead it
plugs into the prompt hooks both tools already expose:

- **Cursor** — `beforeSubmitPrompt` in `~/.cursor/hooks.json`
- **Claude Code** — `UserPromptSubmit` in `~/.claude/settings.json`

Each time you submit a prompt, the tool pipes it to PromptGuard. If it's clean,
the prompt goes through. If it contains a secret, PromptGuard blocks it and shows
you a message telling you what it caught. Detection itself is done by the shared
[`@khushwant.r/secret-detect`](https://www.npmjs.com/package/@khushwant.r/secret-detect)
core, plus prompt-level handling for secrets split across spaces/newlines/dashes.

## Install

You'll need Node.js 18+ on your PATH.

```bash
npx @khushwant.r/promptguard install
```

That wires up the hook for both Cursor and Claude Code. Restart Cursor (or reload
Claude Code) so it picks up the new hook.

Want just one tool, or a stricter setup?

```bash
npx @khushwant.r/promptguard install --cursor          # Cursor only
npx @khushwant.r/promptguard install --claude          # Claude Code only
npx @khushwant.r/promptguard install --project         # this repo only (.cursor / .claude)
npx @khushwant.r/promptguard install --strict          # fail closed: if scanning errors, block
npx @khushwant.r/promptguard install --aggressive      # broaden secret-name matching
```

Remove it just as easily:

```bash
npx @khushwant.r/promptguard uninstall
```

## Try it

Send a prompt with a fake key in a real provider format, e.g. `AKIA` followed by
16 uppercase letters/digits:

```
run this for me with AKIA followed by 16 random uppercase characters
```

(Use an actual 20-character value when you try it.) PromptGuard will stop the
submission and tell you a secret was detected. Delete the key and send again —
it goes straight through.

Note that published documentation examples (such as the AWS docs example key)
deliberately do **not** block, so following a tutorial won't trip the hook.

## What it catches

- **Known provider credentials** — AWS keys, OpenAI / Anthropic keys, GitHub &
  GitLab tokens, Stripe, Google API keys & OAuth secrets, Slack tokens & webhooks,
  SendGrid, Twilio, npm tokens, JWTs, private key blocks, Azure DevOps PATs,
  DigitalOcean & Open VSX tokens, connection strings with passwords, and more.
- **Split secrets** — a known provider key split with spaces, newlines or dashes
  (for example pasted in two halves) is rejoined and checked. Rejoining only
  blocks when the rejoined text exactly matches a known provider format, so
  normal prose with spaces and dashes does not block.
- **Anything that looks like a key** — long, random, high-entropy strings, even if
  they don't match a known provider format, including bare tokens pasted into
  prose.
- **Secret-ish assignments** — values assigned to strong secret names like
  `apiKey`, `password`, `token`, `clientSecret` are always checked;
  `--aggressive` broadens the list of names.

It deliberately ignores obvious non-secrets — published documentation examples,
publishable keys (`pk_live_…`), placeholders (`your_api_key`), import paths
(`@angular/core`), UUIDs, URLs, emails, and file paths — so it stays out of your
way on normal prompts.

## Configuration

There is no config file. Behaviour is set by the flags baked into the hook
command at install time; re-run `install` with different flags to change it.

| Flag           | Effect                                                               |
| -------------- | -------------------------------------------------------------------- |
| `--cursor`     | Install/uninstall/scan for Cursor only.                              |
| `--claude`     | Install/uninstall/scan for Claude Code only.                         |
| `--project`    | Write hook config into the current repo (`.cursor` / `.claude`).     |
| `--user`       | Write hook config into your home directory (default).                |
| `--strict`     | Fail closed: block the prompt if scanning errors (see below).        |
| `--aggressive` | Broaden the secret-name list for assignment detection.               |
| `--text "…"`   | `scan` only: scan the given text instead of a hook payload on stdin. |

### Strict mode (fail closed)

By default PromptGuard **fails open**: if the hook ever errors, your prompt still
goes through so you're never stuck. With `--strict` it **fails closed** on both
platforms — an unscanned prompt is blocked, with a message explaining why:

- **Cursor** supports a per-hook `failClosed: true` setting, which install
  writes, and the hook command also carries `--strict` so PromptGuard itself
  blocks on a scan error (exit 2 plus `{"continue": false, …}`).
- **Claude Code** has no `failClosed` setting: a hook that exits non-zero
  (other than 2) does not block the prompt. So for Claude Code the `--strict`
  flag in the hook command is the mechanism — PromptGuard catches its own
  errors (including a malformed hook payload) and exits 2 with the reason on
  stderr, which is how Claude Code hooks block a prompt.

Strict mode is the safer choice for security-critical setups; the trade-off is
that a broken hook blocks prompts until you fix or uninstall it.

## Performance

The hook runs as a fresh Node.js process per prompt, and almost all of its
latency is Node startup, not scanning. Measured end-to-end hook latency is
roughly **90 ms per prompt** (median, typical laptop/VM), while the scan itself
takes well under 0.1 ms for a typical prompt. Very long prompts cost more:
scanning a 10,000-character prompt takes on the order of tens of milliseconds
in the detection core. The CLI loads only the module each command needs
(`scan` never loads install code, `--help`/`--version` never load the
detection core), but a per-prompt process spawn is inherent to how Cursor and
Claude Code hooks work, so ~90 ms is the honest floor with a Node hook.

## Safety & privacy

- Everything runs **locally**. PromptGuard makes no network calls and stores
  nothing. Your prompts and secrets stay on your machine.
- When it blocks, it only ever shows a **masked preview** of the secret
  (`AKIA…1T`), never the whole thing.

## Limitations

PromptGuard is a safety net against accidental pasting, not a guarantee. In
particular:

- **Encoded or reversed secrets are not decoded.** PromptGuard does not
  base64-decode or un-reverse arbitrary prompt text — decoding everything has
  a large false-block surface. A long encoded blob may still block as a
  high-entropy string, but do not rely on that, especially for shorter or
  chunked encodings. Deliberate obfuscation will get past it.
- **Split-secret rejoining only covers known provider formats**, split into a
  few fragments by spaces, newlines or dashes. A generic high-entropy token
  split in two, or a key split into many small word-like pieces, is not
  rejoined.
- **Detection is pattern- and entropy-based.** A secret with no recognisable
  format and low entropy (for example a short human-chosen password pasted on
  its own) may not be caught; conversely, a random-looking string that is not
  a secret may occasionally block. Remove it or rephrase and send again.
- **Published example values are allowlisted.** If a real credential happens
  to equal a documentation example value, it will not block. Rotate any real
  key that has appeared in documentation.
- It only sees prompts submitted through the Cursor / Claude Code hooks it is
  installed into — not other tools, and not file contents the agent reads.

## Commands

| Command                 | What it does                                                          |
| ----------------------- | --------------------------------------------------------------------- |
| `promptguard scan`      | Reads a hook payload on stdin and allows/blocks it. Used by the hook. |
| `promptguard install`   | Registers the prompt hook in Cursor and/or Claude Code.               |
| `promptguard uninstall` | Removes only PromptGuard's hook entries.                              |
| `promptguard --version` | Prints the version.                                                   |

## Development

```bash
npm install
npm run typecheck
npm run lint
npm test
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose changes and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities. Release history is in
[CHANGELOG.md](CHANGELOG.md).

## Support

If PromptGuard stopped a secret from leaking into a chat log, consider giving it a
⭐ on GitHub — it genuinely helps.

Built by [Khushwant R.](https://khushwant.dev)
