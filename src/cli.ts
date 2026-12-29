#!/usr/bin/env node
/**
 * PromptGuard CLI — a secret firewall for AI prompts.
 *
 * Commands:
 *   promptguard scan        Read a hook payload on stdin and allow/block it.
 *   promptguard install     Wire up the Cursor/Claude prompt hook.
 *   promptguard uninstall   Remove PromptGuard's hook entries.
 *
 * The scan and install modules are imported lazily, per command, so the
 * per-prompt hook path never loads install code and `--help`/`--version`
 * never load the detection core. Measured hook latency is dominated by
 * Node.js process startup, not by scanning (see README "Performance").
 */

const HELP = `PromptGuard — secret firewall for AI prompts

Usage:
  promptguard scan [--cursor|--claude] [--aggressive] [--strict] [--text "<prompt>"]
  promptguard install [--cursor] [--claude] [--user|--project] [--strict] [--aggressive]
  promptguard uninstall [--cursor] [--claude] [--user|--project]
  promptguard --version

Commands:
  scan        Read a hook payload (JSON) on stdin, scan the prompt for secrets,
              and block submission (exit 2) if any are found. Used by the hook.
  install     Register the prompt hook in Cursor (~/.cursor/hooks.json) and/or
              Claude Code (~/.claude/settings.json). Installs both by default.
  uninstall   Remove only PromptGuard's hook entries.

Options:
  --cursor / --claude   Limit the action to one tool (default: both).
  --user / --project    Install to the home dir (default) or the current repo.
  --strict              Fail closed: if scanning errors, block the prompt.
                        Works for Cursor and Claude Code.
  --aggressive          Broaden the secret-name list for assignment checks.
`;

function getVersion(): string {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require("../package.json").version as string;
  } catch {
    return "0.0.0";
  }
}

async function main(): Promise<void> {
  const [, , cmd, ...args] = process.argv;

  switch (cmd) {
    case "scan": {
      const { runScan } = await import("./scan");
      await runScan(args);
      return;
    }
    case "install": {
      const { runInstall } = await import("./install");
      runInstall(args);
      return;
    }
    case "uninstall": {
      const { runUninstall } = await import("./install");
      runUninstall(args);
      return;
    }
    case "-v":
    case "--version":
      process.stdout.write(getVersion() + "\n");
      return;
    case undefined:
    case "-h":
    case "--help":
    case "help":
      process.stdout.write(HELP);
      return;
    default:
      process.stderr.write(`Unknown command: ${cmd}\n\n${HELP}`);
      process.exit(1);
  }
}

main().catch((err: unknown) => {
  const [, , cmd, ...args] = process.argv;
  // Last-resort fail-closed: a strict scan that somehow escaped runScan's
  // own handling must still block, never fail open.
  if (cmd === "scan" && args.includes("--strict")) {
    const message =
      "PromptGuard blocked this prompt — strict mode is on and the prompt " +
      "could not be scanned safely, so it was not sent.";
    if (args.includes("--cursor")) {
      process.stdout.write(
        JSON.stringify({ continue: false, user_message: message }) + "\n"
      );
    } else {
      process.stderr.write(message + "\n");
    }
    process.exit(2);
  }
  const detail = err instanceof Error ? err.message : String(err);
  process.stderr.write(`promptguard: ${detail}\n`);
  // Non-2 exit => fail-open in the hook (unless strict, handled above).
  process.exit(1);
});
