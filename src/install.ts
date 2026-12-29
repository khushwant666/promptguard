/**
 * `promptguard install` / `uninstall`.
 *
 * Wires the scan command into the supported prompt-interception hooks:
 *   - Cursor: `beforeSubmitPrompt` in hooks.json.
 *   - Claude Code: `UserPromptSubmit` in settings.json.
 *
 * Strict mode (`--strict`, fail closed):
 *   - Cursor supports `failClosed: true` per hook entry, and the hook
 *     command also carries `--strict` so PromptGuard itself blocks on a
 *     scan error.
 *   - Claude Code has no failClosed setting: a hook exiting non-zero
 *     (other than 2) does not block the prompt. So for Claude the
 *     `--strict` flag in the hook command is the mechanism — PromptGuard
 *     catches its own errors and exits 2 with the reason on stderr.
 *
 * Configs are merged, not overwritten — existing user hooks are preserved and
 * PromptGuard's entries are identified by a stable marker so uninstall is clean.
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";

/** Stable marker embedded in every command we write, used to find/remove ours. */
const MARKER = "promptguard";

type Scope = "user" | "project";
type JsonRecord = Record<string, unknown>;

interface InstallArgs {
  cursor: boolean;
  claude: boolean;
  scope: Scope;
  strict: boolean;
  aggressive: boolean;
}

function parseInstallArgs(args: string[]): InstallArgs {
  const onlyCursor = args.includes("--cursor");
  const onlyClaude = args.includes("--claude");
  // Default: both tools unless one is explicitly selected.
  const cursor = onlyCursor || !onlyClaude;
  const claude = onlyClaude || !onlyCursor;
  const scope: Scope = args.includes("--project") ? "project" : "user";
  return {
    cursor,
    claude,
    scope,
    strict: args.includes("--strict"),
    aggressive: args.includes("--aggressive"),
  };
}

/** Absolute path to this installed CLI's entry, with forward slashes for JSON. */
function cliEntryPath(): string {
  // __dirname is .../out at runtime; cli.js sits beside this file.
  return path.join(__dirname, "cli.js").replace(/\\/g, "/");
}

/** The shell command a hook should run. `node <abs cli.js> scan ...`. */
function hookCommand(
  flag: "--cursor" | "--claude",
  aggressive: boolean,
  strict: boolean
): string {
  const parts = [`node "${cliEntryPath()}" scan ${flag}`];
  if (aggressive) {
    parts.push("--aggressive");
  }
  if (strict) {
    parts.push("--strict");
  }
  return parts.join(" ");
}

function asRecord(value: unknown): JsonRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as JsonRecord)
    : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function readJson(file: string): JsonRecord {
  try {
    const text = fs.readFileSync(file, "utf8").trim();
    return text.length ? asRecord(JSON.parse(text)) : {};
  } catch {
    return {};
  }
}

function writeJson(file: string, data: unknown): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2) + "\n", "utf8");
}

function isOurCommand(cmd: unknown): boolean {
  return typeof cmd === "string" && cmd.includes(MARKER);
}

function entryCommand(entry: unknown): unknown {
  return asRecord(entry).command;
}

// --- Cursor -----------------------------------------------------------------

function cursorConfigPath(scope: Scope): string {
  return scope === "project"
    ? path.join(process.cwd(), ".cursor", "hooks.json")
    : path.join(os.homedir(), ".cursor", "hooks.json");
}

function installCursor(args: InstallArgs): string {
  const file = cursorConfigPath(args.scope);
  const config = readJson(file);
  if (typeof config.version !== "number") {
    config.version = 1;
  }
  const hooks = asRecord(config.hooks);
  const list = asArray(hooks.beforeSubmitPrompt);

  const cleaned = list.filter((entry) => !isOurCommand(entryCommand(entry)));
  const entry: JsonRecord = {
    command: hookCommand("--cursor", args.aggressive, args.strict),
  };
  if (args.strict) {
    entry.failClosed = true;
  }
  cleaned.push(entry);
  hooks.beforeSubmitPrompt = cleaned;
  config.hooks = hooks;

  writeJson(file, config);
  return file;
}

// --- Claude Code ------------------------------------------------------------

function claudeConfigPath(scope: Scope): string {
  return scope === "project"
    ? path.join(process.cwd(), ".claude", "settings.json")
    : path.join(os.homedir(), ".claude", "settings.json");
}

/** Remove PromptGuard hook entries from Claude hook groups. */
function stripOurClaudeHooks(groups: unknown[]): unknown[] {
  return groups
    .map((group) => {
      const record = asRecord(group);
      if (!Array.isArray(record.hooks)) {
        return group;
      }
      return {
        ...record,
        hooks: record.hooks.filter((hook) => !isOurCommand(entryCommand(hook))),
      };
    })
    .filter((group) => {
      const hooks = asRecord(group).hooks;
      return !Array.isArray(hooks) || hooks.length > 0;
    });
}

function installClaude(args: InstallArgs): string {
  const file = claudeConfigPath(args.scope);
  const config = readJson(file);
  const hooks = asRecord(config.hooks);

  const cleaned = stripOurClaudeHooks(asArray(hooks.UserPromptSubmit));
  cleaned.push({
    hooks: [
      {
        type: "command",
        command: hookCommand("--claude", args.aggressive, args.strict),
      },
    ],
  });
  hooks.UserPromptSubmit = cleaned;
  config.hooks = hooks;

  writeJson(file, config);
  return file;
}

// --- Public commands --------------------------------------------------------

export function runInstall(rawArgs: string[]): void {
  const args = parseInstallArgs(rawArgs);
  const written: string[] = [];

  if (args.cursor) {
    written.push(installCursor(args));
  }
  if (args.claude) {
    written.push(installClaude(args));
  }

  const out = [
    "PromptGuard installed.",
    "",
    ...written.map((f) => `  ✓ ${f}`),
    "",
    `Scope:  ${args.scope}`,
    `Mode:   ${args.strict ? "strict (fail closed)" : "fail open"}${
      args.aggressive ? " + aggressive name matching" : ""
    }`,
    ...(args.strict
      ? [
          "        Strict blocks the prompt if scanning errors — on Cursor",
          "        via failClosed + --strict, on Claude Code via --strict",
          "        (Claude Code has no failClosed setting of its own).",
        ]
      : []),
    "",
    "Restart Cursor (or reload Claude Code) so the new hook is picked up.",
    "Test it by sending a prompt containing a fake key in a real provider",
    "format, e.g. AKIA followed by 16 uppercase letters/digits.",
    "",
  ].join("\n");
  process.stdout.write(out);
}

export function runUninstall(rawArgs: string[]): void {
  const args = parseInstallArgs(rawArgs);
  const touched: string[] = [];

  if (args.cursor) {
    const file = cursorConfigPath(args.scope);
    const config = readJson(file);
    const hooks = asRecord(config.hooks);
    if (Array.isArray(hooks.beforeSubmitPrompt)) {
      const cleaned = hooks.beforeSubmitPrompt.filter(
        (entry) => !isOurCommand(entryCommand(entry))
      );
      if (cleaned.length === 0) {
        delete hooks.beforeSubmitPrompt;
      } else {
        hooks.beforeSubmitPrompt = cleaned;
      }
      config.hooks = hooks;
      writeJson(file, config);
      touched.push(file);
    }
  }

  if (args.claude) {
    const file = claudeConfigPath(args.scope);
    const config = readJson(file);
    const hooks = asRecord(config.hooks);
    if (Array.isArray(hooks.UserPromptSubmit)) {
      const cleaned = stripOurClaudeHooks(hooks.UserPromptSubmit);
      if (cleaned.length === 0) {
        delete hooks.UserPromptSubmit;
      } else {
        hooks.UserPromptSubmit = cleaned;
      }
      config.hooks = hooks;
      writeJson(file, config);
      touched.push(file);
    }
  }

  const out =
    touched.length > 0
      ? ["PromptGuard removed from:", "", ...touched.map((f) => `  ✓ ${f}`), ""].join(
          "\n"
        )
      : "Nothing to remove — PromptGuard was not installed in the selected scope.\n";
  process.stdout.write(out);
}
