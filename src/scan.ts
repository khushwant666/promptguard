/**
 * `promptguard scan` — the hook entry point.
 *
 * Reads a hook payload as JSON on stdin (Cursor `beforeSubmitPrompt` or Claude
 * Code `UserPromptSubmit`), extracts the prompt text, runs the shared detection
 * core plus split-secret rejoining, and either allows the prompt (exit 0) or
 * blocks it.
 *
 * Blocking conventions (verified against Cursor + Claude hook docs):
 *   - Cursor: print `{ "continue": false, "user_message": ... }` to stdout.
 *   - Claude: print the reason to stderr, exit 2.
 *   - Exit code 2 also blocks in both tools, so we use it as a belt-and-braces
 *     fallback when emitting a block decision.
 *
 * Failure mode:
 *   - Default: fail open. If scanning errors, the prompt goes through so the
 *     user is never stuck (non-2 exit).
 *   - `--strict`: fail closed on both platforms. Cursor also gets
 *     `failClosed: true` in hooks.json at install time. Claude Code has no
 *     failClosed setting — a hook that errors with a non-2 exit does not
 *     block — so PromptGuard implements fail-closed itself: the installed
 *     hook command carries `--strict`, and on any internal error or a
 *     malformed hook payload this process emits a block decision (exit 2,
 *     reason on stderr for Claude, `continue: false` JSON for Cursor).
 */

import { detectSecrets, maskSecret, type Finding } from "@khushwant.r/secret-detect";
import { isKnownExample } from "./known-examples";
import { findSplitSecrets } from "./split";

type Target = "cursor" | "claude" | "generic";

interface ParsedArgs {
  target: Target;
  aggressive: boolean;
  strict: boolean;
  text?: string;
}

function parseArgs(args: string[]): ParsedArgs {
  const target: Target = args.includes("--claude")
    ? "claude"
    : args.includes("--cursor")
      ? "cursor"
      : "generic";
  const aggressive = args.includes("--aggressive");
  const strict = args.includes("--strict");

  let text: string | undefined;
  const textIdx = args.indexOf("--text");
  if (textIdx !== -1 && args[textIdx + 1] !== undefined) {
    text = args[textIdx + 1];
  }

  return { target, aggressive, strict, text };
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) {
      resolve(""); // no piped input (e.g. run manually in a terminal)
      return;
    }
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

interface ExtractedPrompt {
  text: string;
  /** True when stdin looked like a JSON hook payload but did not parse. */
  malformedPayload: boolean;
}

/** Pull the prompt text out of a hook payload, tolerating shape differences. */
function extractPrompt(raw: string): ExtractedPrompt {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { text: "", malformedPayload: false };
  }
  try {
    const data = JSON.parse(trimmed) as Record<string, unknown>;
    const candidates = [
      data.prompt,
      data.text,
      data.message,
      data.user_prompt,
      data.input,
      data.content,
    ];
    for (const candidate of candidates) {
      if (typeof candidate === "string" && candidate.length > 0) {
        return { text: candidate, malformedPayload: false };
      }
    }
    // Unknown JSON shape: scan the whole payload so we still catch secrets.
    return { text: trimmed, malformedPayload: false };
  } catch {
    // Not JSON (e.g. --text or a raw paste): scan as-is. A payload that
    // starts like JSON but does not parse means the hook contract broke;
    // strict mode treats that as an error and blocks.
    return { text: trimmed, malformedPayload: trimmed.startsWith("{") };
  }
}

/**
 * Scan one prompt: core detection (provider formats, value/entropy scan and
 * bare tokens pasted into prose), minus published docs examples, plus
 * split-secret rejoining for known provider formats.
 */
export function scanPrompt(promptText: string, aggressive: boolean): Finding[] {
  const coreFindings = detectSecrets(promptText, {
    aggressiveNames: aggressive,
    valueScan: true,
    bareTokenScan: true,
  }).filter((finding) => !isKnownExample(finding.value));

  const splitFindings = findSplitSecrets(promptText).filter(
    (split) =>
      !coreFindings.some((core) => split.start < core.end && split.end > core.start)
  );

  return [...coreFindings, ...splitFindings].sort((a, b) => a.start - b.start);
}

function buildMessage(findings: Finding[]): string {
  const lines = findings.map((f) => `  • ${f.label} (${maskSecret(f.value)})`);
  const unique = [...new Set(lines)];
  return [
    "PromptGuard blocked this prompt — it looks like it contains a secret:",
    ...unique,
    "",
    "Your secret never left your machine. Remove it (or refer to it by an",
    "environment variable / name instead of pasting the value) and send again.",
  ].join("\n");
}

function emitAllow(target: Target): void {
  if (target === "cursor") {
    process.stdout.write(JSON.stringify({ continue: true }) + "\n");
  }
  // Claude / generic: silence + exit 0 means "allow".
}

function emitBlock(target: Target, message: string): void {
  if (target === "cursor") {
    process.stdout.write(
      JSON.stringify({ continue: false, user_message: message }) + "\n"
    );
  } else {
    // Claude reads stderr on exit 2 and surfaces it to the user.
    process.stderr.write(message + "\n");
  }
}

const STRICT_ERROR_MESSAGE = [
  "PromptGuard blocked this prompt — strict mode is on and the prompt",
  "could not be scanned safely, so it was not sent. Re-send the prompt;",
  "if this keeps happening, run `promptguard scan` manually to debug,",
  "or reinstall without --strict to fail open instead.",
].join("\n");

export async function runScan(args: string[]): Promise<void> {
  const { target, aggressive, strict, text } = parseArgs(args);

  try {
    const extracted: ExtractedPrompt =
      text !== undefined
        ? { text, malformedPayload: false }
        : extractPrompt(await readStdin());

    if (extracted.text.length === 0) {
      emitAllow(target);
      process.exit(0);
    }

    const findings = scanPrompt(extracted.text, aggressive);

    if (findings.length > 0) {
      emitBlock(target, buildMessage(findings));
      // Exit 2 blocks in both Cursor and Claude (Cursor also honors the
      // JSON above).
      process.exit(2);
    }

    if (strict && extracted.malformedPayload) {
      emitBlock(target, STRICT_ERROR_MESSAGE);
      process.exit(2);
    }

    emitAllow(target);
    process.exit(0);
  } catch (err) {
    if (strict) {
      // Fail closed: never let an unscanned prompt through in strict mode.
      emitBlock(target, STRICT_ERROR_MESSAGE);
      process.exit(2);
    }
    throw err; // CLI top level reports it and exits 1 (fail open).
  }
}
