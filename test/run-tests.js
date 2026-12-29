/**
 * PromptGuard test harness (no framework, zero deps).
 *
 * Run with: npm test  (which builds first, then runs this)
 *
 * Covers:
 *   - detectSecrets() unit cases (provider, value, name-based, false positives)
 *   - docs-example prompts pass, real-format secrets block (regression:
 *     evaluation false blocks were 36/36 docs examples)
 *   - split secrets (spaces / newlines / dashes) block, normal prose with
 *     spaces and dashes does not
 *   - strict (fail-closed) mode for Cursor and Claude Code
 *   - install/uninstall hook wiring
 *   - end-to-end `scan` over piped Cursor / Claude hook JSON (block vs allow)
 *
 * Fake secrets are assembled from parts so secret scanners do not flag
 * this file. Never put a real secret in a test.
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { detectSecrets, maskSecret } = require("@khushwant.r/secret-detect");
const { findSplitSecrets } = require("../out/split");
const { scanPrompt } = require("../out/scan");

const CLI = path.join(__dirname, "..", "out", "cli.js");

let passed = 0;
let failed = 0;

function check(name, cond) {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.error(`  FAIL ${name}`);
  }
}

// Fake secrets in real provider formats (assembled, never real values).
const AWS_KEY = "AKIA" + "7F3K9Q2M8X4P6R1T";
const OPENAI_KEY = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4";
const ANTHROPIC_KEY = "sk-" + "ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2";
const GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const STRIPE_KEY = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0k1L2";
const GOOGLE_KEY = "AIza" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9".slice(0, 35);
const JWT =
  "eyJhbGciOiJIUzI1NiJ9" +
  ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" +
  ".a1B2c3D4e5F6g7H8i9J0k1L2m3N4";

// Published documentation examples: not real secrets, must never block.
const AWS_EXAMPLE = "AKIA" + "IOSFODNN7EXAMPLE";
const AWS_SECRET_EXAMPLE = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY";
const STRIPE_EXAMPLE = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc";
const STRIPE_PUBLIC = "pk_" + "live_" + "TYooMQauvdEDq54NiTphI7jx";
const JWT_EXAMPLE =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
  ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" +
  ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

// --- Unit: detectSecrets ----------------------------------------------------

console.log("detectSecrets()");

check(
  "flags AWS access key id",
  detectSecrets(`deploy with ${AWS_KEY} now`).some((f) => f.kind === "provider")
);

check(
  "flags OpenAI key",
  detectSecrets(`key: ${OPENAI_KEY}`).some((f) => f.kind === "provider")
);

check(
  "flags Anthropic key (not mislabeled as OpenAI)",
  detectSecrets(ANTHROPIC_KEY).some((f) => f.label === "Anthropic API key")
);

check(
  "flags bare high-entropy token in prose",
  detectSecrets("here is the token Zx9Kq2Lp8Wm3Rn7Vt4Yb run it", {
    bareTokenScan: true,
  }).some((f) => f.kind === "value")
);

check(
  "clean prose produces no findings",
  detectSecrets("Please refactor this function so it runs faster and add tests.")
    .length === 0
);

check(
  "import path is not flagged",
  detectSecrets('import { Component } from "@angular/core";').length === 0
);

check(
  "UUID is not flagged",
  detectSecrets("id is 550e8400-e29b-41d4-a716-446655440000 here").length === 0
);

// Core >= 0.2.0 always checks assignments to strong secret names;
// aggressiveNames only broadens the name list.
check(
  "strong name-based assignment is caught by default",
  detectSecrets('password = "abcabcabcabc"').some((f) => f.kind === "name")
);

check(
  "name-based assignment is caught with aggressiveNames",
  detectSecrets('password = "abcabcabcabc"', { aggressiveNames: true }).some(
    (f) => f.kind === "name"
  )
);

check(
  "masked value never contains the full secret",
  detectSecrets(AWS_KEY).every((f) => !maskSecret(f.value).includes(f.value))
);

// --- Unit: scanPrompt (docs examples vs real formats) ------------------------

console.log("scanPrompt() docs examples pass, real formats block");

for (const [name, prompt] of [
  ["AWS docs example key id", `the docs use ${AWS_EXAMPLE} as an example`],
  ["AWS docs example secret", `example secret ${AWS_SECRET_EXAMPLE} from the docs`],
  [
    "Stripe docs example test key followed by prose",
    `stripe docs show ${STRIPE_EXAMPLE} is the example value`,
  ],
  ["Stripe publishable key is not a secret", `frontend uses ${STRIPE_PUBLIC}`],
  ["jwt.io sample token", `the jwt.io sample is ${JWT_EXAMPLE}`],
  ["placeholder value", "set api_key to your_api_key in the config"],
  ["env var reference", "read it from process.env.API_KEY at runtime"],
]) {
  check(`allows: ${name}`, scanPrompt(prompt, false).length === 0);
}

for (const [name, prompt] of [
  ["AWS key", `deploy with ${AWS_KEY} now`],
  ["OpenAI key", `run this with ${OPENAI_KEY}`],
  ["Anthropic key", `use ${ANTHROPIC_KEY} please`],
  ["GitHub token", `token is ${GITHUB_TOKEN}`],
  ["Stripe live secret key", `charge with ${STRIPE_KEY}`],
  ["Google API key", `key ${GOOGLE_KEY} here`],
  ["JWT", `auth header Bearer ${JWT}`],
  [
    "connection string with password",
    "connect to postgres://appuser:Str0ngPassw0rd@prod-db.acme-corp.io:5432/app",
  ],
]) {
  check(`blocks: ${name}`, scanPrompt(prompt, false).length > 0);
}

// --- Unit: split secrets -----------------------------------------------------

console.log("findSplitSecrets()");

const splitCases = [
  ["AWS key split by space", `${AWS_KEY.slice(0, 10)} ${AWS_KEY.slice(10)}`, AWS_KEY],
  [
    "AWS key split by newline",
    `${AWS_KEY.slice(0, 10)}\n${AWS_KEY.slice(10)}`,
    AWS_KEY,
  ],
  ["AWS key dash-joined", AWS_KEY.match(/.{4}/g).join("-"), AWS_KEY],
  [
    "AWS key split with ' - '",
    `${AWS_KEY.slice(0, 10)} - ${AWS_KEY.slice(10)}`,
    AWS_KEY,
  ],
  [
    "OpenAI key split by space",
    `${OPENAI_KEY.slice(0, 18)} ${OPENAI_KEY.slice(18)}`,
    OPENAI_KEY,
  ],
  [
    "Anthropic key split by newline",
    `${ANTHROPIC_KEY.slice(0, 16)}\n${ANTHROPIC_KEY.slice(16)}`,
    ANTHROPIC_KEY,
  ],
  [
    "GitHub token split by space",
    `${GITHUB_TOKEN.slice(0, 20)} ${GITHUB_TOKEN.slice(20)}`,
    GITHUB_TOKEN,
  ],
  [
    "Google key split by space",
    `${GOOGLE_KEY.slice(0, 20)} ${GOOGLE_KEY.slice(20)}`,
    GOOGLE_KEY,
  ],
  [
    "Stripe key split by space",
    `${STRIPE_KEY.slice(0, 16)} ${STRIPE_KEY.slice(16)}`,
    STRIPE_KEY,
  ],
  ["JWT split around dots", JWT.split(".").join(" . "), JWT],
  ["split inside the prefix", `sk -ant-${ANTHROPIC_KEY.slice(7)}`, ANTHROPIC_KEY],
];

for (const [name, prompt, original] of splitCases) {
  const findings = findSplitSecrets(`here is my key ${prompt} run it`);
  check(
    `catches: ${name}`,
    findings.some((f) => f.value === original && /split/.test(f.label))
  );
  check(`blocks end-to-end: ${name}`, scanPrompt(prompt, false).length > 0);
}

check(
  "split docs example still passes",
  scanPrompt(`${AWS_EXAMPLE.slice(0, 10)} ${AWS_EXAMPLE.slice(10)}`, false).length === 0
);

check(
  "private key header with irregular whitespace blocks",
  scanPrompt("-----BEGIN  RSA\nPRIVATE   KEY-----", false).length > 0
);

// Normal prose with spaces/dashes and prefix mentions must not block.
// This is the false-block cost guard for split-secret rejoining.
console.log("prose false-block guards");

const proseCases = [
  "Please refactor this function so it runs faster and add tests.",
  "explain what sk-ant- keys are and how AKIA access keys work in AWS",
  "the sk- prefix is used by OpenAI and ghp_ by GitHub, right?",
  "what does the AKIA prefix mean for the access key id format?",
  "please refactor the user-authentication-service and add tests for the payment-processing module today",
  "my key is in the env file, use process.env.API_KEY please",
  "write a well-known, state-of-the-art, end-to-end test for the sign-up flow",
  "the meeting is on 2026-12-29 at 10-30 in the morning, bring the report",
  "how do I rotate a GitHub token and update the CI secret safely?",
  "AKIA is a prefix, ASIA is for temporary credentials, explain the difference",
  "sk-ant- is the Anthropic prefix and sk-proj- is used for OpenAI projects",
  "add a before-submit-prompt hook that checks the prompt before sending",
];

for (const prompt of proseCases) {
  check(
    `allows prose: ${prompt.slice(0, 48)}...`,
    scanPrompt(prompt, false).length === 0
  );
}

// --- E2E: scan over hook JSON ----------------------------------------------

function runScanRaw(args, input) {
  return spawnSync(process.execPath, [CLI, "scan", ...args], {
    input,
    encoding: "utf8",
  });
}

function runScan(flag, payloadObj, extraArgs = []) {
  return runScanRaw([flag, ...extraArgs], JSON.stringify(payloadObj));
}

console.log("scan (Cursor beforeSubmitPrompt)");

{
  const res = runScan("--cursor", { prompt: `ship it with ${AWS_KEY}` });
  check("blocks: exit code 2", res.status === 2);
  check("blocks: stdout has continue:false", /"continue":\s*false/.test(res.stdout));
  check("blocks: user_message present", /user_message/.test(res.stdout));
  check("blocks: secret not echoed in full", !res.stdout.includes(AWS_KEY));
}

{
  const res = runScan("--cursor", { prompt: "just clean up this file please" });
  check("allows: exit code 0", res.status === 0);
  check("allows: stdout has continue:true", /"continue":\s*true/.test(res.stdout));
}

{
  const res = runScan("--cursor", {
    prompt: `following the AWS docs example ${AWS_EXAMPLE}`,
  });
  check("allows docs example: exit code 0", res.status === 0);
  check("allows docs example: continue:true", /"continue":\s*true/.test(res.stdout));
}

{
  const split = `${AWS_KEY.slice(0, 10)} ${AWS_KEY.slice(10)}`;
  const res = runScan("--cursor", { prompt: `use ${split} to deploy` });
  check("blocks split secret: exit code 2", res.status === 2);
  check("blocks split secret: continue:false", /"continue":\s*false/.test(res.stdout));
}

console.log("scan (Claude UserPromptSubmit)");

{
  const res = runScan("--claude", {
    hook_event_name: "UserPromptSubmit",
    prompt: `use ${ANTHROPIC_KEY} and run`,
  });
  check("blocks: exit code 2", res.status === 2);
  check("blocks: reason on stderr", /PromptGuard blocked/.test(res.stderr));
  check("blocks: stdout stays empty", res.stdout.trim() === "");
  check("blocks: secret not echoed in full", !res.stderr.includes(ANTHROPIC_KEY));
}

{
  const res = runScan("--claude", {
    hook_event_name: "UserPromptSubmit",
    prompt: "explain how promises work in javascript",
  });
  check("allows: exit code 0", res.status === 0);
}

{
  const res = runScan("--claude", {
    hook_event_name: "UserPromptSubmit",
    prompt: `the stripe docs example ${STRIPE_EXAMPLE} is fine to share`,
  });
  check("allows docs example: exit code 0", res.status === 0);
}

// --- Strict mode (fail closed) ----------------------------------------------

console.log("strict mode");

{
  // Malformed hook payload: strict blocks, default fails open.
  const res = runScanRaw(["--claude", "--strict"], "{not valid json");
  check("claude strict malformed payload: exit 2", res.status === 2);
  check(
    "claude strict malformed payload: reason on stderr",
    /strict mode/.test(res.stderr)
  );
}

{
  const res = runScanRaw(["--claude"], "{not valid json");
  check("claude default malformed payload: exit 0 (fail open)", res.status === 0);
}

{
  const res = runScanRaw(["--cursor", "--strict"], "{not valid json");
  check("cursor strict malformed payload: exit 2", res.status === 2);
  check(
    "cursor strict malformed payload: continue:false",
    /"continue":\s*false/.test(res.stdout)
  );
}

{
  const res = runScan(
    "--claude",
    { hook_event_name: "UserPromptSubmit", prompt: "clean prompt here" },
    ["--strict"]
  );
  check("claude strict clean prompt: exit 0", res.status === 0);
}

{
  const res = runScan(
    "--claude",
    { hook_event_name: "UserPromptSubmit", prompt: `use ${AWS_KEY}` },
    ["--strict"]
  );
  check("claude strict secret prompt: exit 2", res.status === 2);
}

// --- Install / uninstall wiring ----------------------------------------------

console.log("install/uninstall");

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
}

{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "promptguard-strict-"));
  const res = runCli(["install", "--project", "--strict"], dir);
  check("strict install: exit 0", res.status === 0);

  const cursor = JSON.parse(
    fs.readFileSync(path.join(dir, ".cursor", "hooks.json"), "utf8")
  );
  const cursorEntry = cursor.hooks.beforeSubmitPrompt[0];
  check("strict install: cursor failClosed true", cursorEntry.failClosed === true);
  check(
    "strict install: cursor command carries --strict",
    /--strict/.test(cursorEntry.command)
  );

  const claude = JSON.parse(
    fs.readFileSync(path.join(dir, ".claude", "settings.json"), "utf8")
  );
  const claudeCommand = claude.hooks.UserPromptSubmit[0].hooks[0].command;
  check(
    "strict install: claude command carries --strict",
    /--claude/.test(claudeCommand) && /--strict/.test(claudeCommand)
  );

  const un = runCli(["uninstall", "--project"], dir);
  check("uninstall: exit 0", un.status === 0);
  const cursorAfter = JSON.parse(
    fs.readFileSync(path.join(dir, ".cursor", "hooks.json"), "utf8")
  );
  check("uninstall: cursor entry removed", !cursorAfter.hooks.beforeSubmitPrompt);
  const claudeAfter = JSON.parse(
    fs.readFileSync(path.join(dir, ".claude", "settings.json"), "utf8")
  );
  check("uninstall: claude entry removed", !claudeAfter.hooks.UserPromptSubmit);
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "promptguard-open-"));
  runCli(["install", "--project"], dir);
  const cursor = JSON.parse(
    fs.readFileSync(path.join(dir, ".cursor", "hooks.json"), "utf8")
  );
  check(
    "default install: no failClosed",
    cursor.hooks.beforeSubmitPrompt[0].failClosed === undefined
  );
  check(
    "default install: no --strict in command",
    !/--strict/.test(cursor.hooks.beforeSubmitPrompt[0].command)
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

{
  const res = runCli(["--version"], process.cwd());
  check("--version prints package version", res.stdout.trim() === "0.2.0");
  const help = runCli(["--help"], process.cwd());
  check("--help documents --strict", /--strict/.test(help.stdout));
}

// --- Summary ----------------------------------------------------------------

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
