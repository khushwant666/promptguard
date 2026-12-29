/**
 * Split-secret detection.
 *
 * Evaluation showed secrets split with spaces / newlines / dashes mostly
 * evaded the scanner (4/30 caught). This module rejoins *candidate*
 * fragments and only reports a finding when the rejoined text is an exact,
 * full match for a known provider format in the detection core. It never
 * flags rejoined prose on entropy alone.
 *
 * False-block guards (normal prose must not block):
 *   - A candidate must start at a fragment carrying a known provider prefix
 *     (or a truncated piece of one, e.g. "sk" + "-ant-...").
 *   - Fragments may only be separated by whitespace and/or a dash, and each
 *     fragment must consist solely of key-safe characters.
 *   - Continuation fragments that look like plain English words stop the
 *     candidate, so discussing a prefix ("what does sk-ant- mean for the
 *     API?") cannot be glued into a fake key.
 *   - The rejoined value must contain a digit and pass the core's provider
 *     rules as an exact full-string match, and must not be a known docs
 *     example.
 *
 * Known limits: only known provider formats are rejoined. A generic
 * high-entropy token split in two, or a secret split into many small
 * lowercase word-like pieces, is not caught here. Base64-encoded or
 * reversed secrets are deliberately not decoded (see README limitations):
 * decoding arbitrary prompt text has a large false-block surface for a
 * case that is obfuscation, not accidental pasting.
 */

import { detectSecrets, type Finding } from "@khushwant.r/secret-detect";
import { isKnownExample } from "./known-examples";

/** Provider prefixes a split secret can start with (case-sensitive). */
const SEED_PREFIXES = [
  "AKIA",
  "ASIA",
  "AGPA",
  "AIDA",
  "AROA",
  "AIPA",
  "ANPA",
  "ANVA",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "github_pat_",
  "glpat-",
  "sk-ant-",
  "sk-proj-",
  "sk-",
  "sk_live_",
  "sk_test_",
  "rk_live_",
  "rk_test_",
  "AIza",
  "xoxb-",
  "xoxa-",
  "xoxp-",
  "xoxr-",
  "xoxs-",
  "SG.",
  "npm_",
  "eyJ",
  "GOCSPX-",
  "dop_v1_",
  "ovsxat_",
];

/**
 * Plain-English continuation fragments. If a fragment is exactly one of
 * these lowercase words, the candidate stops: real key fragments are
 * mixed-case / digit-bearing, prose is not.
 */
const PROSE_WORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "this",
  "that",
  "your",
  "you",
  "are",
  "key",
  "keys",
  "token",
  "secret",
  "prefix",
  "example",
  "mean",
  "means",
  "used",
  "use",
  "using",
  "from",
  "into",
  "how",
  "what",
  "when",
  "where",
  "which",
  "please",
  "help",
  "explain",
  "format",
  "looks",
  "like",
  "starts",
  "start",
  "begin",
  "begins",
  "followed",
  "then",
  "than",
  "here",
  "there",
  "have",
  "has",
  "not",
  "but",
  "can",
  "will",
  "would",
  "should",
  "about",
  "after",
  "before",
  "each",
  "other",
  "more",
  "some",
  "any",
  "all",
  "one",
  "two",
  "first",
  "second",
]);

interface Fragment {
  text: string;
  start: number;
  end: number;
}

/** Key-safe fragments: alphanumerics plus the punctuation keys contain. */
const FRAGMENT_REGEX = /[A-Za-z0-9][A-Za-z0-9_\-+./=]*/g;

function tokenise(text: string): Fragment[] {
  const fragments: Fragment[] = [];
  FRAGMENT_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = FRAGMENT_REGEX.exec(text)) !== null) {
    let value = match[0];
    // Sentence punctuation stuck to the fragment is not part of a key.
    value = value.replace(/[./=+-]+$/, "");
    if (value.length === 0) {
      continue;
    }
    fragments.push({
      text: value,
      start: match.index,
      end: match.index + value.length,
    });
  }
  return fragments;
}

function isSeed(fragment: string): boolean {
  if (SEED_PREFIXES.some((prefix) => fragment.startsWith(prefix))) {
    return true;
  }
  // Truncated prefix: the split fell inside the prefix itself ("sk",
  // "ghp", "AK", "sk-ant"). Require at least 2 chars so single letters in
  // prose never seed a candidate.
  if (
    fragment.length >= 2 &&
    SEED_PREFIXES.some((prefix) => prefix.startsWith(fragment))
  ) {
    return true;
  }
  // Twilio API key SID: "SK" + 32 hex chars, no distinctive punctuation.
  return /^SK[0-9a-fA-F]{4,}$/.test(fragment);
}

function isBarePrefix(fragment: string): boolean {
  return SEED_PREFIXES.includes(fragment);
}

/**
 * May `fragment` continue a candidate started by `seed`? Prose words may
 * not. Short lowercase fragments may only continue a long, secret-looking
 * seed (a tail split near the end of a real key).
 */
function isContinuation(fragment: string, seed: string): boolean {
  if (fragment.length < 2 || fragment.length > 90) {
    return false;
  }
  if (/^[a-z]+$/.test(fragment) && PROSE_WORDS.has(fragment)) {
    return false;
  }
  // Two-letter lowercase words ("is", "to", "of") are prose glue, not the
  // tail of a split key.
  if (/^[a-z]{2}$/.test(fragment)) {
    return false;
  }
  if (/[0-9A-Z]/.test(fragment) || fragment.length >= 10) {
    return true;
  }
  return seed.length >= 20 && /[0-9]/.test(seed) && /[A-Z]/.test(seed);
}

/**
 * Gap between fragments must be only whitespace, or whitespace around a
 * single dash/dot separator (" - ", " . " for a split JWT).
 */
function isSplitGap(gap: string): boolean {
  return /^\s{1,4}$/.test(gap) || /^\s{0,4}[-.]\s{0,4}$/.test(gap);
}

/**
 * Validate a rejoined candidate: exact full match for a known provider
 * format, contains a digit, and is not a published docs example.
 * Returns the provider label, or undefined.
 */
function providerLabelFor(candidate: string): string | undefined {
  if (candidate.length < 12 || candidate.length > 220) {
    return undefined;
  }
  if (!/[0-9]/.test(candidate)) {
    return undefined;
  }
  if (isKnownExample(candidate)) {
    return undefined;
  }
  const findings = detectSecrets(candidate, {
    aggressiveNames: false,
    valueScan: false,
    bareTokenScan: false,
  });
  const exact = findings.find((f) => f.kind === "provider" && f.value === candidate);
  return exact?.label;
}

/** All ways to join fragments with "", "-" or "." between them. */
function joinVariants(fragments: string[]): string[] {
  let variants = [fragments[0]];
  for (const fragment of fragments.slice(1)) {
    const next: string[] = [];
    for (const variant of variants) {
      next.push(variant + fragment);
      next.push(variant + "-" + fragment);
      next.push(variant + "." + fragment);
    }
    variants = next;
  }
  return variants;
}

/**
 * Variants with some dashes removed (dash-joined splits such as
 * "AKIA-1234-5678-..."). Bounded: at most 6 dashes are considered.
 */
function dashRemovalVariants(candidate: string): string[] {
  const dashIndexes: number[] = [];
  for (let i = 0; i < candidate.length; i++) {
    if (candidate[i] === "-") {
      dashIndexes.push(i);
    }
  }
  if (dashIndexes.length === 0 || dashIndexes.length > 6) {
    return [];
  }
  const variants: string[] = [];
  const subsets = 1 << dashIndexes.length;
  for (let mask = 1; mask < subsets; mask++) {
    const remove = new Set(dashIndexes.filter((_, bit) => (mask & (1 << bit)) !== 0));
    variants.push(
      candidate
        .split("")
        .filter((_, i) => !remove.has(i))
        .join("")
    );
  }
  return variants;
}

/** First exact provider match among a candidate and its dash variants. */
function matchCandidate(
  candidate: string
): { value: string; label: string } | undefined {
  for (const variant of [candidate, ...dashRemovalVariants(candidate)]) {
    const label = providerLabelFor(variant);
    if (label) {
      return { value: variant, label };
    }
  }
  return undefined;
}

/**
 * Find secrets that were split with spaces, newlines or dashes.
 * Returned findings span the original (split) text; `value` is the
 * rejoined secret, which callers must mask before displaying.
 */
export function findSplitSecrets(text: string): Finding[] {
  const findings: Finding[] = [];
  const fragments = tokenise(text);

  const report = (start: number, end: number, value: string, label: string): void => {
    if (findings.some((f) => start < f.end && end > f.start)) {
      return; // already reported an overlapping split secret
    }
    findings.push({
      start,
      end,
      label: `${label} (split with spaces/dashes)`,
      value,
      kind: "provider",
      severity: "error",
    });
  };

  for (let i = 0; i < fragments.length; i++) {
    const seed = fragments[i];
    if (!isSeed(seed.text)) {
      continue;
    }

    // Single dash-joined token, e.g. AKIA-1234-5678-90AB-CDEF.
    if (seed.text.includes("-")) {
      const matched = matchCandidate(seed.text);
      if (matched && matched.value !== seed.text) {
        report(seed.start, seed.end, matched.value, matched.label);
        continue;
      }
    }

    // A seed that is already a complete provider match (or a known docs
    // example) must not be extended with following words: gluing "is" onto
    // a docs example would manufacture a fake "real" key. The core scan
    // already blocks a complete real key on its own.
    if (isKnownExample(seed.text) || providerLabelFor(seed.text)) {
      continue;
    }

    // Whitespace / newline / " - " split across 2-5 fragments.
    const parts: Fragment[] = [seed];
    for (let j = i + 1; j < fragments.length && parts.length < 5; j++) {
      const next = fragments[j];
      const gap = text.slice(parts[parts.length - 1].end, next.start);
      if (!isSplitGap(gap)) {
        break;
      }
      // A bare prefix ("sk-ant-") followed by prose must not glue words
      // together: its first continuation must look like key material.
      if (
        parts.length === 1 &&
        isBarePrefix(seed.text) &&
        !/[0-9A-Z]/.test(next.text)
      ) {
        break;
      }
      if (!isContinuation(next.text, seed.text)) {
        break;
      }
      parts.push(next);

      const joined = joinVariants(parts.map((p) => p.text));
      let matched: { value: string; label: string } | undefined;
      for (const candidate of joined) {
        matched = matchCandidate(candidate);
        if (matched) {
          break;
        }
      }
      if (matched) {
        report(parts[0].start, next.end, matched.value, matched.label);
        break;
      }
    }
  }

  // Private key header with irregular whitespace/dashes between words.
  const headerRegex =
    /-----BEGIN[-\s]+(?:(?:RSA|EC|DSA|OPENSSH|PGP)[-\s]+)?PRIVATE[-\s]+KEY-----/g;
  let header: RegExpExecArray | null;
  while ((header = headerRegex.exec(text)) !== null) {
    const canonical = header[0].replace(/[-\s]+/g, " ");
    if (header[0] !== canonical) {
      report(
        header.index,
        header.index + header[0].length,
        canonical,
        "Private key block"
      );
    }
  }

  return findings.sort((a, b) => a.start - b.start);
}
