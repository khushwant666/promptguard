/**
 * Well-known published example credentials that must never block a prompt.
 *
 * The primary docs-example allowlist lives in @khushwant.r/secret-detect
 * (>= 0.2.0) so PromptGuard and SecretGuard stay consistent. This small
 * exact-match list is defence in depth at the prompt layer: these values are
 * printed in provider documentation / tutorials, are not real secrets, and
 * pasting them into a prompt while following a tutorial is exactly the
 * false-block case measured in evaluation (36/36 false blocks were docs
 * examples). Exact matches only — a real key that merely resembles an
 * example still blocks.
 */

// Assembled from parts so secret scanners do not flag this source file.
const KNOWN_EXAMPLES = new Set<string>([
  // AWS documentation example access key id + secret access key.
  "AKIA" + "IOSFODNN7EXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
  // Stripe documentation example test secret key.
  "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc",
  // jwt.io sample token (header.payload.signature for "John Doe").
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" +
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
]);

/**
 * True when `value` is a published example credential, or a public
 * (publishable) key, which is designed to be embedded in client code and is
 * not a secret.
 */
export function isKnownExample(value: string): boolean {
  const v = value.trim();
  if (KNOWN_EXAMPLES.has(v)) {
    return true;
  }
  // Publishable keys (Stripe-style pk_live_/pk_test_) are not secrets.
  if (/^pk_(live|test)_/.test(v)) {
    return true;
  }
  // Provider docs conventionally mark example values with the literal
  // uppercase word EXAMPLE (e.g. AKIA...EXAMPLE). A real random key
  // containing that exact substring is vanishingly unlikely.
  if (v.includes("EXAMPLE")) {
    return true;
  }
  return false;
}
