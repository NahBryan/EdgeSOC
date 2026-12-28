/**
 * Defensive second redaction pass (the extension redacts first). Anything that looks like a credential
 * is replaced before it is stored in D1 or sent to any model.
 */
const PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g, // AWS access key id
  /sk-ant-[A-Za-z0-9_-]{20,}/g, // Anthropic
  /sk-[A-Za-z0-9]{32,}/g, // generic OpenAI-style
  /gh[pousr]_[A-Za-z0-9]{36,}/g, // GitHub
  /xox[baprs]-[A-Za-z0-9-]{10,}/g, // Slack
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, // JWT
  /\b[prs]k_[A-Za-z0-9_-]{16,}/g, // pk_/sk_/rk_ keys (Stripe, Clerk, ...)
  /(:\/\/[^\s:/@"']+:)[^\s@"']+(@)/g, // password in a connection URL
  /((?:password|passwd|secret|token|(?:api|secret|private|access|auth)[_-]?key)["']?\s*[:=]\s*["'])[^"']{4,}(["'])/gi,
  /^(\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY)[A-Z0-9_]*\s*=\s*)[^\s"'#]{4,}()/gm, // .env lines
];

export function redact(text: string): string {
  let out = text;
  for (const p of PATTERNS) {
    out = out.replace(p, (_m, pre?: string, post?: string) =>
      typeof pre === "string" && typeof post === "string" ? `${pre}[REDACTED]${post}` : "[REDACTED]",
    );
  }
  return out;
}

/**
 * For code a secret scanner has already flagged: we know a secret is in there but not its format, so mask every
 * literal value and long token instead of relying on known patterns.
 */
export function redactFlaggedSecret(text: string): string {
  return redact(text)
    .replace(/(["'`])(?:(?!\1)[^\\\n]|\\.){6,}\1/g, "$1[REDACTED]$1")
    .replace(/([:=]\s*)[^\s"'`,;()[\]{}]{6,}/g, "$1[REDACTED]")
    .replace(/[A-Za-z0-9_\-+/]{20,}/g, "[REDACTED]");
}
