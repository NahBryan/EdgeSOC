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
  /((?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["'])[^"']{4,}(["'])/gi,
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
