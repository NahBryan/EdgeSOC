import { z } from "zod";
import { CreateScanBody } from "./types";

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

/**
 * Returns a copy of the validated scan body with every finding's `snippet` and `message`
 * redacted using `redact()`, so secrets never reach evidence storage (R2/B2) in the clear.
 *
 * The original body is left untouched for any processing that legitimately requires it
 * (e.g. D1 insertion, which redacts per-field as defense-in-depth).
 *
 * Both evidence storage and D1 redaction flow through the same `redact()` function, so
 * the redaction behavior stays consistent across the two storage layers.
 */
export function sanitizeScanBody(body: z.infer<typeof CreateScanBody>): z.infer<typeof CreateScanBody> {
  return {
    ...body,
    findings: body.findings.map((f) => ({
      ...f,
      snippet: redact(f.snippet),
      message: redact(f.message),
    })),
  };
}
