import { describe, expect, it } from "vitest";
import { redact } from "../src/redact";

describe("redact", () => {
  it("removes common credential formats", () => {
    const input = [
      'const key = "AKIAABCDEFGHIJKLMNOP";',
      "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789AB",
      'password = "hunter2hunter2"',
    ].join("\n");
    const out = redact(input);
    expect(out).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(out).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB");
    expect(out).not.toContain("hunter2hunter2");
    expect(out).toContain('password = "[REDACTED]"');
  });

  it("leaves ordinary code alone", () => {
    const code = "const total = items.reduce((a, b) => a + b.price, 0);";
    expect(redact(code)).toBe(code);
  });
});
