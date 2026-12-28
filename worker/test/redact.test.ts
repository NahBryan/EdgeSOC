import { describe, expect, it } from "vitest";
import { redact, redactFlaggedSecret } from "../src/redact";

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

  it("removes prefixed keys, .env values and passwords in URLs", () => {
    const out = redact(
      ['init("pk_fake0123456789abcdefFAKE")', "PAYMENT_API_KEY=fakevalue123", "mysql://root:fakepass99@db:3306/shop"].join("\n"),
    );
    for (const secret of ["pk_fake", "fakevalue123", "fakepass99"]) expect(out).not.toContain(secret);
    expect(out).toContain("mysql://root:[REDACTED]@db:3306/shop");
  });
});

describe("redactFlaggedSecret", () => {
  // Regression: a key in a format we had no pattern for was stored and sent to a model.
  it.each([
    'const client = connect("Zq8vFakeSecretValue77");',
    "vendor: Zq8vFakeSecretValue77",
    "Zq8vFakeSecretValue77",
    "auth(`Zq8vFakeSecretValue77`)",
  ])("masks an unknown key format in: %s", (line) => {
    expect(redactFlaggedSecret(line)).not.toContain("Zq8vFake");
    expect(redactFlaggedSecret(line)).toContain("[REDACTED]");
  });
});
