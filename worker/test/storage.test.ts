import { describe, expect, it, vi } from "vitest";
import { putEvidence } from "../src/storage";

function envWith(put: (...args: unknown[]) => Promise<unknown>): Env {
  return { EVIDENCE: { put } } as unknown as Env;
}

describe("evidence storage (R2)", () => {
  it("stores the object in R2 with its content type", async () => {
    const put = vi.fn(async () => ({}));
    expect(await putEvidence(envWith(put), "scans/x.json", "{}")).toBe("scans/x.json");
    expect(put).toHaveBeenCalledWith("scans/x.json", "{}", { httpMetadata: { contentType: "application/json" } });
  });

  it("returns null instead of throwing when R2 fails", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const put = vi.fn(async () => {
      throw new Error("R2 unavailable");
    });
    expect(await putEvidence(envWith(put), "scans/z.json", "{}")).toBeNull();
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });
});
