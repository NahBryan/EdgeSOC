import { afterEach, describe, expect, it, vi } from "vitest";

const baseEnv = {
  B2_ENDPOINT: "",
  B2_BUCKET: "",
  B2_REGION: "",
  B2_KEY_ID: "",
  B2_APPLICATION_KEY: "",
} as unknown as Env;

async function freshStorage() {
  vi.resetModules(); // the module caches its S3 client
  return import("../src/storage");
}

afterEach(() => vi.unstubAllGlobals());

describe("putEvidence", () => {
  it("skips storage when nothing is configured", async () => {
    const { putEvidence, storageBackend } = await freshStorage();
    expect(storageBackend(baseEnv)).toBe("none");
    expect(await putEvidence(baseEnv, "scans/a.json", "{}")).toBeNull();
  });

  it("prefers an R2 binding when present", async () => {
    const { putEvidence, storageBackend } = await freshStorage();
    const put = vi.fn().mockResolvedValue({});
    const env = { ...baseEnv, EVIDENCE: { put } } as unknown as Env;
    expect(storageBackend(env)).toBe("r2");
    expect(await putEvidence(env, "scans/a.json", "{}")).toBe("scans/a.json");
    expect(put).toHaveBeenCalledOnce();
  });

  it("uploads to Backblaze B2 with a signed S3 PUT", async () => {
    const { putEvidence, storageBackend } = await freshStorage();
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const env = {
      ...baseEnv,
      B2_ENDPOINT: "s3.us-west-004.backblazeb2.com",
      B2_BUCKET: "edgesoc-evidence",
      B2_REGION: "us-west-004",
      B2_KEY_ID: "test-key-id",
      B2_APPLICATION_KEY: "test-application-key",
    } as unknown as Env;

    expect(storageBackend(env)).toBe("b2");
    expect(await putEvidence(env, "scans/scan_1.json", '{"a":1}')).toBe("scans/scan_1.json");

    const req = fetchMock.mock.calls[0][0] as Request;
    expect(req.method).toBe("PUT");
    expect(req.url).toBe("https://s3.us-west-004.backblazeb2.com/edgesoc-evidence/scans/scan_1.json");
    expect(req.headers.get("authorization")).toMatch(/^AWS4-HMAC-SHA256 Credential=test-key-id\//);
  });

  it("accepts an endpoint written as a URL and infers the region", async () => {
    const { putEvidence } = await freshStorage();
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const env = {
      ...baseEnv,
      B2_ENDPOINT: "https://s3.eu-central-003.backblazeb2.com/",
      B2_BUCKET: "bucket",
      B2_KEY_ID: "k",
      B2_APPLICATION_KEY: "s",
    } as unknown as Env;
    await putEvidence(env, "scans/y.json", "{}");
    const req = fetchMock.mock.calls[0][0] as Request;
    expect(req.url).toBe("https://s3.eu-central-003.backblazeb2.com/bucket/scans/y.json");
    expect(req.headers.get("authorization")).toContain("/eu-central-003/s3/aws4_request");
  });

  it("returns null instead of failing the scan when the upload fails", async () => {
    const { putEvidence } = await freshStorage();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("denied", { status: 403 })));
    const env = {
      ...baseEnv,
      B2_ENDPOINT: "s3.us-west-004.backblazeb2.com",
      B2_BUCKET: "b",
      B2_KEY_ID: "k",
      B2_APPLICATION_KEY: "s",
    } as unknown as Env;
    expect(await putEvidence(env, "scans/x.json", "{}")).toBeNull();
  });
});
