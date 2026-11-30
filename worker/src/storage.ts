import { AwsClient } from "aws4fetch";

/**
 * Evidence storage (raw scan uploads, reports). Picks the first backend that is configured:
 *  1. Cloudflare R2, if an `EVIDENCE` bucket binding exists in wrangler.jsonc;
 *  2. any S3-compatible store — Backblaze B2 by default — if B2_* vars and secrets are set;
 *  3. otherwise evidence is not stored, and scans still work.
 * Storage failures never fail a scan: they are logged and the scan continues.
 */

type EnvWithOptionalR2 = Env & { EVIDENCE?: R2Bucket };

let s3: AwsClient | undefined;

function s3Client(env: Env): AwsClient | undefined {
  if (!env.B2_ENDPOINT || !env.B2_BUCKET || !env.B2_KEY_ID || !env.B2_APPLICATION_KEY) return undefined;
  s3 ??= new AwsClient({
    accessKeyId: env.B2_KEY_ID,
    secretAccessKey: env.B2_APPLICATION_KEY,
    service: "s3",
    region: env.B2_REGION || "us-west-004",
  });
  return s3;
}

export function storageBackend(env: Env): "r2" | "b2" | "none" {
  if ((env as EnvWithOptionalR2).EVIDENCE) return "r2";
  if (s3Client(env)) return "b2";
  return "none";
}

/** Returns the object key if stored, or null when no backend is configured or the upload failed. */
export async function putEvidence(env: Env, key: string, body: string, contentType = "application/json"): Promise<string | null> {
  try {
    const r2 = (env as EnvWithOptionalR2).EVIDENCE;
    if (r2) {
      await r2.put(key, body, { httpMetadata: { contentType } });
      return key;
    }
    const client = s3Client(env);
    if (!client) return null;
    const url = `https://${env.B2_ENDPOINT}/${env.B2_BUCKET}/${key.split("/").map(encodeURIComponent).join("/")}`;
    const res = await client.fetch(url, { method: "PUT", body, headers: { "content-type": contentType } });
    if (!res.ok) throw new Error(`S3 PUT ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return key;
  } catch (e) {
    console.warn(JSON.stringify({ msg: "evidence upload failed", key, backend: storageBackend(env), error: String(e) }));
    return null;
  }
}
