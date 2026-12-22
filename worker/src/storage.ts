/**
 * Evidence storage (redacted scan uploads, reports) in Cloudflare R2, via the EVIDENCE binding.
 * Storage failures never fail a scan: they are logged and the scan continues without evidence.
 */

/** Returns the object key if stored, or null when the upload failed. */
export async function putEvidence(env: Env, key: string, body: string, contentType = "application/json"): Promise<string | null> {
  try {
    await env.EVIDENCE.put(key, body, { httpMetadata: { contentType } });
    return key;
  } catch (e) {
    console.warn(JSON.stringify({ msg: "evidence upload failed", key, error: String(e) }));
    return null;
  }
}
