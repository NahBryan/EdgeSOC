/**
 * Pages Function: forwards /api/* to the edgesoc-api Worker over the service binding.
 * Only the Cloudflare Access identity header (and content-type) is passed on, so a browser cannot
 * smuggle its own Authorization header through the dashboard.
 */
interface Env {
  API: { fetch(input: Request | string | URL, init?: RequestInit): Promise<Response> };
  DEV_USER?: string;
}

export const onRequest = async ({ request, env }: { request: Request; env: Env }): Promise<Response> => {
  const url = new URL(request.url);
  const target = new URL(url.pathname.replace(/^\/api/, "") + url.search, "https://edgesoc-api.internal");

  const headers = new Headers();
  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const accessJwt = request.headers.get("Cf-Access-Jwt-Assertion");
  if (accessJwt) headers.set("Cf-Access-Jwt-Assertion", accessJwt);
  // Local development only; the Worker rejects dev tokens unless DEV_AUTH_BYPASS=true.
  if (env.DEV_USER) headers.set("Authorization", `Bearer dev:${env.DEV_USER}`);

  const res = await env.API.fetch(target, {
    method: request.method,
    headers,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer(),
  });
  const out = new Response(res.body, res);
  out.headers.set("cache-control", "no-store");
  return out;
};
