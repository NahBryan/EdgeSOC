import * as vscode from "vscode";
import type { FindingRow, IncomingFinding } from "../../worker/src/types";

const TOKEN_KEY = "edgesoc.apiKey";

export interface Incident {
  id: string;
  title: string;
  source: string;
  severity: string;
  risk_score: number;
  summary: string;
  playbook: string | null;
  status: string;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * Talks to the EdgeSOC Worker with an API key created in the EdgeSOC dashboard (Cloudflare Access protects
 * the dashboard sign-in). The key is kept in VS Code SecretStorage (the OS keychain), never in settings.
 * The extension never holds the Claude API key.
 */
export class EdgeSocApi {
  constructor(private readonly secrets: vscode.SecretStorage) {}

  private get baseUrl(): string {
    return vscode.workspace.getConfiguration("edgesoc").get<string>("apiUrl", "https://edgesoc-api.blusyd.workers.dev").replace(/\/$/, "");
  }

  /** Stores the key after checking it works. Returns the signed-in identity. */
  async setApiKey(key: string): Promise<{ email: string; role: string }> {
    const trimmed = key.trim();
    if (!trimmed.startsWith("esk_")) throw new Error("That doesn't look like an EdgeSOC API key (they start with esk_).");
    const me = await this.requestWith<{ email: string; role: string }>(trimmed, "GET", "/v1/me");
    await this.secrets.store(TOKEN_KEY, trimmed);
    return me;
  }

  /** Local development only: act as a user against a Worker running with DEV_AUTH_BYPASS=true. */
  async signInDev(email: string): Promise<{ email: string; role: string }> {
    const token = `dev:${email}`;
    const me = await this.requestWith<{ email: string; role: string }>(token, "GET", "/v1/me");
    await this.secrets.store(TOKEN_KEY, token);
    return me;
  }

  async signOut(): Promise<void> {
    await this.secrets.delete(TOKEN_KEY);
  }

  async isSignedIn(): Promise<boolean> {
    return Boolean(await this.secrets.get(TOKEN_KEY));
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = await this.secrets.get(TOKEN_KEY);
    if (!token) throw new ApiError(401, "No API key set. Run “EdgeSOC: Set API Key”.");
    try {
      return await this.requestWith<T>(token, method, path, body);
    } catch (e) {
      // Revoked or expired key: forget it so the user is prompted for a new one.
      if (e instanceof ApiError && e.status === 401) await this.secrets.delete(TOKEN_KEY);
      throw e;
    }
  }

  private async requestWith<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      throw new ApiError(0, `Can't reach EdgeSOC at ${this.baseUrl}. Check the edgesoc.apiUrl setting.`);
    }
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) throw new ApiError(res.status, data.error ?? `HTTP ${res.status}`);
    return data as T;
  }

  createScan(repo: string, findings: IncomingFinding[], commitSha?: string) {
    return this.request<{ scanId: string; status: string }>("POST", "/v1/scans", { repo, commitSha, findings });
  }

  getScan(scanId: string) {
    return this.request<{ scan: { id: string; status: string }; findings: FindingRow[] }>("GET", `/v1/scans/${scanId}`);
  }

  decideFinding(findingId: string, decision: "approve" | "reject", reason?: string) {
    return this.request<{ ok: boolean }>("POST", `/v1/findings/${findingId}/decision`, { decision, reason });
  }

  listIncidents() {
    return this.request<{ incidents: Incident[] }>("GET", "/v1/incidents");
  }

  decideIncident(incidentId: string, decision: "approve" | "reject", reason?: string) {
    return this.request<{ ok: boolean; note?: string }>("POST", `/v1/incidents/${incidentId}/decision`, {
      decision,
      reason,
    });
  }
}
