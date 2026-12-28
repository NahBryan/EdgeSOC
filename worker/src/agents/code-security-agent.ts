import { Agent } from "agents";
import { appendAudit } from "../audit";
import { broadcast } from "../incident-room";
import { deepAnalysis, fallbackSummary, ModelRefusal, retrieveReferences, triage } from "../llm";
import { AGENT_FOR_SCANNER, type FindingRow } from "../types";

interface AgentState {
  scansProcessed: number;
  lastScanId: string | null;
}

/**
 * Findings handled per Worker invocation. Cloudflare caps outgoing requests per invocation (50 on the Free plan),
 * and one finding can need up to 7 (triage and deep analysis with a retry each, embedding, Vectorize, fallback).
 */
const BATCH_SIZE = 5;

const ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;

/**
 * One agent instance per repository (Agents SDK = Durable Object with state + scheduling).
 * It fans a scan's findings out to the specialist roles (code-vulnerability, secrets, dependency, IaC),
 * then the response agent drafts fixes for the ones worth fixing. Fixes are only ever *proposed*.
 */
export class CodeSecurityAgent extends Agent<Env, AgentState> {
  initialState: AgentState = { scansProcessed: 0, lastScanId: null };

  /** Called over RPC from the Worker right after a scan is stored. */
  async analyseScan(scanId: string): Promise<void> {
    // Run in the background so the HTTP request returns immediately.
    await this.schedule(0, "runScan", { scanId });
  }

  /** Handles one batch, then schedules the next one as a fresh invocation until nothing is pending. */
  async runScan({ scanId }: { scanId: string }): Promise<void> {
    try {
      const more = await this.runBatch(scanId);
      if (more) await this.schedule(1, "runScan", { scanId });
      else await this.finishScan(scanId);
    } catch (e) {
      console.error(JSON.stringify({ msg: "scan failed", scanId, error: String(e) }));
      await this.env.DB.prepare("UPDATE scans SET status = 'failed' WHERE id = ?").bind(scanId).run();
      await broadcast(this.env, scanId, { type: "scan.status", scanId, status: "failed" });
    }
  }

  /** Returns true when findings are still pending after this batch. */
  private async runBatch(scanId: string): Promise<boolean> {
    const env = this.env;
    const started = await env.DB.prepare("UPDATE scans SET status = 'analysing' WHERE id = ? AND status = 'queued'")
      .bind(scanId)
      .run();
    if (started.meta.changes) await broadcast(env, scanId, { type: "scan.status", scanId, status: "analysing" });

    // Worst first (by the scanner's own rating), so the daily deep-analysis budget goes to what matters most.
    const { results } = await env.DB.prepare(
      `SELECT * FROM findings WHERE scan_id = ? AND status = 'pending'
       ORDER BY CASE lower(scanner_severity)
         WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'error' THEN 1
         WHEN 'medium' THEN 2 WHEN 'warning' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id
       LIMIT ?`,
    )
      .bind(scanId, BATCH_SIZE + 1)
      .all<FindingRow>();
    const findings = results.slice(0, BATCH_SIZE);

    // Step 1: triage the batch in parallel with the cheap model (swarm of specialist roles).
    const triaged = await Promise.all(
      findings.map(async (f) => {
        try {
          await this.bumpUsage("triage_count");
          return { f, t: await triage(env, f) };
        } catch (e) {
          console.warn(JSON.stringify({ msg: "triage failed", finding: f.id, error: String(e) }));
          return { f, t: null };
        }
      }),
    );

    // Step 2: deep analysis + fix for the most severe findings first, within the daily budget.
    triaged.sort((a, b) => ORDER[a.t?.severity ?? "info"] - ORDER[b.t?.severity ?? "info"]);
    for (const { f, t } of triaged) {
      const agent = AGENT_FOR_SCANNER[f.scanner];
      try {
        if (t?.needs_deep_analysis && (await this.takeDeepBudget())) {
          const refs = await retrieveReferences(env, f);
          const a = await deepAnalysis(env, f, refs);
          await this.saveAnalysis(f, agent, a.severity, a.cwe, a.explanation, a.fixed_snippet || null, env.DEEP_MODEL);
        } else if (t) {
          await this.saveAnalysis(f, agent, t.severity, null, t.one_line_summary, null, env.TRIAGE_MODEL);
        } else {
          await this.saveAnalysis(f, agent, null, null, await fallbackSummary(env, f), null, "rules");
        }
      } catch (e) {
        const why = e instanceof ModelRefusal ? "model declined" : "analysis failed";
        console.warn(JSON.stringify({ msg: why, finding: f.id, error: String(e) }));
        await this.saveAnalysis(f, agent, t?.severity ?? null, null, await fallbackSummary(env, f), null, "rules");
      }
    }

    return results.length > BATCH_SIZE;
  }

  private async finishScan(scanId: string): Promise<void> {
    const env = this.env;
    await env.DB.prepare("UPDATE scans SET status = 'done' WHERE id = ?").bind(scanId).run();
    const total = await env.DB.prepare("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ?")
      .bind(scanId)
      .first<{ n: number }>();
    await appendAudit(env, "code-security-agent", "scan.analysed", scanId, { findings: total?.n ?? 0 });
    await broadcast(env, scanId, { type: "scan.status", scanId, status: "done" });
    this.setState({ scansProcessed: this.state.scansProcessed + 1, lastScanId: scanId });
  }

  private async saveAnalysis(
    f: FindingRow,
    agent: string,
    severity: string | null,
    cwe: string | null,
    explanation: string,
    fixedSnippet: string | null,
    analysedBy: string,
  ): Promise<void> {
    await this.env.DB.prepare(
      `UPDATE findings SET agent = ?, severity = ?, cwe = ?, explanation = ?, fixed_snippet = ?,
         analysed_by = ?, status = 'analysed' WHERE id = ?`,
    )
      .bind(agent, severity, cwe, explanation, fixedSnippet, analysedBy, f.id)
      .run();
    await appendAudit(this.env, agent, "finding.analysed", f.id, {
      severity,
      cwe,
      analysedBy,
      fixProposed: fixedSnippet !== null,
    });
    await broadcast(this.env, f.scan_id, { type: "finding.analysed", findingId: f.id, severity });
  }

  private today(): string {
    return new Date().toISOString().slice(0, 10);
  }

  private async bumpUsage(column: "triage_count" | "deep_count"): Promise<void> {
    await this.env.DB.prepare(
      `INSERT INTO usage_daily (day, ${column}) VALUES (?, 1)
       ON CONFLICT(day) DO UPDATE SET ${column} = ${column} + 1`,
    )
      .bind(this.today())
      .run();
  }

  /** Atomically reserve one deep analysis if today's cap allows it. */
  private async takeDeepBudget(): Promise<boolean> {
    const cap = Number(this.env.DAILY_DEEP_ANALYSES) || 0;
    const day = this.today();
    await this.env.DB.prepare("INSERT OR IGNORE INTO usage_daily (day) VALUES (?)").bind(day).run();
    const res = await this.env.DB.prepare(
      "UPDATE usage_daily SET deep_count = deep_count + 1 WHERE day = ? AND deep_count < ?",
    )
      .bind(day, cap)
      .run();
    return res.meta.changes === 1;
  }
}
