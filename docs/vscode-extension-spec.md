# EdgeSOC for VS Code — Specification

Status: draft · Course: Advanced Software Development and Cloud Architecture · Group 1

## 1. Purpose

A VS Code extension that brings EdgeSOC's multi-agent, human-approved security workflow into the editor
for two audiences at SMEs:

| Mode | User | What they do |
|---|---|---|
| **Developer** | Developer securing their own code | Scan the workspace, read plain-language explanations, approve or reject AI-drafted fixes |
| **Analyst** | SOC analyst / IT admin | Triage EdgeSOC incidents and approve or reject response playbooks without leaving VS Code |

The extension is an **additional EdgeSOC client**: it talks to the same Cloudflare backend as the web dashboard,
and critical code findings appear on the dashboard as a new log source (`code`).

## 2. Principles (inherited from the EdgeSOC proposal)

1. **Human-in-the-loop.** Agents recommend; nothing changes code or infrastructure until a human clicks Approve.
2. **Least privilege.** The extension never holds the Claude API key or any Cloudflare credential. It holds only a
   short-lived Cloudflare Access token for the signed-in user.
3. **Untrusted input.** Source code, comments and log lines are data, never instructions to the agents. Prompts
   wrap them in delimiters and the model is told so; fixes are validated before being shown.
4. **Tamper-evident audit.** Every finding, agent decision, approval and rejection is a row in a hash-chained D1 table.
5. **Works offline.** Local scanners run without the network; AI explanations are added when connectivity returns.

## 3. Architecture

```
VS Code extension ──(Access JWT)──► Cloudflare WAF + Rate Limiting
                                           │
                                     Worker API (Hono-free, plain fetch router)
             ┌──────────────┬──────────────┼───────────────┬──────────────┐
             ▼              ▼              ▼               ▼              ▼
        D1 (findings,   R2 (SARIF,   Agents SDK agents  Durable Object  Vectorize
        approvals,      reports,     (5 specialists)    IncidentRoom    (CWE/OWASP/
        audit chain)    evidence)          │            (live updates)   ATT&CK, fixes)
                                           ▼
                         AI Gateway ──► Claude API (paid)    Workers AI (embeddings,
                         (cache, limits,                     fallback summaries)
                          cost tracking)
```

### 3.1 Every Cloudflare service from the proposal, and its role here

| Service | Role in the extension |
|---|---|
| Pages | Web dashboard + MkDocs site; "Open in dashboard" links from the extension |
| Workers | `/v1/*` API used by the extension |
| Agents SDK | `CodeSecurityAgent` runs the specialist agents for one finding batch and keeps per-repo state |
| Workers AI | Embeddings for Vectorize; rule-based/Workers AI fallback summary when the Claude daily budget is spent |
| AI Gateway | All Claude calls go through it (caching, rate limiting, cost analytics, logs) |
| Vectorize | Knowledge base: CWE, OWASP Top 10, MITRE ATT&CK, past approved fixes (RAG for agents) |
| D1 | Users, repos, findings, analyses, approvals, incidents, hash-chained audit log |
| R2 → Backblaze B2 | Raw scan uploads and evidence. R2 needs a card on the account, so the prototype uses Backblaze B2 through its S3-compatible API; R2 is still supported by uncommenting one binding |
| Durable Objects | `IncidentRoom`: one room per scan/incident, WebSocket push to extension and dashboard |
| Zero Trust / Access | Sign-in (SSO); roles `developer`, `analyst`, `admin` from Access groups |
| Rate Limiting + WAF | Rate-limit binding per user on `/v1/*`; WAF managed rules on the route |
| Workers Secrets | `ANTHROPIC_API_KEY`, `AUDIT_HMAC_KEY` |
| Workers Logs + Analytics | Structured JSON logs per request and per agent run |

## 4. Agents (developer mode)

| Agent | Input | Output |
|---|---|---|
| Code-vulnerability agent | Semgrep findings + snippet | CWE, exploitability, plain-language explanation |
| Secrets agent | Gitleaks findings (secret **redacted on the client**) | Is it real? Rotation steps |
| Dependency triage agent | OSV-Scanner findings | Reachability guess, upgrade target, priority |
| IaC agent | Checkov findings (Terraform, Dockerfile) | Misconfiguration impact, corrected config |
| Response / report agent | All of the above | Proposed patch (unified diff) awaiting approval; weekly report |

## 5. Model choice and cost control

Default (configurable in `wrangler.jsonc` vars):

| Step | Model | Why |
|---|---|---|
| Triage every finding | `claude-haiku-5-5` ($0.10 / $0.50 per MTok) | Cheap first pass: severity + "needs deep analysis?" |
| Deep analysis + fix for high/critical | `claude-opus-5-5` ($4 / $20 per MTok) | Best quality where it matters |

Guards: AI Gateway caching on identical findings; `DAILY_DEEP_ANALYSES` cap (default 15/day);
when the cap is hit, findings get a Workers AI summary instead and are queued for the next day.
At ~3k input / 1k output tokens, 15 Opus + 50 Haiku analyses/day ≈ **$15/month**, keeping
the 2-month total (with the $5 Workers plan) under the $64 ceiling.

## 6. API (Worker)

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/v1/scans` | developer | Upload a batch of normalized findings (and optional SARIF) |
| GET | `/v1/scans/:id` | developer | Scan status and analysed findings |
| POST | `/v1/findings/:id/decision` | developer | `{decision: "approve" \| "reject", reason}` on a proposed fix |
| GET | `/v1/incidents` | analyst | Open incidents |
| POST | `/v1/incidents/:id/decision` | analyst | Approve/reject a response playbook |
| GET | `/v1/rooms/:id` | any | WebSocket upgrade to the live room |
| GET | `/v1/audit/verify` | admin | Re-walk the hash chain and report the first broken link |

## 7. Extension UX

- Activity-bar container **EdgeSOC** with two tree views: *Findings* and *Incidents*.
- Commands: `EdgeSOC: Sign In`, `EdgeSOC: Scan Workspace`, `EdgeSOC: Review Proposed Fix`,
  `EdgeSOC: Approve Fix`, `EdgeSOC: Reject Fix`, `EdgeSOC: Refresh Incidents`.
- Findings also appear as editor diagnostics (squiggles) with the agent explanation on hover.
- *Review Proposed Fix* opens VS Code's diff editor (original ↔ proposed); Approve applies a `WorkspaceEdit`
  and records the decision; Reject records it with a reason.

## 8. Out of scope for the prototype

Real EDR/IdP actions behind incident approvals (they are recorded and simulated), multi-tenant billing,
publishing to the VS Code Marketplace.

## 9. Open decisions

- Final model mix and daily caps once real token counts are measured.
- Whether Analyst mode replaces the dashboard's approval screens or duplicates them.
