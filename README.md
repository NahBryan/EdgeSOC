# EdgeSOC — VS Code extension + Cloudflare backend

Multi-agent, human-approved security assistant for SMEs (Group 1 course project).
Spec: [docs/vscode-extension-spec.md](docs/vscode-extension-spec.md)

```
worker/      Cloudflare Worker API, Agents SDK agent, Durable Object room, D1 schema
extension/   VS Code extension (developer mode + analyst mode)
docs/        Specification
```

## Run locally

Prerequisites: Node 20+, a Cloudflare account (`npx wrangler login`), and any of the scanners you want:
[Semgrep](https://semgrep.dev/docs/getting-started/), [Gitleaks](https://github.com/gitleaks/gitleaks),
[OSV-Scanner](https://google.github.io/osv-scanner/), [Checkov](https://www.checkov.io/). Missing scanners are skipped.

```powershell
cd worker; npm install
copy .dev.vars.example .dev.vars   # then fill ANTHROPIC_API_KEY and any long random AUDIT_HMAC_KEY
npm run db:migrate:local
npx wrangler d1 execute edgesoc --local --command "INSERT INTO users (email, role) VALUES ('you@example.com','admin')"
npm run dev                        # http://localhost:8787
```

```powershell
cd extension; npm install; npm run build
```

Open the `extension` folder in VS Code and press **F5**. In the new window set
`edgesoc.devUser` to `you@example.com` (local only), run **EdgeSOC: Sign In**, open a project and run
**EdgeSOC: Scan Workspace**.

Without `ANTHROPIC_API_KEY` the pipeline still runs end to end and falls back to rule-based summaries.

## Deploy (Cloudflare)

```powershell
cd worker
npx wrangler d1 create edgesoc                 # paste database_id into wrangler.jsonc
npx wrangler vectorize create edgesoc-knowledge --dimensions=768 --metric=cosine
npx wrangler secret put ANTHROPIC_API_KEY
npx wrangler secret put AUDIT_HMAC_KEY
npx wrangler secret put AI_GATEWAY_TOKEN      # only if the AI Gateway is authenticated
npx wrangler d1 migrations apply edgesoc --remote
npm run deploy
```

Then:
0. **Evidence storage (optional).** R2 needs a payment card on the Cloudflare account, so the prototype stores
   evidence in **Backblaze B2** (free 10 GB, S3-compatible): create a private bucket and an application key limited
   to it, put the bucket name, endpoint (e.g. `s3.us-west-004.backblazeb2.com`) and region (`us-west-004`) in the
   `B2_*` vars in `wrangler.jsonc`, and run `npx wrangler secret put B2_KEY_ID` and `... B2_APPLICATION_KEY`.
   With nothing configured, scans still work; raw uploads just aren't kept. To use R2 later, enable it and uncomment
   `r2_buckets` in `wrangler.jsonc`.
1. Create an **AI Gateway** named `edgesoc` and set `CF_ACCOUNT_ID` in `wrangler.jsonc`.
2. Put the Worker behind a **Zero Trust Access** application; set `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`.
3. Enable **WAF managed rules** on the route.
4. Seed the knowledge base: `POST /v1/knowledge/seed` as an admin.
5. Point `edgesoc.apiUrl` at the deployed URL. Sign-in then uses `cloudflared access login`.

## Models and cost

| Setting (`wrangler.jsonc` vars) | Default |
|---|---|
| `TRIAGE_MODEL` | `claude-haiku-5-5` |
| `DEEP_MODEL` | `claude-opus-5-5` |
| `DAILY_DEEP_ANALYSES` | `15` (keeps the 2-month total under $64) |

## Tests

```powershell
cd worker; npm test; npm run typecheck
cd extension; npm run typecheck
```

## CI/CD and DevSecOps (GitHub Actions)

| Workflow | Job | Tool from the proposal |
|---|---|---|
| `ci.yml` | worker | Vitest, TypeScript, wrangler dry-run build |
| | extension | TypeScript, esbuild, `vsce package` |
| | sign (main) | Sigstore Cosign, keyless, verified after signing |
| | deploy (main) | Wrangler → Cloudflare (D1 migrations + Worker) |
| | zap (main) | OWASP ZAP baseline against the deployed API |
| `security.yml` | semgrep | SAST |
| | gitleaks | Secret scanning (full git history) |
| | trivy | Vulnerable dependencies, secrets, misconfiguration |
| | checkov | IaC and GitHub Actions configuration |
| | policy | Open Policy Agent rules for `wrangler.jsonc` (`policy/`) |
| | promptfoo (not on PRs) | Prompt-injection and data-leak tests (`worker/promptfoo/`) |
| `dependabot.yml` | — | Weekly dependency and action updates |

Failures on `main` post to Slack. Security checks also run every Monday.

Repository settings to add on GitHub (Settings → Secrets and variables → Actions):

| Name | Kind | Needed for |
|---|---|---|
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` | secret | deploy (skipped if missing) |
| `ANTHROPIC_API_KEY` | secret | PromptFoo (skipped if missing; ~$0.10 per run) |
| `SLACK_WEBHOOK_URL` | secret | failure alerts (optional) |
| `GITLEAKS_LICENSE` | secret | only if the repo belongs to a GitHub organization |
| `EDGESOC_API_URL` | variable | ZAP scan target (skipped if missing) |

Also enable branch protection on `main`: require pull requests and the CI + Security checks.

Run the policy checks locally with [OPA](https://www.openpolicyagent.org/docs/#running-opa): `opa test policy/ -v`.
