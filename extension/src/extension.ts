import * as vscode from "vscode";
import type { FindingRow, Scanner } from "../../worker/src/types";
import { ApiError, EdgeSocApi } from "./api";
import { applyFix, FIX_SCHEME, ProposedFixProvider, showFixDiff } from "./fixes";
import { runScanners } from "./scanners";
import { FindingItem, FindingsProvider, IncidentItem, IncidentsProvider, toDiagnostics } from "./views";

const POLL_MS = 3000;
const POLL_LIMIT_MS = 10 * 60 * 1000;

export function activate(context: vscode.ExtensionContext) {
  const api = new EdgeSocApi(context.secrets);
  const findings = new FindingsProvider();
  const incidents = new IncidentsProvider();
  const fixDocs = new ProposedFixProvider();
  const diagnostics = vscode.languages.createDiagnosticCollection("edgesoc");
  const log = vscode.window.createOutputChannel("EdgeSOC", { log: true });

  const root = () => vscode.workspace.workspaceFolders?.[0]?.uri;

  const guard =
    <A extends unknown[]>(fn: (...args: A) => Promise<void>) =>
    async (...args: A) => {
      try {
        await fn(...args);
      } catch (e) {
        const msg = e instanceof ApiError ? `EdgeSOC API (${e.status}): ${e.message}` : (e as Error).message;
        log.error(msg);
        void vscode.window.showErrorMessage(msg);
      }
    };

  const refreshScan = async (scanId: string) => {
    const { scan, findings: rows } = await api.getScan(scanId);
    findings.set(rows);
    const r = root();
    if (r) toDiagnostics(r, rows, diagnostics);
    return scan.status;
  };

  let currentScanId: string | undefined = context.workspaceState.get("edgesoc.lastScanId");

  context.subscriptions.push(
    diagnostics,
    log,
    vscode.window.registerTreeDataProvider("edgesoc.findings", findings),
    vscode.window.registerTreeDataProvider("edgesoc.incidents", incidents),
    vscode.workspace.registerTextDocumentContentProvider(FIX_SCHEME, fixDocs),

    vscode.commands.registerCommand(
      "edgesoc.setApiKey",
      guard(async () => {
        const devUser = vscode.workspace.getConfiguration("edgesoc").get<string>("devUser", "");
        let me: { email: string; role: string };
        if (devUser) {
          me = await api.signInDev(devUser);
        } else {
          const choice = await vscode.window.showInputBox({
            title: "EdgeSOC API key",
            prompt: "Paste a key from the EdgeSOC dashboard (API keys page). It is stored in your OS keychain.",
            placeHolder: "esk_…",
            password: true,
            ignoreFocusOut: true,
          });
          if (!choice) return;
          me = await api.setApiKey(choice);
        }
        void vscode.window.showInformationMessage(`EdgeSOC: connected as ${me.email} (${me.role}).`);
        if (currentScanId) await refreshScan(currentScanId).catch(() => undefined);
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.openDashboard",
      guard(async () => {
        const url = vscode.workspace.getConfiguration("edgesoc").get<string>("dashboardUrl", "");
        if (!url) throw new Error("Set edgesoc.dashboardUrl to your EdgeSOC dashboard address first.");
        await vscode.env.openExternal(vscode.Uri.parse(`${url.replace(/\/$/, "")}/#/keys`));
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.signOut",
      guard(async () => {
        await api.signOut();
        void vscode.window.showInformationMessage("EdgeSOC: API key removed from this machine.");
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.scanWorkspace",
      guard(async () => {
        const r = root();
        if (!r) throw new Error("Open a folder first.");
        if (!(await api.isSignedIn())) {
          await vscode.commands.executeCommand("edgesoc.setApiKey");
          if (!(await api.isSignedIn())) return;
        }

        const enabled = vscode.workspace.getConfiguration("edgesoc").get<Scanner[]>("scanners", []);
        await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Notification, title: "EdgeSOC", cancellable: false },
          async (progress) => {
            progress.report({ message: `running ${enabled.join(", ")} locally…` });
            const outcome = await runScanners(r.fsPath, enabled);
            for (const s of outcome.skipped) log.warn(`${s.scanner} skipped: ${s.reason}`);
            if (outcome.skipped.length) {
              void vscode.window.showWarningMessage(
                `EdgeSOC skipped: ${outcome.skipped.map((s) => `${s.scanner} (${s.reason})`).join(", ")}. See the EdgeSOC output.`,
              );
            }
            if (!outcome.findings.length) {
              findings.set([]);
              diagnostics.clear();
              void vscode.window.showInformationMessage("EdgeSOC: no findings.");
              return;
            }

            progress.report({ message: `sending ${outcome.findings.length} redacted findings to the agents…` });
            const repo = vscode.workspace.workspaceFolders?.[0]?.name ?? "workspace";
            const { scanId } = await api.createScan(repo, outcome.findings);
            currentScanId = scanId;
            await context.workspaceState.update("edgesoc.lastScanId", scanId);
            log.info(`scan ${scanId} created with ${outcome.findings.length} findings`);

            progress.report({ message: "agents are analysing…" });
            const deadline = Date.now() + POLL_LIMIT_MS;
            let status = await refreshScan(scanId);
            while (status !== "done" && status !== "failed" && Date.now() < deadline) {
              await new Promise((res) => setTimeout(res, POLL_MS));
              status = await refreshScan(scanId);
            }
            void vscode.window.showInformationMessage(
              status === "done"
                ? `EdgeSOC: ${findings.all.length} findings analysed. Review proposed fixes in the EdgeSOC view.`
                : `EdgeSOC: analysis is ${status}; results will appear as they finish.`,
            );
          },
        );
      }),
    ),

    vscode.commands.registerCommand("edgesoc.openFinding", async (f: FindingRow) => {
      const r = root();
      if (!r) return;
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.joinPath(r, f.file_path));
      const line = Math.min(f.start_line, doc.lineCount) - 1;
      await vscode.window.showTextDocument(doc, { selection: new vscode.Range(line, 0, line, 0) });
    }),

    vscode.commands.registerCommand(
      "edgesoc.reviewFix",
      guard(async (item: FindingItem) => {
        const r = root();
        if (r) await showFixDiff(r, item.finding, fixDocs);
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.approveFix",
      guard(async (item: FindingItem) => {
        const r = root();
        if (!r) return;
        const f = item.finding;
        const ok = await vscode.window.showWarningMessage(
          `Apply EdgeSOC's fix to ${f.file_path}:${f.start_line}?`,
          { modal: true, detail: f.explanation ?? undefined },
          "Apply fix",
        );
        if (ok !== "Apply fix") return;
        if (!(await applyFix(r, f))) return;
        await api.decideFinding(f.id, "approve");
        if (currentScanId) await refreshScan(currentScanId);
        void vscode.window.showInformationMessage("EdgeSOC: fix applied and approval recorded. Save and run your tests.");
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.rejectFix",
      guard(async (item: FindingItem) => {
        const reason = await vscode.window.showInputBox({
          title: "Reject finding",
          prompt: "Why? (false positive, accepted risk, wrong fix…) — recorded in the audit log",
        });
        if (reason === undefined) return;
        await api.decideFinding(item.finding.id, "reject", reason);
        if (currentScanId) await refreshScan(currentScanId);
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.refreshIncidents",
      guard(async () => {
        const { incidents: rows } = await api.listIncidents();
        incidents.set(rows);
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.approvePlaybook",
      guard(async (item: IncidentItem) => {
        const ok = await vscode.window.showWarningMessage(
          `Approve the response playbook for "${item.incident.title}"?`,
          { modal: true, detail: item.incident.summary },
          "Approve",
        );
        if (ok !== "Approve") return;
        const res = await api.decideIncident(item.incident.id, "approve");
        void vscode.window.showInformationMessage(`EdgeSOC: playbook approved. ${res.note ?? ""}`);
        await vscode.commands.executeCommand("edgesoc.refreshIncidents");
      }),
    ),

    vscode.commands.registerCommand(
      "edgesoc.rejectPlaybook",
      guard(async (item: IncidentItem) => {
        const reason = await vscode.window.showInputBox({ title: "Reject playbook", prompt: "Reason (audit log)" });
        if (reason === undefined) return;
        await api.decideIncident(item.incident.id, "reject", reason);
        await vscode.commands.executeCommand("edgesoc.refreshIncidents");
      }),
    ),
  );

  if (currentScanId) void refreshScan(currentScanId).catch(() => undefined);
}

export function deactivate() {}
