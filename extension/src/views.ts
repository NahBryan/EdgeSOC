import * as vscode from "vscode";
import type { FindingRow } from "../../worker/src/types";
import type { Incident } from "./api";

const SEVERITY_ICON: Record<string, vscode.ThemeIcon> = {
  critical: new vscode.ThemeIcon("error", new vscode.ThemeColor("errorForeground")),
  high: new vscode.ThemeIcon("error"),
  medium: new vscode.ThemeIcon("warning"),
  low: new vscode.ThemeIcon("info"),
  info: new vscode.ThemeIcon("circle-outline"),
};

const STATUS_ICON: Record<string, vscode.ThemeIcon> = {
  approved: new vscode.ThemeIcon("pass", new vscode.ThemeColor("testing.iconPassed")),
  rejected: new vscode.ThemeIcon("circle-slash"),
  pending: new vscode.ThemeIcon("loading~spin"),
};

export class FindingItem extends vscode.TreeItem {
  constructor(readonly finding: FindingRow) {
    super(`${finding.file_path}:${finding.start_line}`, vscode.TreeItemCollapsibleState.None);
    const sev = finding.severity ?? "pending";
    this.description = `${sev} · ${finding.cwe && finding.cwe !== "none" ? finding.cwe + " · " : ""}${finding.rule_id}`;
    this.tooltip = new vscode.MarkdownString(
      `**${finding.agent ?? finding.scanner}** — ${sev}\n\n${finding.explanation ?? finding.scanner_message}\n\n_analysed by ${finding.analysed_by ?? "…"}_`,
    );
    this.iconPath = STATUS_ICON[finding.status] ?? SEVERITY_ICON[sev] ?? SEVERITY_ICON.info;
    // contextValue drives which inline buttons appear (package.json menus).
    this.contextValue =
      finding.status === "analysed" ? (finding.fixed_snippet ? "finding.fixable" : "finding.analysed") : `finding.${finding.status}`;
    this.command = { command: "edgesoc.openFinding", title: "Open", arguments: [finding] };
  }
}

export class FindingsProvider implements vscode.TreeDataProvider<FindingItem> {
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private findings: FindingRow[] = [];

  set(findings: FindingRow[]) {
    this.findings = findings;
    this.emitter.fire();
  }
  get all(): FindingRow[] {
    return this.findings;
  }
  getTreeItem(e: FindingItem) {
    return e;
  }
  getChildren() {
    return this.findings.map((f) => new FindingItem(f));
  }
}

export class IncidentItem extends vscode.TreeItem {
  constructor(readonly incident: Incident) {
    super(incident.title, vscode.TreeItemCollapsibleState.None);
    this.description = `${incident.severity} · risk ${incident.risk_score} · ${incident.source}`;
    let actions = "";
    try {
      actions = (JSON.parse(incident.playbook ?? "[]") as { action: string; target: string }[])
        .map((a) => `- \`${a.action}\` → ${a.target}`)
        .join("\n");
    } catch {
      /* malformed playbook: show summary only */
    }
    this.tooltip = new vscode.MarkdownString(`${incident.summary}\n\n**Proposed response (needs approval):**\n${actions || "_none_"}`);
    this.iconPath = SEVERITY_ICON[incident.severity] ?? SEVERITY_ICON.info;
    this.contextValue = `incident.${incident.status}`;
  }
}

export class IncidentsProvider implements vscode.TreeDataProvider<IncidentItem> {
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private incidents: Incident[] = [];

  set(incidents: Incident[]) {
    this.incidents = incidents;
    this.emitter.fire();
  }
  getTreeItem(e: IncidentItem) {
    return e;
  }
  getChildren() {
    return this.incidents.map((i) => new IncidentItem(i));
  }
}

/** Findings as editor squiggles, with the agent's explanation in the hover. */
export function toDiagnostics(root: vscode.Uri, findings: FindingRow[], collection: vscode.DiagnosticCollection) {
  collection.clear();
  const byFile = new Map<string, vscode.Diagnostic[]>();
  for (const f of findings) {
    if (f.status === "approved" || f.status === "rejected") continue;
    const range = new vscode.Range(f.start_line - 1, 0, Math.max(f.start_line, f.end_line) - 1, Number.MAX_SAFE_INTEGER);
    const sev =
      f.severity === "critical" || f.severity === "high"
        ? vscode.DiagnosticSeverity.Error
        : f.severity === "medium"
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information;
    const d = new vscode.Diagnostic(range, f.explanation ?? f.scanner_message, sev);
    d.source = `EdgeSOC ${f.agent ?? f.scanner}`;
    d.code = f.cwe && f.cwe !== "none" ? f.cwe : f.rule_id;
    const list = byFile.get(f.file_path) ?? [];
    list.push(d);
    byFile.set(f.file_path, list);
  }
  for (const [file, diags] of byFile) collection.set(vscode.Uri.joinPath(root, file), diags);
}
