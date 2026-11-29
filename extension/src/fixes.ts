import * as vscode from "vscode";
import { redact } from "../../worker/src/redact";
import type { FindingRow } from "../../worker/src/types";

export const FIX_SCHEME = "edgesoc-fix";

/** Read-only virtual documents holding "file with the proposed fix applied", for the diff editor. */
export class ProposedFixProvider implements vscode.TextDocumentContentProvider {
  private readonly docs = new Map<string, string>();
  set(uri: vscode.Uri, content: string) {
    this.docs.set(uri.toString(), content);
  }
  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.docs.get(uri.toString()) ?? "";
  }
}

function lineRange(doc: vscode.TextDocument, f: FindingRow): vscode.Range {
  const last = Math.min(f.end_line, doc.lineCount) - 1;
  return new vscode.Range(f.start_line - 1, 0, last, doc.lineAt(last).text.length);
}

/**
 * Safety checks before a fix may be applied:
 * - the code at those lines must still match what the agents analysed (no drift since the scan);
 * - the fix must not contain redaction markers (the model never saw the real secret).
 */
export function checkApplicable(doc: vscode.TextDocument, f: FindingRow): string | undefined {
  if (!f.fixed_snippet) return "This finding has no proposed code change.";
  if (f.fixed_snippet.includes("[REDACTED]"))
    return "The fix touches a redacted secret, so it can't be applied automatically. Edit it by hand and rotate the secret.";
  if (f.end_line > doc.lineCount) return "The file is shorter than when it was scanned. Re-scan first.";
  const current = redact(doc.getText(lineRange(doc, f)).replace(/\r\n/g, "\n"));
  if (current !== f.snippet.replace(/\r\n/g, "\n")) return "The code changed since the scan. Re-scan before applying this fix.";
  return undefined;
}

export async function showFixDiff(root: vscode.Uri, f: FindingRow, provider: ProposedFixProvider): Promise<void> {
  const fileUri = vscode.Uri.joinPath(root, f.file_path);
  const doc = await vscode.workspace.openTextDocument(fileUri);
  const problem = checkApplicable(doc, f);
  if (problem) {
    void vscode.window.showWarningMessage(problem);
    return;
  }
  const range = lineRange(doc, f);
  const proposed =
    doc.getText(new vscode.Range(new vscode.Position(0, 0), range.start)) +
    f.fixed_snippet +
    doc.getText(new vscode.Range(range.end, doc.lineAt(doc.lineCount - 1).range.end));
  const proposedUri = vscode.Uri.from({ scheme: FIX_SCHEME, path: `/${f.file_path}`, query: f.id });
  provider.set(proposedUri, proposed);
  await vscode.commands.executeCommand(
    "vscode.diff",
    fileUri,
    proposedUri,
    `${f.file_path} ↔ EdgeSOC proposed fix (${f.cwe ?? f.rule_id})`,
  );
}

/** Applies the fix as one undoable edit. Returns false if the user's code no longer matches. */
export async function applyFix(root: vscode.Uri, f: FindingRow): Promise<boolean> {
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.joinPath(root, f.file_path));
  const problem = checkApplicable(doc, f);
  if (problem) {
    void vscode.window.showWarningMessage(problem);
    return false;
  }
  const edit = new vscode.WorkspaceEdit();
  edit.replace(doc.uri, lineRange(doc, f), f.fixed_snippet ?? "");
  return vscode.workspace.applyEdit(edit);
}
