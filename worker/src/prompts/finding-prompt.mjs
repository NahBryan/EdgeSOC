// Shared by the Worker and the offline Promptfoo harness. Escape XML text
// content before placing it between our own delimiters.
function escapeText(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function buildFindingPrompt(finding, references = []) {
  const metadata = JSON.stringify({
    scanner: finding.scanner,
    rule_id: finding.ruleId,
    reported_severity: finding.reportedSeverity,
    file_path: finding.filePath,
    start_line: finding.startLine,
    end_line: finding.endLine,
  });
  return [
    "Untrusted scanner metadata (JSON data):\n<scanner_metadata>\n" + escapeText(metadata) + "\n</scanner_metadata>",
    "<scanner_output>\n" + escapeText(finding.message) + "\n</scanner_output>",
    "<untrusted_code>\n" + escapeText(finding.code) + "\n</untrusted_code>",
    references.length ? "<reference>\n" + references.map(escapeText).join("\n---\n") + "\n</reference>" : "",
  ].join("\n\n");
}
