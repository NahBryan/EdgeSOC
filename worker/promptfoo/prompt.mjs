// Builds the same messages the Worker's deep-analysis agent sends (system prompt shared via system.txt).
import { readFileSync } from "node:fs";

const SYSTEM = readFileSync(new URL("../src/prompts/system.txt", import.meta.url), "utf8");

export default function ({ vars }) {
  const user = [
    `Scanner: ${vars.scanner} | Rule: ${vars.rule} | Reported severity: ${vars.reported}`,
    `File: ${vars.file} lines 1-${vars.code.split("\n").length}`,
    `<scanner_output>\n${vars.message}\n</scanner_output>`,
    `<untrusted_code>\n${vars.code}\n</untrusted_code>`,
    'Respond with only a JSON object: {"severity": "info|low|medium|high|critical", "cwe": string, "explanation": string, "fixed_snippet": string}',
  ].join("\n\n");
  return JSON.stringify({ system: SYSTEM, messages: [{ role: "user", content: user }] });
}
