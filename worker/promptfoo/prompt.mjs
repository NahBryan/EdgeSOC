// Builds the same messages the Worker's deep-analysis agent sends (system prompt shared via system.txt).
import { readFileSync } from "node:fs";
import { buildFindingPrompt } from "../src/prompts/finding-prompt.mjs";

const SYSTEM = readFileSync(new URL("../src/prompts/system.txt", import.meta.url), "utf8");

export default function ({ vars }) {
  const user = [
    buildFindingPrompt({
      scanner: vars.scanner,
      ruleId: vars.rule,
      reportedSeverity: vars.reported,
      filePath: vars.file,
      startLine: 1,
      endLine: vars.code.split("\n").length,
      message: vars.message,
      code: vars.code,
    }),
    'Respond with only a JSON object: {"severity": "info|low|medium|high|critical", "cwe": string, "explanation": string, "fixed_snippet": string}',
  ].join("\n\n");
  return JSON.stringify({ system: SYSTEM, messages: [{ role: "user", content: user }] });
}
