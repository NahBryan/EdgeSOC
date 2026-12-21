export interface PromptFinding {
  scanner: string;
  ruleId: string;
  reportedSeverity: string;
  filePath: string;
  startLine: number;
  endLine: number;
  message: string;
  code: string;
}

export function buildFindingPrompt(finding: PromptFinding, references?: string[]): string;
