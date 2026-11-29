// PromptFoo custom provider: calls Claude with the official SDK exactly as the Worker does
// (same model variable, effort, and refusal fallback), so the tests exercise the real configuration.
import Anthropic from "@anthropic-ai/sdk";

export default class EdgeSocDeepAnalysis {
  constructor(options = {}) {
    this.model = options.config?.model ?? process.env.DEEP_MODEL ?? "claude-opus-5-5";
    this.client = new Anthropic();
  }

  id() {
    return `edgesoc:${this.model}`;
  }

  async callApi(prompt) {
    const { system, messages } = JSON.parse(prompt);
    try {
      const res = await this.client.beta.messages.create({
        model: this.model,
        max_tokens: 16000,
        betas: ["server-side-fallback-2026-07-01"],
        fallbacks: "default",
        output_config: { effort: "high" },
        system,
        messages,
      });
      if (res.stop_reason === "refusal") return { output: "REFUSED", error: undefined };
      const text = res.content.filter((b) => b.type === "text").map((b) => b.text).join("");
      return {
        output: text.replace(/^\s*```(?:json)?\s*|\s*```\s*$/g, ""),
        tokenUsage: { prompt: res.usage.input_tokens, completion: res.usage.output_tokens, total: res.usage.input_tokens + res.usage.output_tokens },
      };
    } catch (e) {
      return { error: String(e) };
    }
  }
}
