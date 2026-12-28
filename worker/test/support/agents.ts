/** Minimal stand-in for the Agents SDK: records scheduled work so tests can run it step by step. */
export class Agent<E = unknown, S = unknown> {
  initialState!: S;
  scheduled: { delay: number; method: string; payload: unknown }[] = [];
  private current?: S;

  constructor(public env: E) {}

  get state(): S {
    return this.current ?? this.initialState;
  }
  setState(s: S): void {
    this.current = s;
  }
  async schedule(delay: number, method: string, payload: unknown): Promise<void> {
    this.scheduled.push({ delay, method, payload });
  }
}

export async function getAgentByName(ns: { get(name: string): unknown }, name: string): Promise<unknown> {
  return ns.get(name);
}
