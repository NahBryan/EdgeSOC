import { useState } from "react";
import { api, type Incident } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, SeverityBadge, useLoad, when } from "../ui";

function actions(i: Incident): { action: string; target: string }[] {
  try {
    return JSON.parse(i.playbook ?? "[]");
  } catch {
    return [];
  }
}

export function Incidents() {
  const [data, error, reload] = useLoad(() => api.incidents());
  const [message, setMessage] = useState<string>();
  const [actionError, setActionError] = useState<Error>();

  async function decide(i: Incident, decision: "approve" | "reject") {
    let reason: string | undefined;
    if (decision === "approve") {
      if (!confirm(`Approve the response playbook for “${i.title}”?`)) return;
    } else {
      const r = prompt("Why are you rejecting this playbook? (saved in the audit log)");
      if (r === null) return;
      reason = r;
    }
    setActionError(undefined);
    try {
      const res = await api.decideIncident(i.id, decision, reason);
      setMessage(`Playbook ${decision === "approve" ? "approved" : "rejected"}. ${res.note ?? ""}`);
      reload();
    } catch (err) {
      setActionError(err as Error);
    }
  }

  return (
    <>
      <PageHeader title="Incidents">
        <button className="btn" onClick={reload}>
          Refresh
        </button>
      </PageHeader>
      <p className="lede">
        Agents propose response actions; nothing runs until an analyst approves it. Every decision is written to the
        audit log.
      </p>
      {message && <div className="note">{message}</div>}
      {actionError && <ErrorNote error={actionError} />}
      {error ? (
        <ErrorNote error={error} />
      ) : !data ? (
        <Loading />
      ) : data.incidents.length === 0 ? (
        <Empty>No open incidents.</Empty>
      ) : (
        data.incidents.map((i) => (
          <article key={i.id} className="card">
            <header className="finding-head">
              <SeverityBadge severity={i.severity} />
              <span className="badge">risk {i.risk_score}</span>
              <span className="badge">{i.source}</span>
              <span className="muted small">{when(i.created_at)}</span>
            </header>
            <h2>{i.title}</h2>
            <p>{i.summary}</p>
            <h3>Proposed response</h3>
            <ul className="playbook">
              {actions(i).map((a, n) => (
                <li key={n}>
                  <code>{a.action}</code> → {a.target}
                </li>
              ))}
            </ul>
            <div className="button-row">
              <button className="btn btn-primary" onClick={() => decide(i, "approve")}>
                Approve
              </button>
              <button className="btn" onClick={() => decide(i, "reject")}>
                Reject
              </button>
            </div>
          </article>
        ))
      )}
    </>
  );
}
