import { api, type Me } from "../api";
import { ErrorNote, Loading, PageHeader, StatusBadge, useLoad, when } from "../ui";

export function Overview({ me }: { me: Me }) {
  const canSeeIncidents = me.role !== "developer";
  const [usage, usageError] = useLoad(() => api.usage());
  const [scans, scansError] = useLoad(() => api.scans());
  const [incidents] = useLoad(() => (canSeeIncidents ? api.incidents() : Promise.resolve({ incidents: [] })));
  const [keys] = useLoad(() => api.keys());

  const activeKeys = keys?.keys.filter((k) => !k.revoked_at).length;
  const pct = usage && usage.deepCap ? Math.min(100, Math.round((usage.deep / usage.deepCap) * 100)) : 0;

  return (
    <>
      <PageHeader title="Overview" />

      {activeKeys === 0 && (
        <div className="note">
          You have no API key yet. <a href="#/keys">Create one</a> to connect the VS Code extension.
        </div>
      )}

      <div className="stats">
        <div className="stat">
          <div className="stat-label">Deep AI analyses today</div>
          {usageError ? (
            <ErrorNote error={usageError} />
          ) : !usage ? (
            <Loading />
          ) : (
            <>
              <div className="stat-value">
                {usage.deep} <span className="muted">/ {usage.deepCap}</span>
              </div>
              <div className="meter" role="meter" aria-valuenow={usage.deep} aria-valuemin={0} aria-valuemax={usage.deepCap}>
                <div className="meter-fill" ref={(el) => el?.style.setProperty("width", `${pct}%`)} />
              </div>
              <div className="muted small">
                {usage.triage} triaged with {usage.models.triage}; deep analysis uses {usage.models.deep}. When the cap is
                reached, findings get a rule-based summary.
              </div>
            </>
          )}
        </div>
        <div className="stat">
          <div className="stat-label">Code scans (latest 50)</div>
          <div className="stat-value">{scans ? scans.scans.length : "…"}</div>
          <div className="muted small">
            {scans ? `${scans.scans.reduce((n, s) => n + (s.serious ?? 0), 0)} high or critical findings` : ""}
          </div>
        </div>
        {canSeeIncidents && (
          <div className="stat">
            <div className="stat-label">Open incidents</div>
            <div className="stat-value">{incidents ? incidents.incidents.length : "…"}</div>
            <div className="muted small">
              <a href="#/incidents">Review response playbooks</a>
            </div>
          </div>
        )}
        <div className="stat">
          <div className="stat-label">Active API keys</div>
          <div className="stat-value">{activeKeys ?? "…"}</div>
          <div className="muted small">
            <a href="#/keys">Manage keys</a>
          </div>
        </div>
      </div>

      <section className="card">
        <h2>Recent scans</h2>
        {scansError ? (
          <ErrorNote error={scansError} />
        ) : !scans ? (
          <Loading />
        ) : scans.scans.length === 0 ? (
          <p className="muted">
            No scans yet. Run <strong>EdgeSOC: Scan Workspace</strong> in VS Code. <a href="#/get-started">How to set it up</a>
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>Status</th>
                <th>Findings</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {scans.scans.slice(0, 5).map((s) => (
                <tr key={s.id}>
                  <td>
                    <a href={`#/scans/${s.id}`}>{s.repo}</a>
                  </td>
                  <td>
                    <StatusBadge status={s.status} />
                  </td>
                  <td>{s.findings}</td>
                  <td>{when(s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
