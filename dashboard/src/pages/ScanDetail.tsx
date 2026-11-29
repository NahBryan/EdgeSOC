import { api } from "../api";
import { ErrorNote, Loading, PageHeader, SeverityBadge, StatusBadge, useLoad, when } from "../ui";

export function ScanDetail({ id }: { id: string }) {
  const [data, error, reload] = useLoad(() => api.scan(id), [id]);

  return (
    <>
      <p>
        <a href="#/scans">← All scans</a>
      </p>
      {error ? (
        <ErrorNote error={error} />
      ) : !data ? (
        <Loading />
      ) : (
        <>
          <PageHeader title={data.scan.repo}>
            <StatusBadge status={data.scan.status} />
            <button className="btn" onClick={reload}>
              Refresh
            </button>
          </PageHeader>
          <p className="muted">
            Scanned {when(data.scan.created_at)} by {data.scan.created_by} · {data.findings.length} findings
          </p>
          {data.findings.map((f) => (
            <article key={f.id} className="card finding">
              <header className="finding-head">
                <SeverityBadge severity={f.severity} />
                <code className="finding-loc">
                  {f.file_path}:{f.start_line}
                </code>
                {f.cwe && f.cwe !== "none" && <span className="badge">{f.cwe}</span>}
                <StatusBadge status={f.status} />
              </header>
              <p>{f.explanation ?? f.scanner_message}</p>
              {f.fixed_snippet && (
                <details>
                  <summary>Proposed fix</summary>
                  <pre>
                    <code>{f.fixed_snippet}</code>
                  </pre>
                </details>
              )}
              <p className="muted small">
                {f.agent ?? f.scanner} · rule {f.rule_id} · analysed by {f.analysed_by ?? "pending"}
                {f.decided_by && ` · ${f.status} by ${f.decided_by}`}
                {f.decision_reason && ` — “${f.decision_reason}”`}
              </p>
            </article>
          ))}
        </>
      )}
    </>
  );
}
