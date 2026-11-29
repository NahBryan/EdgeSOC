import { api } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, StatusBadge, useLoad, when } from "../ui";

export function Scans() {
  const [data, error, reload] = useLoad(() => api.scans());
  return (
    <>
      <PageHeader title="Code scans">
        <button className="btn" onClick={reload}>
          Refresh
        </button>
      </PageHeader>
      <p className="lede">
        Scans sent from the VS Code extension. Fixes are approved or rejected in VS Code, where the code is.
      </p>
      <section className="card">
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : data.scans.length === 0 ? (
          <Empty>No scans yet.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>By</th>
                <th>Status</th>
                <th className="num">Findings</th>
                <th className="num">High/critical</th>
                <th className="num">Fixes approved</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {data.scans.map((s) => (
                <tr key={s.id}>
                  <td>
                    <a href={`#/scans/${s.id}`}>{s.repo}</a>
                  </td>
                  <td>{s.created_by}</td>
                  <td>
                    <StatusBadge status={s.status} />
                  </td>
                  <td className="num">{s.findings}</td>
                  <td className="num">{s.serious ?? 0}</td>
                  <td className="num">{s.approved ?? 0}</td>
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
