import { useState } from "react";
import { api, type AuditEntry, type Me } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

export function Audit({ me }: { me: Me }) {
  const [data, error] = useLoad(() => api.audit());
  const [more, setMore] = useState<AuditEntry[]>([]);
  const [verify, setVerify] = useState<{ ok: boolean; rows: number; brokenAt?: number }>();
  const [actionError, setActionError] = useState<Error>();

  const entries = [...(data?.entries ?? []), ...more];

  async function loadMore() {
    const last = entries[entries.length - 1];
    if (!last) return;
    try {
      const next = await api.audit(last.seq);
      setMore((m) => [...m, ...next.entries]);
    } catch (err) {
      setActionError(err as Error);
    }
  }

  async function runVerify() {
    setActionError(undefined);
    try {
      setVerify(await api.verifyAudit());
    } catch (err) {
      setActionError(err as Error);
    }
  }

  return (
    <>
      <PageHeader title="Audit log">
        {me.role === "admin" && (
          <button className="btn" onClick={runVerify}>
            Verify integrity
          </button>
        )}
      </PageHeader>
      <p className="lede">
        Append-only and hash-chained: each entry's signature covers the one before it, so editing or deleting any entry
        is detectable.
      </p>
      {verify && (
        <div className={`note ${verify.ok ? "note-ok" : "note-error"}`} role="status">
          {verify.ok
            ? `Chain intact: all ${verify.rows} entries verified.`
            : `Chain broken at entry #${verify.brokenAt}. The log was modified outside EdgeSOC.`}
        </div>
      )}
      {actionError && <ErrorNote error={actionError} />}
      <section className="card">
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : entries.length === 0 ? (
          <Empty>No entries yet.</Empty>
        ) : (
          <>
            <table>
              <thead>
                <tr>
                  <th className="num">#</th>
                  <th>When</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Subject</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.seq}>
                    <td className="num">{e.seq}</td>
                    <td>{when(e.at)}</td>
                    <td>{e.actor}</td>
                    <td>
                      <code>{e.action}</code>
                    </td>
                    <td>
                      <code>{e.subject}</code>
                    </td>
                    <td className="detail">{e.detail === "{}" ? "" : e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {entries.length % 100 === 0 && (
              <button className="btn" onClick={loadMore}>
                Load older entries
              </button>
            )}
          </>
        )}
      </section>
    </>
  );
}
