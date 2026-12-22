import { useState } from "react";
import { api, type Me, type Role } from "../api";
import { ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

const ROLES: { value: Role; label: string }[] = [
  { value: "developer", label: "Developer — scans own code" },
  { value: "analyst", label: "Analyst — incidents, all scans, audit log" },
  { value: "admin", label: "Admin — everything, including users" },
];

export function Users({ me }: { me: Me }) {
  const [data, error, reload] = useLoad(() => api.users());
  const [actionError, setActionError] = useState<Error>();
  const [seeding, setSeeding] = useState(false);
  const [seeded, setSeeded] = useState<number>();

  async function seed() {
    setActionError(undefined);
    setSeeding(true);
    try {
      const res = await api.seedKnowledge();
      setSeeded(res.entries);
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setSeeding(false);
    }
  }

  async function change(email: string, role: Role) {
    setActionError(undefined);
    try {
      await api.setRole(email, role);
      reload();
    } catch (err) {
      setActionError(err as Error);
    }
  }

  return (
    <>
      <PageHeader title="Users" />
      <p className="lede">
        People appear here after their first sign-in through Cloudflare Access. Who may sign in at all is set in your
        Access application's policy.
      </p>
      {actionError && <ErrorNote error={actionError} />}
      <section className="card">
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : (
          <table>
            <thead>
              <tr>
                <th>Email</th>
                <th>Role</th>
                <th className="num">Active keys</th>
                <th>Last sign-in</th>
                <th>Joined</th>
              </tr>
            </thead>
            <tbody>
              {data.users.map((u) => (
                <tr key={u.email}>
                  <td>{u.email}</td>
                  <td>
                    {u.email === me.email ? (
                      <span>{u.role} (you)</span>
                    ) : (
                      <select
                        aria-label={`Role for ${u.email}`}
                        value={u.role}
                        onChange={(e) => change(u.email, e.target.value as Role)}
                      >
                        {ROLES.map((r) => (
                          <option key={r.value} value={r.value}>
                            {r.label}
                          </option>
                        ))}
                      </select>
                    )}
                  </td>
                  <td className="num">{u.active_keys}</td>
                  <td>{when(u.last_login_at)}</td>
                  <td>{when(u.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="card">
        <h2>Knowledge base</h2>
        <p>
          The agents look up CWE, OWASP and MITRE ATT&amp;CK references in Vectorize. Load the starter entries once
          after deploying; running it again just refreshes them.
        </p>
        <button type="button" onClick={seed} disabled={seeding}>
          {seeding ? "Seeding…" : "Seed knowledge base"}
        </button>
        {seeded !== undefined && <p role="status">Loaded {seeded} reference entries into Vectorize.</p>}
      </section>
    </>
  );
}
