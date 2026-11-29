import { useState, type FormEvent } from "react";
import { api, type NewKey } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

export function Keys() {
  const [data, error, reload] = useLoad(() => api.keys());
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState("90");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<Error>();
  const [created, setCreated] = useState<NewKey>();
  const [copied, setCopied] = useState(false);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setActionError(undefined);
    try {
      const k = await api.createKey(name.trim(), expiry === "never" ? null : Number(expiry));
      setCreated(k);
      setCopied(false);
      setName("");
      reload();
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: string, keyName: string) {
    if (!confirm(`Revoke “${keyName}”? Anything using it (VS Code, scripts) stops working immediately.`)) return;
    setActionError(undefined);
    try {
      await api.revokeKey(id);
      reload();
    } catch (err) {
      setActionError(err as Error);
    }
  }

  async function copy() {
    if (!created) return;
    await navigator.clipboard.writeText(created.key);
    setCopied(true);
  }

  return (
    <>
      <PageHeader title="API keys" />
      <p className="lede">
        API keys let the EdgeSOC VS Code extension and your scripts call EdgeSOC as you. Treat them like passwords.
      </p>

      {created && (
        <section className="card card-highlight" aria-live="polite">
          <h2>Copy your new key now</h2>
          <p>This is the only time it is shown. If you lose it, revoke it and create another.</p>
          <div className="key-reveal">
            <code>{created.key}</code>
            <button className="btn btn-primary" onClick={copy}>
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <p className="muted small">
            In VS Code run <strong>EdgeSOC: Set API Key</strong> and paste it.
          </p>
          <button className="btn btn-link" onClick={() => setCreated(undefined)}>
            I've saved it
          </button>
        </section>
      )}

      <section className="card">
        <h2>Create a key</h2>
        <form className="form-row" onSubmit={create}>
          <label>
            Name
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Work laptop – VS Code"
              maxLength={60}
              required
            />
          </label>
          <label>
            Expires
            <select value={expiry} onChange={(e) => setExpiry(e.target.value)}>
              <option value="30">in 30 days</option>
              <option value="90">in 90 days</option>
              <option value="365">in 1 year</option>
              <option value="never">never</option>
            </select>
          </label>
          <button className="btn btn-primary" disabled={busy || !name.trim()}>
            {busy ? "Creating…" : "Create key"}
          </button>
        </form>
        {actionError && <ErrorNote error={actionError} />}
      </section>

      <section className="card">
        <h2>Your keys</h2>
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : data.keys.length === 0 ? (
          <Empty>No keys yet. Create one above to connect VS Code.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Key</th>
                <th>Created</th>
                <th>Last used</th>
                <th>Expires</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {data.keys.map((k) => (
                <tr key={k.id} className={k.revoked_at ? "row-dim" : undefined}>
                  <td>{k.name}</td>
                  <td>
                    <code>{k.prefix}…</code>
                  </td>
                  <td>{when(k.created_at)}</td>
                  <td>{k.last_used_at ? when(k.last_used_at) : <span className="muted">never</span>}</td>
                  <td>{k.revoked_at ? <span className="badge status-rejected">revoked</span> : k.expires_at ? when(k.expires_at) : "never"}</td>
                  <td className="actions">
                    {!k.revoked_at && (
                      <button className="btn btn-danger" onClick={() => revoke(k.id, k.name)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
