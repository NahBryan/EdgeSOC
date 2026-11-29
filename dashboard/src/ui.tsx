import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type Severity } from "./api";

/** Load data on mount; returns [data, error, reload]. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<Error | undefined>();
  const run = useCallback(() => {
    setError(undefined);
    load().then(setData, setError);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(run, [run]);
  return [data, error, run] as const;
}

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  const s = severity ?? "pending";
  return <span className={`badge sev-${s}`}>{s}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge status-${status}`}>{status}</span>;
}

export function ErrorNote({ error }: { error: Error }) {
  if (error instanceof ApiError && error.status === 401) {
    return (
      <div className="note note-error" role="alert">
        Your session has expired. <a href="/">Sign in again</a>.
      </div>
    );
  }
  const forbidden = error instanceof ApiError && error.status === 403;
  return (
    <div className="note note-error" role="alert">
      {forbidden ? "You don't have access to this. Ask an admin to change your role." : error.message}
    </div>
  );
}

export function Loading() {
  return <p className="muted">Loading…</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-header">
      <h1>{title}</h1>
      {children && <div className="page-actions">{children}</div>}
    </header>
  );
}

/** D1 stores UTC timestamps without a zone ("2026-11-29 10:00:00"). */
export function when(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts.includes("T") ? ts : ts.replace(" ", "T") + "Z");
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
