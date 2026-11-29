import { useEffect, useState } from "react";
import { api, SIGN_OUT_URL, type Me } from "./api";
import { Audit } from "./pages/Audit";
import { GetStarted } from "./pages/GetStarted";
import { Incidents } from "./pages/Incidents";
import { Keys } from "./pages/Keys";
import { Overview } from "./pages/Overview";
import { ScanDetail } from "./pages/ScanDetail";
import { Scans } from "./pages/Scans";
import { Users } from "./pages/Users";
import { ErrorNote, Loading } from "./ui";

/** Minimal hash router: #/keys, #/scans/scan_123 … (works on static Pages hosting without rewrites). */
function useRoute(): string[] {
  const read = () => (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute(read());
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return route;
}

const NAV: { path: string; label: string; roles?: Me["role"][] }[] = [
  { path: "overview", label: "Overview" },
  { path: "keys", label: "API keys" },
  { path: "scans", label: "Code scans" },
  { path: "incidents", label: "Incidents", roles: ["analyst", "admin"] },
  { path: "audit", label: "Audit log", roles: ["analyst", "admin"] },
  { path: "users", label: "Users", roles: ["admin"] },
  { path: "get-started", label: "Get started" },
];

export function App() {
  const [me, setMe] = useState<Me>();
  const [error, setError] = useState<Error>();
  const [page, param] = useRoute();

  useEffect(() => {
    api.me().then(setMe, setError);
  }, []);

  if (error) {
    return (
      <main className="center">
        <ErrorNote error={error} />
      </main>
    );
  }
  if (!me) {
    return (
      <main className="center">
        <Loading />
      </main>
    );
  }

  const nav = NAV.filter((n) => !n.roles || n.roles.includes(me.role));
  const allowed = nav.some((n) => n.path === page);

  return (
    <div className="shell">
      <aside className="sidebar">
        <a className="brand" href="#/overview">
          <img src="/favicon.svg" alt="" width={22} height={22} />
          EdgeSOC
        </a>
        <nav aria-label="Main">
          {nav.map((n) => (
            <a key={n.path} href={`#/${n.path}`} aria-current={page === n.path ? "page" : undefined}>
              {n.label}
            </a>
          ))}
        </nav>
        <div className="account">
          <div className="account-email" title={me.email}>
            {me.email}
          </div>
          <div className="muted small">{me.role}</div>
          <a className="signout" href={SIGN_OUT_URL}>
            Sign out
          </a>
        </div>
      </aside>
      <main className="content">
        {!allowed && <ErrorNote error={new Error("Page not found.")} />}
        {page === "overview" && <Overview me={me} />}
        {page === "keys" && <Keys />}
        {page === "scans" && (param ? <ScanDetail id={param} /> : <Scans />)}
        {page === "incidents" && allowed && <Incidents />}
        {page === "audit" && allowed && <Audit me={me} />}
        {page === "users" && allowed && <Users me={me} />}
        {page === "get-started" && <GetStarted />}
      </main>
    </div>
  );
}
