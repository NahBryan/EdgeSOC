import { PageHeader } from "../ui";

// Set at build time (VITE_API_URL) to the deployed edgesoc-api Worker URL.
const API_URL = import.meta.env.VITE_API_URL || "https://edgesoc-api.<your-subdomain>.workers.dev";

export function GetStarted() {
  return (
    <>
      <PageHeader title="Get started" />
      <ol className="steps">
        <li>
          <h2>Install the VS Code extension</h2>
          <p>
            <a className="btn btn-primary" href="/downloads/edgesoc.vsix" download>
              Download edgesoc.vsix
            </a>
          </p>
          <p>
            In VS Code open the Extensions view, click <strong>⋯</strong> → <strong>Install from VSIX…</strong> and pick
            the file. Each build is signed with Sigstore; the signature bundle is at{" "}
            <a href="/downloads/edgesoc.vsix.sigstore.json">edgesoc.vsix.sigstore.json</a>.
          </p>
        </li>
        <li>
          <h2>Create an API key</h2>
          <p>
            Go to <a href="#/keys">API keys</a>, create a key and copy it. It is shown only once.
          </p>
        </li>
        <li>
          <h2>Connect VS Code</h2>
          <p>
            Run <strong>EdgeSOC: Set API Key</strong> from the Command Palette (Ctrl+Shift+P) and paste the key. It is
            stored in your operating system's keychain, not in settings.
          </p>
          <p>
            If your organization runs its own EdgeSOC, set <code>edgesoc.apiUrl</code> to its API address, for example{" "}
            <code>{API_URL}</code>.
          </p>
        </li>
        <li>
          <h2>Install at least one scanner</h2>
          <p>Scanners run on your machine; only redacted findings are sent to EdgeSOC.</p>
          <ul>
            <li>
              Semgrep (code bugs): <code>pip install semgrep</code>
            </li>
            <li>
              Gitleaks (leaked secrets): <a href="https://github.com/gitleaks/gitleaks/releases">releases page</a>
            </li>
            <li>
              OSV-Scanner (vulnerable dependencies):{" "}
              <a href="https://github.com/google/osv-scanner/releases">releases page</a>
            </li>
            <li>
              Checkov (Terraform, Dockerfiles): <code>pip install checkov</code>
            </li>
          </ul>
        </li>
        <li>
          <h2>Scan</h2>
          <p>
            Open a project and run <strong>EdgeSOC: Scan Workspace</strong>. Review each proposed fix as a diff, then
            approve or reject it. Results also appear under <a href="#/scans">Code scans</a>.
          </p>
        </li>
      </ol>
    </>
  );
}
