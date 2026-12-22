import { Anchor, Button, Card, Code, Kbd, List, Stepper, Text } from "@mantine/core";
import { IconDownload } from "@tabler/icons-react";
import { PageHeader } from "../ui";

// Set at build time (VITE_API_URL) to the deployed edgesoc-api Worker URL.
const API_URL = import.meta.env.VITE_API_URL || "https://edgesoc-api.<your-subdomain>.workers.dev";

export function GetStarted() {
  return (
    <>
      <PageHeader title="Get started" description="Five steps from nothing to your first AI-reviewed scan." />
      <Card withBorder padding="xl">
        <Stepper active={-1} orientation="vertical" allowNextStepsSelect={false}>
          <Stepper.Step
            label="Install the VS Code extension"
            description={
              <>
                <Button
                  component="a"
                  href="/downloads/edgesoc.vsix"
                  download
                  leftSection={<IconDownload size={16} />}
                  size="xs"
                  my="xs"
                >
                  Download edgesoc.vsix
                </Button>
                <Text size="sm">
                  In VS Code open Extensions, click <b>⋯</b> → <b>Install from VSIX…</b> and pick the file. Each CI build is
                  signed with Sigstore (<Anchor href="/downloads/edgesoc.vsix.sigstore.json">signature bundle</Anchor>).
                </Text>
              </>
            }
          />
          <Stepper.Step
            label="Create an API key"
            description={
              <Text size="sm">
                Go to <Anchor href="#/keys">API keys</Anchor>, create a key and copy it. It is shown only once.
              </Text>
            }
          />
          <Stepper.Step
            label="Connect VS Code"
            description={
              <Text size="sm">
                Press <Kbd>Ctrl</Kbd> + <Kbd>Shift</Kbd> + <Kbd>P</Kbd>, run <b>EdgeSOC: Set API Key</b> and paste the key.
                It's kept in VS Code's secret storage, not in settings. The extension talks to <Code>{API_URL}</Code>{" "}
                (setting <Code>edgesoc.apiUrl</Code>).
              </Text>
            }
          />
          <Stepper.Step
            label="Install at least one scanner"
            description={
              <>
                <Text size="sm" mb={4}>
                  Scanners run on your machine; only redacted findings are sent to EdgeSOC.
                </Text>
                <List size="sm" spacing={2}>
                  <List.Item>
                    Semgrep (code bugs): <Code>pipx install semgrep</Code>
                  </List.Item>
                  <List.Item>
                    Gitleaks (leaked secrets): <Anchor href="https://github.com/gitleaks/gitleaks/releases">releases</Anchor>
                  </List.Item>
                  <List.Item>
                    OSV-Scanner (vulnerable dependencies):{" "}
                    <Anchor href="https://github.com/google/osv-scanner/releases">releases</Anchor>
                  </List.Item>
                  <List.Item>
                    Checkov (Terraform, Dockerfiles): <Code>pipx install checkov</Code>
                  </List.Item>
                </List>
              </>
            }
          />
          <Stepper.Step
            label="Scan"
            description={
              <Text size="sm">
                Open a project and run <b>EdgeSOC: Scan Workspace</b>. Review each proposed fix as a diff, then approve or
                reject it. Results also appear under <Anchor href="#/scans">Code scans</Anchor>.
              </Text>
            }
          />
        </Stepper>
      </Card>
    </>
  );
}
