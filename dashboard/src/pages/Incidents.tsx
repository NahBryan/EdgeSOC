import { Alert, Badge, Button, Card, Code, Group, List, Modal, Stack, Text, Textarea, Title } from "@mantine/core";
import { IconCheck, IconRefresh, IconX } from "@tabler/icons-react";
import { useState } from "react";
import { api, type Incident } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, SeverityBadge, useLoad, when } from "../ui";

function actions(i: Incident): { action: string; target: string }[] {
  try {
    return JSON.parse(i.playbook ?? "[]");
  } catch {
    return [];
  }
}

type Pending = { incident: Incident; decision: "approve" | "reject" };

export function Incidents() {
  const [data, error, reload] = useLoad(() => api.incidents());
  const [message, setMessage] = useState<string>();
  const [actionError, setActionError] = useState<Error>();
  const [pending, setPending] = useState<Pending>();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  function open(incident: Incident, decision: Pending["decision"]) {
    setReason("");
    setPending({ incident, decision });
  }

  async function submit() {
    if (!pending) return;
    setBusy(true);
    setActionError(undefined);
    try {
      const { incident, decision } = pending;
      const res = await api.decideIncident(incident.id, decision, decision === "reject" ? reason.trim() : undefined);
      setMessage(`Playbook ${decision === "approve" ? "approved" : "rejected"}. ${res.note ?? ""}`);
      setPending(undefined);
      reload();
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Incidents"
        description="Agents propose response actions; nothing runs until an analyst approves it. Every decision is written to the audit log."
      >
        <Button variant="default" leftSection={<IconRefresh size={16} />} onClick={reload}>
          Refresh
        </Button>
      </PageHeader>
      {message && (
        <Alert color="green" variant="light" withCloseButton onClose={() => setMessage(undefined)}>
          {message}
        </Alert>
      )}
      {actionError && <ErrorNote error={actionError} />}
      {error ? (
        <ErrorNote error={error} />
      ) : !data ? (
        <Loading />
      ) : data.incidents.length === 0 ? (
        <Empty title="No open incidents" />
      ) : (
        <Stack gap="sm">
          {data.incidents.map((i) => (
            <Card key={i.id} withBorder padding="lg">
              <Group gap="xs" mb="xs" wrap="wrap">
                <SeverityBadge severity={i.severity} />
                <Badge variant="outline" color="gray">
                  risk {i.risk_score}
                </Badge>
                <Badge variant="outline" color="gray">
                  {i.source}
                </Badge>
                <Text size="xs" c="dimmed">
                  {when(i.created_at)}
                </Text>
              </Group>
              <Title order={4}>{i.title}</Title>
              <Text size="sm" mt={4}>
                {i.summary}
              </Text>
              <Text size="sm" fw={600} mt="md" mb={4}>
                Proposed response
              </Text>
              <List size="sm" spacing={4}>
                {actions(i).map((a, n) => (
                  <List.Item key={n}>
                    <Code>{a.action}</Code> → {a.target}
                  </List.Item>
                ))}
              </List>
              <Group mt="md">
                <Button leftSection={<IconCheck size={16} />} onClick={() => open(i, "approve")}>
                  Approve
                </Button>
                <Button variant="default" leftSection={<IconX size={16} />} onClick={() => open(i, "reject")}>
                  Reject
                </Button>
              </Group>
            </Card>
          ))}
        </Stack>
      )}

      <Modal
        opened={!!pending}
        onClose={() => setPending(undefined)}
        centered
        title={pending?.decision === "approve" ? "Approve this response playbook?" : "Reject this response playbook?"}
      >
        <Text size="sm" mb="sm">
          {pending?.incident.title}
        </Text>
        {pending?.decision === "reject" && (
          <Textarea
            label="Reason"
            description="Saved in the audit log."
            value={reason}
            onChange={(e) => setReason(e.currentTarget.value)}
            autosize
            minRows={2}
            data-autofocus
          />
        )}
        <Group justify="flex-end" mt="lg">
          <Button variant="default" onClick={() => setPending(undefined)}>
            Cancel
          </Button>
          <Button
            color={pending?.decision === "reject" ? "red" : undefined}
            loading={busy}
            onClick={submit}
          >
            {pending?.decision === "approve" ? "Approve" : "Reject"}
          </Button>
        </Group>
      </Modal>
    </>
  );
}
