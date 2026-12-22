import { Alert, Badge, Button, Card, Code, Group, Modal, Select, Table, Text, TextInput, Title } from "@mantine/core";
import { IconKey, IconPlus, IconTrash } from "@tabler/icons-react";
import { useState, type FormEvent } from "react";
import { api, type ApiKey, type NewKey } from "../api";
import { CopyField, Empty, ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

const EXPIRY = [
  { value: "30", label: "in 30 days" },
  { value: "90", label: "in 90 days" },
  { value: "365", label: "in 1 year" },
  { value: "never", label: "never" },
];

export function Keys() {
  const [data, error, reload] = useLoad(() => api.keys());
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState<string | null>("90");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<Error>();
  const [created, setCreated] = useState<NewKey>();
  const [revoking, setRevoking] = useState<ApiKey>();

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setActionError(undefined);
    try {
      const days = !expiry || expiry === "never" ? null : Number(expiry);
      setCreated(await api.createKey(name.trim(), days));
      setName("");
      reload();
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setBusy(false);
    }
  }

  async function confirmRevoke() {
    if (!revoking) return;
    setActionError(undefined);
    try {
      await api.revokeKey(revoking.id);
      reload();
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setRevoking(undefined);
    }
  }

  return (
    <>
      <PageHeader
        title="API keys"
        description="API keys let the EdgeSOC VS Code extension and your scripts call EdgeSOC as you. Treat them like passwords."
      />

      {created && (
        <Alert color="green" variant="light" title="Copy your new key now" icon={<IconKey size={18} />} aria-live="polite">
          <Text size="sm" mb="sm">
            This is the only time it is shown. If you lose it, revoke it and create another.
          </Text>
          <CopyField value={created.key} />
          <Group justify="space-between" mt="sm">
            <Text size="sm" c="dimmed">
              In VS Code run <b>EdgeSOC: Set API Key</b> and paste it.
            </Text>
            <Button variant="subtle" size="xs" onClick={() => setCreated(undefined)}>
              I've saved it
            </Button>
          </Group>
        </Alert>
      )}

      <Card withBorder>
        <Title order={4} mb="sm">
          Create a key
        </Title>
        <form onSubmit={create}>
          <Group align="flex-end" wrap="wrap">
            <TextInput
              label="Name"
              placeholder="e.g. Work laptop – VS Code"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              maxLength={60}
              required
              miw={260}
              style={{ flex: 1 }}
            />
            <Select label="Expires" data={EXPIRY} value={expiry} onChange={setExpiry} allowDeselect={false} w={160} />
            <Button type="submit" loading={busy} disabled={!name.trim()} leftSection={<IconPlus size={16} />}>
              Create key
            </Button>
          </Group>
        </form>
        {actionError && (
          <div style={{ marginTop: 12 }}>
            <ErrorNote error={actionError} />
          </div>
        )}
      </Card>

      <Card withBorder>
        <Title order={4} mb="sm">
          Your keys
        </Title>
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : data.keys.length === 0 ? (
          <Empty title="No keys yet">Create one above to connect VS Code.</Empty>
        ) : (
          <Table.ScrollContainer minWidth={640}>
            <Table highlightOnHover verticalSpacing="sm">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Key</Table.Th>
                  <Table.Th>Created</Table.Th>
                  <Table.Th>Last used</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th aria-label="Actions" />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.keys.map((k) => (
                  <Table.Tr key={k.id} opacity={k.revoked_at ? 0.55 : 1}>
                    <Table.Td>{k.name}</Table.Td>
                    <Table.Td>
                      <Code>{k.prefix}…</Code>
                    </Table.Td>
                    <Table.Td>{when(k.created_at)}</Table.Td>
                    <Table.Td>{k.last_used_at ? when(k.last_used_at) : <Text c="dimmed" size="sm">never</Text>}</Table.Td>
                    <Table.Td>
                      {k.revoked_at ? (
                        <Badge color="red" variant="light">
                          revoked
                        </Badge>
                      ) : k.expires_at ? (
                        when(k.expires_at)
                      ) : (
                        "never"
                      )}
                    </Table.Td>
                    <Table.Td ta="right">
                      {!k.revoked_at && (
                        <Button
                          color="red"
                          variant="subtle"
                          size="xs"
                          leftSection={<IconTrash size={14} />}
                          onClick={() => setRevoking(k)}
                        >
                          Revoke
                        </Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={!!revoking} onClose={() => setRevoking(undefined)} title={`Revoke “${revoking?.name ?? ""}”?`} centered>
        <Text size="sm">Anything using this key (VS Code, scripts) stops working immediately. This can't be undone.</Text>
        <Group justify="flex-end" mt="lg">
          <Button variant="default" onClick={() => setRevoking(undefined)}>
            Cancel
          </Button>
          <Button color="red" onClick={confirmRevoke}>
            Revoke key
          </Button>
        </Group>
      </Modal>
    </>
  );
}
