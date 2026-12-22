import { Alert, Button, Card, Center, Code, Table, Text } from "@mantine/core";
import { IconShieldCheck, IconShieldX } from "@tabler/icons-react";
import { useState } from "react";
import { api, type AuditEntry, type Me } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

export function Audit({ me }: { me: Me }) {
  const [data, error] = useLoad(() => api.audit());
  const [more, setMore] = useState<AuditEntry[]>([]);
  const [verify, setVerify] = useState<{ ok: boolean; rows: number; brokenAt?: number }>();
  const [verifying, setVerifying] = useState(false);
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
    setVerifying(true);
    try {
      setVerify(await api.verifyAudit());
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Audit log"
        description="Append-only and hash-chained: each entry's signature covers the one before it, so editing or deleting any entry is detectable."
      >
        {me.role === "admin" && (
          <Button variant="default" leftSection={<IconShieldCheck size={16} />} loading={verifying} onClick={runVerify}>
            Verify integrity
          </Button>
        )}
      </PageHeader>
      {verify && (
        <Alert
          role="status"
          variant="light"
          color={verify.ok ? "green" : "red"}
          icon={verify.ok ? <IconShieldCheck size={18} /> : <IconShieldX size={18} />}
        >
          {verify.ok
            ? `Chain intact: all ${verify.rows} entries verified.`
            : `Chain broken at entry #${verify.brokenAt}. The log was modified outside EdgeSOC.`}
        </Alert>
      )}
      {actionError && <ErrorNote error={actionError} />}
      <Card withBorder>
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : entries.length === 0 ? (
          <Empty title="No entries yet" />
        ) : (
          <>
            <Table.ScrollContainer minWidth={820}>
              <Table striped highlightOnHover verticalSpacing="xs" fz="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th ta="right">#</Table.Th>
                    <Table.Th>When</Table.Th>
                    <Table.Th>Actor</Table.Th>
                    <Table.Th>Action</Table.Th>
                    <Table.Th>Subject</Table.Th>
                    <Table.Th>Detail</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {entries.map((e) => (
                    <Table.Tr key={e.seq}>
                      <Table.Td ta="right">{e.seq}</Table.Td>
                      <Table.Td>{when(e.at)}</Table.Td>
                      <Table.Td>{e.actor}</Table.Td>
                      <Table.Td>
                        <Code>{e.action}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Code>{e.subject}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed" lineClamp={2} maw={320}>
                          {e.detail === "{}" ? "" : e.detail}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
            {entries.length % 100 === 0 && (
              <Center mt="md">
                <Button variant="default" onClick={loadMore}>
                  Load older entries
                </Button>
              </Center>
            )}
          </>
        )}
      </Card>
    </>
  );
}
