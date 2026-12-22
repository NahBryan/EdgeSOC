import { Anchor, Button, Card, Table } from "@mantine/core";
import { IconRefresh } from "@tabler/icons-react";
import { api } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, StatusBadge, useLoad, when } from "../ui";

export function Scans() {
  const [data, error, reload] = useLoad(() => api.scans());
  return (
    <>
      <PageHeader
        title="Code scans"
        description="Scans sent from the VS Code extension. Fixes are approved or rejected in VS Code, where the code is."
      >
        <Button variant="default" leftSection={<IconRefresh size={16} />} onClick={reload}>
          Refresh
        </Button>
      </PageHeader>
      <Card withBorder>
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : data.scans.length === 0 ? (
          <Empty title="No scans yet">Run EdgeSOC: Scan Workspace in VS Code.</Empty>
        ) : (
          <Table.ScrollContainer minWidth={760}>
            <Table highlightOnHover verticalSpacing="sm">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Repository</Table.Th>
                  <Table.Th>By</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th ta="right">Findings</Table.Th>
                  <Table.Th ta="right">High/critical</Table.Th>
                  <Table.Th ta="right">Fixes approved</Table.Th>
                  <Table.Th>When</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.scans.map((s) => (
                  <Table.Tr key={s.id}>
                    <Table.Td>
                      <Anchor href={`#/scans/${s.id}`}>{s.repo}</Anchor>
                    </Table.Td>
                    <Table.Td>{s.created_by}</Table.Td>
                    <Table.Td>
                      <StatusBadge status={s.status} />
                    </Table.Td>
                    <Table.Td ta="right">{s.findings}</Table.Td>
                    <Table.Td ta="right">{s.serious ?? 0}</Table.Td>
                    <Table.Td ta="right">{s.approved ?? 0}</Table.Td>
                    <Table.Td>{when(s.created_at)}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>
    </>
  );
}
