import { Alert, Anchor, Card, Group, Progress, SimpleGrid, Table, Text, ThemeIcon, Title } from "@mantine/core";
import { IconAlertOctagon, IconBrain, IconKey, IconScan } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { api, type Me } from "../api";
import { ErrorNote, Loading, PageHeader, StatusBadge, useLoad, when } from "../ui";

function StatCard({ label, icon, value, children }: { label: string; icon: ReactNode; value: ReactNode; children?: ReactNode }) {
  return (
    <Card withBorder padding="lg">
      <Group justify="space-between" align="flex-start" mb="xs">
        <Text size="sm" c="dimmed" fw={500}>
          {label}
        </Text>
        <ThemeIcon variant="light" size="lg" radius="md">
          {icon}
        </ThemeIcon>
      </Group>
      <Text fz={30} fw={700} lh={1.1}>
        {value}
      </Text>
      {children && (
        <Text size="sm" c="dimmed" mt={6} component="div">
          {children}
        </Text>
      )}
    </Card>
  );
}

export function Overview({ me }: { me: Me }) {
  const canSeeIncidents = me.role !== "developer";
  const [usage, usageError] = useLoad(() => api.usage());
  const [scans, scansError] = useLoad(() => api.scans());
  const [incidents] = useLoad(() => (canSeeIncidents ? api.incidents() : Promise.resolve({ incidents: [] })));
  const [keys] = useLoad(() => api.keys());

  const activeKeys = keys?.keys.filter((k) => !k.revoked_at).length;
  const pct = usage && usage.deepCap ? Math.min(100, Math.round((usage.deep / usage.deepCap) * 100)) : 0;
  const serious = scans?.scans.reduce((n, s) => n + (s.serious ?? 0), 0) ?? 0;

  return (
    <>
      <PageHeader title="Overview" description={`Signed in as ${me.email}.`} />

      {activeKeys === 0 && (
        <Alert variant="light" icon={<IconKey size={18} />}>
          You have no API key yet. <Anchor href="#/keys">Create one</Anchor> to connect the VS Code extension.
        </Alert>
      )}

      <SimpleGrid cols={{ base: 1, xs: 2, lg: canSeeIncidents ? 4 : 3 }}>
        <StatCard
          label="Deep AI analyses today"
          icon={<IconBrain size={20} />}
          value={usageError ? "–" : usage ? `${usage.deep} / ${usage.deepCap}` : "…"}
        >
          {usageError ? (
            <ErrorNote error={usageError} />
          ) : usage ? (
            <>
              <Progress value={pct} size="sm" my={6} aria-label="Deep analyses used today" />
              {usage.triage} triaged with {usage.models.triage}; deep analysis uses {usage.models.deep}.
            </>
          ) : null}
        </StatCard>
        <StatCard label="Code scans (latest 50)" icon={<IconScan size={20} />} value={scans ? scans.scans.length : "…"}>
          {scans ? `${serious} high or critical findings` : null}
        </StatCard>
        {canSeeIncidents && (
          <StatCard
            label="Open incidents"
            icon={<IconAlertOctagon size={20} />}
            value={incidents ? incidents.incidents.length : "…"}
          >
            <Anchor href="#/incidents" size="sm">
              Review response playbooks
            </Anchor>
          </StatCard>
        )}
        <StatCard label="Active API keys" icon={<IconKey size={20} />} value={activeKeys ?? "…"}>
          <Anchor href="#/keys" size="sm">
            Manage keys
          </Anchor>
        </StatCard>
      </SimpleGrid>

      <Card withBorder>
        <Title order={4} mb="sm">
          Recent scans
        </Title>
        {scansError ? (
          <ErrorNote error={scansError} />
        ) : !scans ? (
          <Loading />
        ) : scans.scans.length === 0 ? (
          <Text c="dimmed" size="sm">
            No scans yet. Run <b>EdgeSOC: Scan Workspace</b> in VS Code. <Anchor href="#/get-started">How to set it up</Anchor>
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={520}>
            <Table highlightOnHover verticalSpacing="sm">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Repository</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th ta="right">Findings</Table.Th>
                  <Table.Th>When</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {scans.scans.slice(0, 5).map((s) => (
                  <Table.Tr key={s.id}>
                    <Table.Td>
                      <Anchor href={`#/scans/${s.id}`}>{s.repo}</Anchor>
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge status={s.status} />
                    </Table.Td>
                    <Table.Td ta="right">{s.findings}</Table.Td>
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
