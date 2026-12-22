import { Accordion, Anchor, Badge, Button, Card, Code, Group, Stack, Text } from "@mantine/core";
import { IconArrowLeft, IconRefresh } from "@tabler/icons-react";
import { api } from "../api";
import { Empty, ErrorNote, Loading, PageHeader, SeverityBadge, StatusBadge, useLoad, when } from "../ui";

export function ScanDetail({ id }: { id: string }) {
  const [data, error, reload] = useLoad(() => api.scan(id), [id]);

  return (
    <>
      <Anchor href="#/scans" size="sm">
        <Group gap={4}>
          <IconArrowLeft size={14} /> All scans
        </Group>
      </Anchor>
      {error ? (
        <ErrorNote error={error} />
      ) : !data ? (
        <Loading />
      ) : (
        <>
          <PageHeader
            title={data.scan.repo}
            description={`Scanned ${when(data.scan.created_at)} by ${data.scan.created_by} · ${data.findings.length} findings`}
          >
            <StatusBadge status={data.scan.status} />
            <Button variant="default" leftSection={<IconRefresh size={16} />} onClick={reload}>
              Refresh
            </Button>
          </PageHeader>
          {data.findings.length === 0 && <Empty title="No findings">The scanners found nothing to report.</Empty>}
          <Stack gap="sm">
            {data.findings.map((f) => (
              <Card key={f.id} withBorder>
                <Group gap="xs" mb="xs" wrap="wrap">
                  <SeverityBadge severity={f.severity} />
                  <Code>
                    {f.file_path}:{f.start_line}
                  </Code>
                  {f.cwe && f.cwe !== "none" && (
                    <Badge variant="outline" color="gray">
                      {f.cwe}
                    </Badge>
                  )}
                  <StatusBadge status={f.status} />
                </Group>
                <Text size="sm">{f.explanation ?? f.scanner_message}</Text>
                {f.fixed_snippet && (
                  <Accordion variant="contained" mt="sm">
                    <Accordion.Item value="fix">
                      <Accordion.Control>Proposed fix</Accordion.Control>
                      <Accordion.Panel>
                        <Code block>{f.fixed_snippet}</Code>
                      </Accordion.Panel>
                    </Accordion.Item>
                  </Accordion>
                )}
                <Text size="xs" c="dimmed" mt="sm">
                  {f.agent ?? f.scanner} · rule {f.rule_id} · analysed by {f.analysed_by ?? "pending"}
                  {f.decided_by && ` · ${f.status} by ${f.decided_by}`}
                  {f.decision_reason && ` — “${f.decision_reason}”`}
                </Text>
              </Card>
            ))}
          </Stack>
        </>
      )}
    </>
  );
}
