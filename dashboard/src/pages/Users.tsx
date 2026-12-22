import { Alert, Button, Card, Select, Table, Text, Title } from "@mantine/core";
import { IconBooks, IconDatabaseImport } from "@tabler/icons-react";
import { useState } from "react";
import { api, type Me, type Role } from "../api";
import { ErrorNote, Loading, PageHeader, useLoad, when } from "../ui";

const ROLES: { value: Role; label: string }[] = [
  { value: "developer", label: "Developer — scans own code" },
  { value: "analyst", label: "Analyst — incidents, all scans, audit log" },
  { value: "admin", label: "Admin — everything, including users" },
];

export function Users({ me }: { me: Me }) {
  const [data, error, reload] = useLoad(() => api.users());
  const [actionError, setActionError] = useState<Error>();
  const [seeding, setSeeding] = useState(false);
  const [seeded, setSeeded] = useState<number>();

  async function change(email: string, role: Role) {
    setActionError(undefined);
    try {
      await api.setRole(email, role);
      reload();
    } catch (err) {
      setActionError(err as Error);
    }
  }

  async function seed() {
    setActionError(undefined);
    setSeeding(true);
    try {
      setSeeded((await api.seedKnowledge()).entries);
    } catch (err) {
      setActionError(err as Error);
    } finally {
      setSeeding(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Users"
        description="People appear here after their first sign-in through Cloudflare Access. Who may sign in at all is set in your Access application's policy."
      />
      {actionError && <ErrorNote error={actionError} />}
      <Card withBorder>
        {error ? (
          <ErrorNote error={error} />
        ) : !data ? (
          <Loading />
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table highlightOnHover verticalSpacing="sm">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Email</Table.Th>
                  <Table.Th>Role</Table.Th>
                  <Table.Th ta="right">Active keys</Table.Th>
                  <Table.Th>Last sign-in</Table.Th>
                  <Table.Th>Joined</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.users.map((u) => (
                  <Table.Tr key={u.email}>
                    <Table.Td>{u.email}</Table.Td>
                    <Table.Td>
                      {u.email === me.email ? (
                        <Text size="sm">{u.role} (you)</Text>
                      ) : (
                        <Select
                          aria-label={`Role for ${u.email}`}
                          data={ROLES}
                          value={u.role}
                          onChange={(v) => v && change(u.email, v as Role)}
                          allowDeselect={false}
                          size="xs"
                          w={290}
                        />
                      )}
                    </Table.Td>
                    <Table.Td ta="right">{u.active_keys}</Table.Td>
                    <Table.Td>{when(u.last_login_at)}</Table.Td>
                    <Table.Td>{when(u.created_at)}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Card withBorder>
        <Title order={4} mb={4}>
          Knowledge base
        </Title>
        <Text size="sm" c="dimmed" mb="md" maw={760}>
          The agents look up CWE, OWASP and MITRE ATT&amp;CK references in Vectorize. Load the starter entries once after
          deploying; running it again just refreshes them.
        </Text>
        <Button leftSection={<IconDatabaseImport size={16} />} loading={seeding} onClick={seed}>
          Seed knowledge base
        </Button>
        {seeded !== undefined && (
          <Alert role="status" color="green" variant="light" icon={<IconBooks size={18} />} mt="md">
            Loaded {seeded} reference entries into Vectorize.
          </Alert>
        )}
      </Card>
    </>
  );
}
