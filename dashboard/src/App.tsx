import { AppShell, Avatar, Badge, Burger, Button, Center, Group, NavLink, Stack, Text, Title } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import {
  IconAlertOctagon,
  IconBook2,
  IconGauge,
  IconKey,
  IconListCheck,
  IconLogout,
  IconScan,
  IconShieldLock,
  IconUsers,
} from "@tabler/icons-react";
import { useEffect, useState, type ComponentType } from "react";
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

const NAV: { path: string; label: string; icon: ComponentType<{ size?: number; stroke?: number }>; roles?: Me["role"][] }[] = [
  { path: "overview", label: "Overview", icon: IconGauge },
  { path: "keys", label: "API keys", icon: IconKey },
  { path: "scans", label: "Code scans", icon: IconScan },
  { path: "incidents", label: "Incidents", icon: IconAlertOctagon, roles: ["analyst", "admin"] },
  { path: "audit", label: "Audit log", icon: IconListCheck, roles: ["analyst", "admin"] },
  { path: "users", label: "Users", icon: IconUsers, roles: ["admin"] },
  { path: "get-started", label: "Get started", icon: IconBook2 },
];

export function App() {
  const [me, setMe] = useState<Me>();
  const [error, setError] = useState<Error>();
  const [page, param] = useRoute();
  const [opened, { toggle, close }] = useDisclosure();

  useEffect(() => {
    api.me().then(setMe, setError);
  }, []);
  useEffect(close, [page, close]);

  if (error || !me) {
    return (
      <Center mih="100vh" p="md">
        {error ? <ErrorNote error={error} /> : <Loading />}
      </Center>
    );
  }

  const nav = NAV.filter((n) => !n.roles || n.roles.includes(me.role));
  const allowed = nav.some((n) => n.path === page);

  return (
    <AppShell header={{ height: 56 }} navbar={{ width: 248, breakpoint: "sm", collapsed: { mobile: !opened } }} padding="lg">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="xs">
            <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" aria-label="Toggle navigation" />
            <IconShieldLock size={24} color="var(--mantine-color-orange-6)" />
            <Title order={4}>EdgeSOC</Title>
          </Group>
          <Badge variant="light" color="gray" visibleFrom="xs">
            {me.role}
          </Badge>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="sm">
        <AppShell.Section grow>
          {nav.map((n) => (
            <NavLink
              key={n.path}
              href={`#/${n.path}`}
              label={n.label}
              leftSection={<n.icon size={18} stroke={1.6} />}
              active={page === n.path}
              aria-current={page === n.path ? "page" : undefined}
              variant="light"
              mb={2}
            />
          ))}
        </AppShell.Section>
        <AppShell.Section pt="sm" style={{ borderTop: "1px solid var(--mantine-color-default-border)" }}>
          <Stack gap="xs">
            <Group gap="sm" wrap="nowrap">
              <Avatar color="orange" radius="xl" size="sm">
                {me.email[0]?.toUpperCase()}
              </Avatar>
              <Text size="sm" truncate title={me.email}>
                {me.email}
              </Text>
            </Group>
            <Button
              component="a"
              href={SIGN_OUT_URL}
              variant="subtle"
              color="gray"
              size="xs"
              leftSection={<IconLogout size={14} />}
              justify="flex-start"
            >
              Sign out
            </Button>
          </Stack>
        </AppShell.Section>
      </AppShell.Navbar>

      <AppShell.Main>
        <Stack maw={1200} mx="auto" gap="md">
          {!allowed && <ErrorNote error={new Error("Page not found.")} />}
          {page === "overview" && <Overview me={me} />}
          {page === "keys" && <Keys />}
          {page === "scans" && (param ? <ScanDetail id={param} /> : <Scans />)}
          {page === "incidents" && allowed && <Incidents />}
          {page === "audit" && allowed && <Audit me={me} />}
          {page === "users" && allowed && <Users me={me} />}
          {page === "get-started" && <GetStarted />}
        </Stack>
      </AppShell.Main>
    </AppShell>
  );
}
