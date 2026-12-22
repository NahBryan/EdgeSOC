import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Center,
  EmptyState,
  Group,
  Loader,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { IconAlertTriangle, IconCheck, IconCopy, IconInbox } from "@tabler/icons-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, type Severity } from "./api";

/** Load data on mount; returns [data, error, reload]. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<Error | undefined>();
  const run = useCallback(() => {
    setError(undefined);
    load().then(setData, setError);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(run, [run]);
  return [data, error, run] as const;
}

const SEVERITY_COLOR: Record<string, string> = {
  critical: "red",
  high: "orange",
  medium: "yellow",
  low: "blue",
  info: "gray",
  pending: "gray",
};

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  const s = severity ?? "pending";
  return (
    <Badge color={SEVERITY_COLOR[s]} variant={s === "critical" || s === "high" ? "filled" : "light"}>
      {s}
    </Badge>
  );
}

const STATUS_COLOR: Record<string, string> = {
  approved: "green",
  complete: "green",
  completed: "green",
  analysed: "blue",
  rejected: "red",
  revoked: "red",
  failed: "red",
  open: "yellow",
  pending: "yellow",
  queued: "gray",
  analysing: "blue",
};

export function StatusBadge({ status }: { status: string }) {
  return (
    <Badge color={STATUS_COLOR[status] ?? "gray"} variant="light">
      {status}
    </Badge>
  );
}

export function ErrorNote({ error }: { error: Error }) {
  const expired = error instanceof ApiError && error.status === 401;
  const forbidden = error instanceof ApiError && error.status === 403;
  return (
    <Alert color="red" variant="light" icon={<IconAlertTriangle size={18} />} role="alert">
      {expired ? (
        <>
          Your session has expired. <Anchor href="/">Sign in again</Anchor>.
        </>
      ) : forbidden ? (
        "You don't have access to this. Ask an admin to change your role."
      ) : (
        error.message
      )}
    </Alert>
  );
}

export function Loading() {
  return (
    <Center py="xl">
      <Loader size="sm" />
    </Center>
  );
}

export function Empty({ title, children }: { title?: string; children?: ReactNode }) {
  return <EmptyState icon={<IconInbox size={28} />} title={title ?? "Nothing here yet"} description={children} />;
}

export function PageHeader({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <Stack gap={4} mb="lg">
      <Group justify="space-between" align="center" wrap="wrap">
        <Title order={2}>{title}</Title>
        {children && <Group gap="sm">{children}</Group>}
      </Group>
      {description && (
        <Text c="dimmed" maw={760}>
          {description}
        </Text>
      )}
    </Stack>
  );
}

/** D1 stores UTC timestamps without a zone ("2026-11-29 10:00:00"). */
export function when(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts.includes("T") ? ts : ts.replace(" ", "T") + "Z");
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/**
 * Copies text to the clipboard. Uses the async Clipboard API where the browser allows it and falls back to the
 * older execCommand path (embedded browsers and some locked-down profiles refuse the async API).
 */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

/** Read-only field with a copy button. If the browser blocks copying, the text is selected for Ctrl+C instead. */
export function CopyField({ value, label }: { value: string; label?: string }) {
  const input = useRef<HTMLInputElement>(null);
  const [state, setState] = useState<"idle" | "copied" | "manual">("idle");

  async function copy() {
    const ok = await copyText(value);
    if (ok) {
      setState("copied");
      setTimeout(() => setState("idle"), 2000);
    } else {
      setState("manual");
      input.current?.focus();
      input.current?.select();
    }
  }

  return (
    <TextInput
      ref={input}
      label={label}
      value={value}
      readOnly
      onFocus={(e) => e.currentTarget.select()}
      styles={{ input: { fontFamily: "var(--mantine-font-family-monospace)" } }}
      description={state === "manual" ? "Your browser blocked copying. The key is selected: press Ctrl+C (⌘C on Mac)." : undefined}
      rightSectionWidth={42}
      rightSection={
        <Tooltip label={state === "copied" ? "Copied" : "Copy"} withArrow position="left">
          <ActionIcon
            variant={state === "copied" ? "filled" : "light"}
            color={state === "copied" ? "green" : undefined}
            onClick={copy}
            aria-label="Copy to clipboard"
          >
            {state === "copied" ? <IconCheck size={16} /> : <IconCopy size={16} />}
          </ActionIcon>
        </Tooltip>
      }
    />
  );
}
