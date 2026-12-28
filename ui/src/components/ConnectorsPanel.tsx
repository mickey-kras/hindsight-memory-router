import { useCallback, useEffect, useState } from "react";
import { PlugZap, Undo2 } from "lucide-react";
import {
  ApiError,
  hasScope,
  listConnectors,
  revokeAllConnectors,
  revokeConnector,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import { HardwareKeyError } from "../lib/hardwareKey";
import { formatTime } from "../lib/format";
import type { ConnectorFamily } from "../lib/types";
import { Banner } from "./Banner";
import { Button, Section } from "./ui";

function describe(err: unknown, fallback: string): string {
  return err instanceof ApiError || err instanceof HardwareKeyError
    ? `${err.code}: ${err.message}`
    : fallback;
}

function at(ms: number): string {
  return formatTime(new Date(ms).toISOString());
}

interface PanelProps {
  readonly session: AdminSession;
  readonly onUnauthorized: () => void;
  readonly onChanged?: () => void;
}

// The connections that claude.ai, ChatGPT, and other MCP clients hold through the public
// edge. Revoke one, or revoke all (the kill switch). With the edge off, the panel is absent.
export function ConnectorsPanel({ session, onUnauthorized, onChanged }: PanelProps) {
  const [entries, setEntries] = useState<ConnectorFamily[] | null>(null);
  const [edgeOff, setEdgeOff] = useState(false);
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canChange = hasScope(session, "review");

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describe(err, fallback));
    },
    [session, onUnauthorized],
  );

  const load = useCallback(async () => {
    try {
      setEntries((await listConnectors(session)).items);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setEdgeOff(true);
      else fail(err, "could not list the connections");
    }
  }, [session, fail]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  const act = async (run: () => Promise<string>, fallback: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setNotice(await run());
      onChanged?.();
      await load();
    } catch (err) {
      fail(err, fallback);
    } finally {
      setBusy(false);
      setArmed(false);
    }
  };

  const revoke = (entry: ConnectorFamily) =>
    act(async () => {
      await revokeConnector(session, entry.family_id);
      return `${entry.client_name} is disconnected`;
    }, "could not revoke the connection");

  const revokeAll = () =>
    act(async () => {
      const { revoked } = await revokeAllConnectors(session);
      return `${revoked} connection${revoked === 1 ? "" : "s"} revoked`;
    }, "could not revoke the connections");

  if (edgeOff) return null;
  const killSwitch = armed ? (
    <>
      <span className="text-xs text-muted">Every client must get a new approval.</span>
      <Button
        tone="danger"
        size="sm"
        disabled={busy || !canChange}
        data-testid="connectors-revoke-all-confirm"
        onClick={() => {
          revokeAll().catch(() => undefined);
        }}
      >
        {busy ? "Waiting for the security key..." : "Revoke all now"}
      </Button>
      <Button size="sm" disabled={busy} onClick={() => setArmed(false)}>
        Cancel
      </Button>
    </>
  ) : (
    <Button
      tone="danger"
      size="sm"
      disabled={busy || !canChange}
      data-testid="connectors-revoke-all"
      onClick={() => setArmed(true)}
    >
      Revoke all
    </Button>
  );
  return (
    <Section title="Connected apps" icon={PlugZap} aside={killSwitch} testId="connectors">
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <ul className="-mx-4 -my-3 flex flex-col divide-y divide-line">
        {entries?.map((entry) => (
          <li
            key={entry.family_id}
            data-testid={`connector-${entry.family_id}`}
            className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3"
          >
            <span className="flex min-w-0 flex-1 basis-48 flex-col">
              <span className="font-medium">
                {entry.client_name} <span className="text-muted">as {entry.principal}</span>
              </span>
              <span className="text-xs text-muted">
                {entry.scopes.join(", ")} · approved {at(entry.created_at_ms)}
              </span>
            </span>
            <span className="text-xs text-muted">
              {entry.first_used_at_ms === null ? "never used" : `first used ${at(entry.first_used_at_ms)}`} · ends{" "}
              {at(entry.expires_at_ms)}
            </span>
            <Button
              tone="danger"
              size="sm"
              icon={Undo2}
              disabled={busy || !canChange}
              data-testid={`revoke-connector-${entry.family_id}`}
              onClick={() => {
                revoke(entry).catch(() => undefined);
              }}
            >
              Revoke
            </Button>
          </li>
        ))}
        {entries?.length === 0 && <li className="px-4 py-3 text-muted">No connection is approved.</li>}
      </ul>
    </Section>
  );
}
