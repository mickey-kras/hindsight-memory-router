import { useCallback, useEffect, useState } from "react";
import { Ban, Bot, Copy, KeyRound, Play, Plus, Trash2 } from "lucide-react";
import {
  ApiError,
  changePrincipal,
  createPrincipal,
  listPrincipals,
  sessionExpired,
  type AdminSession,
  type PrincipalAction,
} from "../lib/api";
import { HardwareKeyError, isHardwareSession } from "../lib/hardwareKey";
import { formatTime } from "../lib/format";
import type { EnrolledPrincipal, EnrolmentCode } from "../lib/types";
import { Banner } from "./Banner";
import { Button, Section } from "./ui";

const FIELD = "rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand";

function describe(err: unknown, fallback: string): string {
  return err instanceof ApiError || err instanceof HardwareKeyError ? `${err.code}: ${err.message}` : fallback;
}

function at(ms: number): string {
  return formatTime(new Date(ms).toISOString());
}

function status(agent: EnrolledPrincipal): string {
  if (!agent.role_known) return `${agent.state}; the configuration has no role ${agent.role}`;
  if (agent.code_expires_at_ms !== null) return `${agent.state}; a code waits until ${at(agent.code_expires_at_ms)}`;
  return agent.state;
}

interface PanelProps {
  readonly session: AdminSession;
  readonly onUnauthorized: () => void;
  readonly onChanged?: () => void;
}

// The code of one answer. The page shows it one time, and the operator gives it to the agent host.
function CodeResult({ issued, onDone }: Readonly<{ issued: EnrolmentCode; onDone: () => void }>) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(issued.enrolment_code);
      setCopied(true);
    } catch {
      // Without clipboard access the operator selects the text.
      setCopied(false);
    }
  };
  return (
    <div className="flex flex-col gap-2 pb-3 text-sm" data-testid="agent-code-result">
      <p>
        Enrolment code of <span className="font-medium">{issued.principal_id}</span>. It works one time, until{" "}
        {at(issued.expires_at_ms)}. The page does not show it again.
      </p>
      <textarea
        readOnly
        rows={2}
        value={issued.enrolment_code}
        aria-label="enrolment code"
        data-testid="agent-code"
        className={`${FIELD} break-all font-mono text-xs`}
        onFocus={(event) => event.target.select()}
      />
      <p className="text-xs text-muted">
        On the agent host, give the code on standard input: <code>memory-router-enrol --router &lt;url&gt; --token-file &lt;path&gt;</code>
      </p>
      <div className="flex gap-2">
        <Button size="sm" icon={Copy} data-testid="agent-code-copy" onClick={() => void copy()}>
          {copied ? "Copied" : "Copy"}
        </Button>
        <Button size="sm" data-testid="agent-code-done" onClick={onDone}>
          Done
        </Button>
      </div>
    </div>
  );
}

// The agents that got their token with a one-time code (#1246). Without principal mode, the panel is absent.
export function AgentsPanel({ session, onUnauthorized, onChanged }: PanelProps) {
  const [agents, setAgents] = useState<EnrolledPrincipal[] | null>(null);
  const [roles, setRoles] = useState<string[]>([]);
  const [off, setOff] = useState(false);
  const [name, setName] = useState("");
  const [role, setRole] = useState("");
  const [issued, setIssued] = useState<EnrolmentCode | null>(null);
  const [armed, setArmed] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // An admin token of the console decides quarantine items. Agent changes need the principals token.
  const canChange = session === "host" || isHardwareSession(session);

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describe(err, fallback));
    },
    [session, onUnauthorized],
  );

  const load = useCallback(async () => {
    try {
      const list = await listPrincipals(session);
      setAgents(list.items);
      setRoles(list.roles);
      setRole((now) => (list.roles.includes(now) ? now : (list.roles[0] ?? "")));
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setOff(true);
      else fail(err, "could not list the agents");
    }
  }, [session, fail]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  const act = async (run: () => Promise<EnrolmentCode | null>, fallback: string) => {
    setBusy(true);
    setError(null);
    try {
      setIssued(await run());
      onChanged?.();
      await load();
    } catch (err) {
      fail(err, fallback);
    } finally {
      setBusy(false);
      setArmed(null);
    }
  };

  const create = () =>
    act(async () => {
      const code = await createPrincipal(session, name.trim(), role);
      setName("");
      return code;
    }, "could not make the agent");

  const change = (agent: EnrolledPrincipal, action: PrincipalAction) =>
    act(async () => {
      const result = await changePrincipal(session, agent.principal_id, action);
      return "enrolment_code" in result ? result : null;
    }, `could not ${action === "code" ? "make a code for" : action} the agent`);

  if (off) return null;
  const ready = canChange && !busy && name.trim() !== "" && role !== "";
  return (
    <Section title="Agents" icon={Bot} testId="agents">
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {issued && <CodeResult issued={issued} onDone={() => setIssued(null)} />}
      <ul className="-mx-4 -mt-3 flex flex-col divide-y divide-line">
        {agents?.map((agent) => {
          const id = agent.principal_id;
          const live = agent.state === "pending" || agent.state === "active";
          return (
            <li key={id} data-testid={`agent-${id}`} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <span className="flex min-w-0 flex-1 basis-48 flex-col">
                <span className="font-medium">
                  {id} <span className="text-muted">as {agent.role}</span>
                </span>
                <span className="text-xs text-muted">
                  {status(agent)} · made {at(agent.created_at_ms)}
                </span>
              </span>
              {live && (
                <Button
                  size="sm"
                  icon={KeyRound}
                  disabled={busy || !canChange}
                  title="A new code. Its use replaces the present key."
                  data-testid={`agent-code-${id}`}
                  onClick={() => void change(agent, "code")}
                >
                  New code
                </Button>
              )}
              {live && (
                <Button size="sm" icon={Ban} disabled={busy || !canChange} data-testid={`agent-suspend-${id}`} onClick={() => void change(agent, "suspend")}>
                  Suspend
                </Button>
              )}
              {agent.state === "suspended" && (
                <Button size="sm" icon={Play} disabled={busy || !canChange} data-testid={`agent-resume-${id}`} onClick={() => void change(agent, "resume")}>
                  Resume
                </Button>
              )}
              {agent.state !== "revoked" &&
                (armed === id ? (
                  <Button tone="danger" size="sm" disabled={busy || !canChange} data-testid={`agent-revoke-confirm-${id}`} onClick={() => void change(agent, "revoke")}>
                    {busy ? "Waiting..." : "Revoke now"}
                  </Button>
                ) : (
                  <Button tone="danger" size="sm" icon={Trash2} disabled={busy || !canChange} data-testid={`agent-revoke-${id}`} onClick={() => setArmed(id)}>
                    Revoke
                  </Button>
                ))}
            </li>
          );
        })}
        {agents?.length === 0 && <li className="px-4 py-3 text-muted">No agent is enrolled.</li>}
      </ul>
      {roles.length === 0 ? (
        <p className="pt-3 text-xs text-muted">The configuration has no role. Add a role to the registry to enrol agents.</p>
      ) : (
        <form
          className="flex flex-wrap items-end gap-3 pt-3 text-sm"
          data-testid="agent-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (ready) void create();
          }}
        >
          <label className="flex min-w-0 flex-1 basis-48 flex-col gap-1">
            <span>Agent ID</span>
            <input
              value={name}
              maxLength={128}
              autoComplete="off"
              disabled={busy || !canChange}
              data-testid="agent-name"
              className={FIELD}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1">
            <span>Role</span>
            <select value={role} disabled={busy || !canChange} data-testid="agent-role" className={FIELD} onChange={(event) => setRole(event.target.value)}>
              {roles.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <Button type="submit" size="sm" icon={Plus} disabled={!ready} data-testid="agent-create">
            {busy ? "Waiting..." : "Add agent"}
          </Button>
          {!canChange && <span className="basis-full text-xs text-muted">Changes need the principals token of the admin API.</span>}
        </form>
      )}
    </Section>
  );
}
