import { useCallback, useEffect, useState } from "react";
import { Bot, Database, LogOut, RefreshCw, ShieldAlert } from "lucide-react";
import { formatTime } from "../lib/format";
import { ApiError } from "../lib/http";
import {
  changeOwnedAgent,
  createOwnedAgent,
  createOwnedBank,
  decideOwnerItem,
  ownedAgents,
  ownerOverview,
  ownerQueue,
  type OwnedAgent,
  type OwnedAgentAction,
  type OwnerBank,
  type OwnerDecision,
  type OwnerOverview,
} from "../lib/ownerApi";
import type { PersonSession } from "../lib/personLogin";
import type { Theme } from "../lib/theme";
import type { EnrolmentCode, QuarantineItemSummary } from "../lib/types";
import { Banner } from "./Banner";
import { Button, Section, Select, ThemeSwitch } from "./ui";

const FIELD = "rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand";
const ROW = "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line px-3 py-2 text-sm";
const SESSION_ENDED = "Your session ended. Sign in again.";

interface Props {
  readonly session: PersonSession;
  readonly productName: string;
  readonly theme: Theme;
  readonly onTheme: (theme: Theme) => void;
  // False in hardware-key mode: the router then refuses each decision of a person.
  readonly decisions?: boolean;
  // The page drops the session. A text says why, when the person did not ask for it.
  readonly onSignedOut: (reason?: string) => void;
}

interface Loaded {
  readonly overview: OwnerOverview;
  readonly agents: OwnedAgent[];
  // Null when the router gives this person no quarantine review.
  readonly items: QuarantineItemSummary[] | null;
  // The number of items at the router. The page can have fewer.
  readonly total: number;
}

function describe(err: unknown): string {
  return err instanceof ApiError ? `${err.code}: ${err.message}` : "the request did not complete";
}

function agentActions(agent: OwnedAgent): OwnedAgentAction[] {
  if (agent.locked || agent.state === "revoked") return [];
  if (agent.state === "suspended") return ["resume", "revoke"];
  return agent.state === "active" ? ["code", "suspend", "revoke"] : ["code", "revoke"];
}

const ACTION_LABEL: Record<OwnedAgentAction, string> = { code: "New code", suspend: "Suspend", resume: "Resume", revoke: "Revoke" };

function grantText(agent: OwnedAgent): string {
  if (agent.grants.length === 0) return "no access now";
  return agent.grants.map((grant) => `${grant.bank} (${grant.scopes.join(", ")})`).join("; ");
}

// The view of a signed-in person: only their own agents, banks, and quarantine.
export function PersonConsole({ session, productName, theme, onTheme, onSignedOut, decisions = true }: Props) {
  const [data, setData] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState<EnrolmentCode | null>(null);
  const [busy, setBusy] = useState(false);
  // The action that waits for a second click, as `<kind>:<id>`.
  const [armed, setArmed] = useState<string | null>(null);
  const [bankName, setBankName] = useState("");
  const [agentName, setAgentName] = useState("");
  const [agentBank, setAgentBank] = useState("");

  const failed = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) onSignedOut(SESSION_ENDED);
      else setError(describe(err));
    },
    [onSignedOut],
  );

  const load = useCallback(async () => {
    try {
      const [overview, agents] = await Promise.all([ownerOverview(session), ownedAgents(session)]);
      // A router without quarantine review for owners still gives the agents and the banks.
      const queue = await ownerQueue(session).catch((err: unknown) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        return null;
      });
      setData({ overview, agents, items: queue?.items ?? null, total: queue?.total ?? 0 });
    } catch (err) {
      failed(err);
    }
  }, [session, failed]);

  useEffect(() => {
    void load();
  }, [load]);

  // The router stops accepting the token at this time; the page then asks for a new sign-in.
  useEffect(() => {
    const timer = setTimeout(() => onSignedOut(SESSION_ENDED), Math.max(0, session.expiresAt - Date.now()));
    return () => clearTimeout(timer);
  }, [session, onSignedOut]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setArmed(null);
    try {
      await work();
      await load();
    } catch (err) {
      failed(err);
    } finally {
      setBusy(false);
    }
  };

  const refresh = () => {
    void run(() => Promise.resolve());
  };

  // Adds the next page of the queue to the items that the page has.
  const showMore = async () => {
    const have = data?.items;
    if (!data || !have) return;
    setBusy(true);
    try {
      const next = await ownerQueue(session, have.length);
      const known = new Set(have.map((item) => item.quarantine_id));
      setData({ ...data, items: [...have, ...next.items.filter((item) => !known.has(item.quarantine_id))], total: next.total });
    } catch (err) {
      failed(err);
    } finally {
      setBusy(false);
    }
  };

  const addBank = (event: React.FormEvent) => {
    event.preventDefault();
    void run(async () => {
      await createOwnedBank(session, bankName.trim());
      setBankName("");
    });
  };

  const banks: OwnerBank[] = data?.overview.banks ?? [];
  const chosenBank = banks.find((bank) => bank.bank === agentBank) ?? banks[0];

  const addAgent = (event: React.FormEvent) => {
    event.preventDefault();
    if (!chosenBank) return;
    void run(async () => {
      setCode(await createOwnedAgent(session, agentName.trim(), [{ bank: chosenBank.bank, scopes: chosenBank.scopes }]));
      setAgentName("");
    });
  };

  const changeAgent = (agent: OwnedAgent, action: OwnedAgentAction) => {
    const key = `agent:${agent.name}`;
    if (action === "revoke" && armed !== key) return setArmed(key);
    void run(async () => {
      const answer = await changeOwnedAgent(session, agent.name, action);
      if (action === "code" && typeof answer.enrolment_code === "string") setCode(answer as EnrolmentCode);
    });
  };

  const decide = (item: QuarantineItemSummary, decision: OwnerDecision) => {
    const key = `item:${item.quarantine_id}`;
    if (decision === "reject" && armed !== key) return setArmed(key);
    void run(async () => {
      await decideOwnerItem(session, item, decision);
    });
  };

  return (
    <div className="mx-auto flex min-h-dvh max-w-3xl flex-col gap-4 px-4 py-6" data-testid="person-console">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">{productName}</h1>
          <p className="text-sm text-muted" data-testid="person-id">
            Signed in as {session.principalId}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="w-24">
            <ThemeSwitch theme={theme} onChange={onTheme} compact />
          </div>
          <Button icon={RefreshCw} size="sm" disabled={busy} data-testid="person-refresh" onClick={refresh}>
            Refresh
          </Button>
          <Button icon={LogOut} size="sm" data-testid="person-sign-out" onClick={() => onSignedOut()}>
            Sign out
          </Button>
        </div>
      </header>

      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {code && (
        <div className="flex flex-col gap-2 rounded-lg border border-brand/40 bg-brand/10 px-3 py-2 text-sm" data-testid="person-code">
          <p>
            Enrolment code for {code.principal_id}. The page shows it one time. It stops at {formatTime(new Date(code.expires_at_ms).toISOString())}.
          </p>
          <code className="break-all">{code.enrolment_code}</code>
          <Button size="sm" className="self-start" onClick={() => setCode(null)}>
            Hide the code
          </Button>
        </div>
      )}
      {!data && !error && <p className="text-sm text-muted">Loading...</p>}

      {data && (
        <>
          <Section title="Your banks" icon={Database} testId="person-banks">
            <div className="flex flex-col gap-2">
              {banks.length === 0 && <p className="text-sm text-muted">You have no bank.</p>}
              {banks.map((bank) => (
                <div key={bank.bank} className={ROW} data-testid={`person-bank-${bank.bank}`}>
                  <span className="break-all">{bank.bank}</span>
                  <span className="text-muted">{bank.owned ? "made by you" : "granted to you"}</span>
                </div>
              ))}
              <form onSubmit={addBank} className="flex flex-wrap gap-2">
                <input
                  aria-label="Name of the new bank"
                  required
                  pattern="[a-z0-9][a-z0-9._\-]{0,47}"
                  value={bankName}
                  onChange={(e) => setBankName(e.target.value)}
                  className={`${FIELD} min-w-0 flex-1`}
                  placeholder="notes"
                />
                <Button type="submit" disabled={busy} data-testid="person-bank-add">
                  Add a bank
                </Button>
              </form>
            </div>
          </Section>

          <Section title="Your agents" icon={Bot} testId="person-agents">
            <div className="flex flex-col gap-2">
              {data.agents.length === 0 && <p className="text-sm text-muted">You have no agent.</p>}
              {data.agents.map((agent) => (
                <div key={agent.principal_id} className={ROW} data-testid={`person-agent-${agent.name}`}>
                  <div className="min-w-0">
                    <p className="break-all">
                      {agent.name} <span className="text-muted">{agent.locked ? `${agent.state} by an admin` : agent.state}</span>
                    </p>
                    <p className="break-all text-xs text-muted">{grantText(agent)}</p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {agentActions(agent).map((action) => (
                      <Button
                        key={action}
                        size="sm"
                        tone={action === "revoke" ? "danger" : "secondary"}
                        disabled={busy}
                        data-testid={`person-agent-${action}-${agent.name}`}
                        onClick={() => changeAgent(agent, action)}
                      >
                        {action === "revoke" && armed === `agent:${agent.name}` ? "Revoke now" : ACTION_LABEL[action]}
                      </Button>
                    ))}
                  </div>
                </div>
              ))}
              {chosenBank && (
                <form onSubmit={addAgent} className="flex flex-wrap gap-2">
                  <input
                    aria-label="Name of the new agent"
                    required
                    pattern="[a-z0-9][a-z0-9._\-]{0,47}"
                    value={agentName}
                    onChange={(e) => setAgentName(e.target.value)}
                    className={`${FIELD} min-w-0 flex-1`}
                    placeholder="claude-laptop"
                  />
                  <Select aria-label="Bank of the new agent" value={chosenBank.bank} onChange={(e) => setAgentBank(e.target.value)} className={FIELD}>
                    {banks.map((bank) => (
                      <option key={bank.bank} value={bank.bank}>
                        {bank.bank}
                      </option>
                    ))}
                  </Select>
                  <Button type="submit" disabled={busy} data-testid="person-agent-add">
                    Add an agent
                  </Button>
                </form>
              )}
            </div>
          </Section>

          <Section title="Quarantine of your banks" icon={ShieldAlert} testId="person-quarantine">
            <div className="flex flex-col gap-2">
              {data.items === null && <p className="text-sm text-muted">This router gives you no quarantine review.</p>}
              {data.items?.length === 0 && <p className="text-sm text-muted">No item waits for a decision.</p>}
              {data.items?.map((item) => (
                <div key={item.quarantine_id} className={ROW} data-testid={`person-item-${item.quarantine_id}`}>
                  <div className="min-w-0">
                    <p className="break-all">
                      {item.kind}: {item.reason}
                    </p>
                    <p className="break-all text-xs text-muted">
                      {item.bank_id ?? "no bank"}, {formatTime(item.created_at)}, {item.status}
                    </p>
                  </div>
                  {decisions && (
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" disabled={busy} data-testid={`person-item-postpone-${item.quarantine_id}`} onClick={() => decide(item, "postpone")}>
                        Postpone
                      </Button>
                      <Button size="sm" tone="danger" disabled={busy} data-testid={`person-item-reject-${item.quarantine_id}`} onClick={() => decide(item, "reject")}>
                        {armed === `item:${item.quarantine_id}` ? "Reject now" : "Reject"}
                      </Button>
                    </div>
                  )}
                </div>
              ))}
              {data.items !== null && data.items.length < data.total && (
                <Button size="sm" className="self-start" disabled={busy} data-testid="person-items-more" onClick={() => void showMore()}>
                  Show more ({data.items.length} of {data.total})
                </Button>
              )}
              {data.items !== null && decisions && (
                <p className="text-xs text-muted">
                  The router cannot show the content of an item. To read or approve an item, use the key service of your deployment.
                </p>
              )}
              {data.items !== null && !decisions && (
                <p className="text-xs text-muted" data-testid="person-items-read-only">
                  This router needs a security key for each decision. You can see your items here, and an admin decides them.
                </p>
              )}
            </div>
          </Section>
        </>
      )}
    </div>
  );
}
