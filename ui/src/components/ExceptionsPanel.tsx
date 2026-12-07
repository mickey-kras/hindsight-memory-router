import { useCallback, useEffect, useState } from "react";
import { ShieldOff, Undo2 } from "lucide-react";
import {
  ApiError,
  hasScope,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import {
  createException,
  HardwareKeyError,
  listExceptions,
  revokeException,
  type ExceptionRequest,
  type FindingException,
} from "../lib/hardwareKey";
import { formatTime } from "../lib/format";
import { Banner } from "./Banner";
import { Button, Chip, Section } from "./ui";

function describe(err: unknown, fallback: string): string {
  return err instanceof ApiError || err instanceof HardwareKeyError
    ? `${err.code}: ${err.message}`
    : fallback;
}

function state(entry: FindingException, now: number): string | null {
  if (entry.revoked_at) return "Revoked";
  if (Date.parse(entry.expires_at) <= now) return "Expired";
  if (entry.uses >= entry.max_uses) return "Used up";
  return null;
}

interface PanelProps {
  readonly session: AdminSession;
  readonly onUnauthorized: () => void;
  readonly onChanged?: () => void;
}

// Lists the scoped finding exceptions and revokes one. With the mode on, a touch confirms each revocation.
export function ExceptionsPanel({
  session,
  onUnauthorized,
  onChanged,
}: PanelProps) {
  const [entries, setEntries] = useState<FindingException[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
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
      setEntries(await listExceptions(session));
    } catch (err) {
      fail(err, "could not list exceptions");
    }
  }, [session, fail]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  const revoke = async (entry: FindingException) => {
    setBusy(true);
    setError(null);
    try {
      await revokeException(session, entry.exception_id);
      onChanged?.();
      await load();
    } catch (err) {
      fail(err, "could not revoke the exception");
    } finally {
      setBusy(false);
    }
  };

  const now = Date.now();
  return (
    <Section title="Finding exceptions" icon={ShieldOff} testId="exceptions">
      {error && (
        <Banner kind="error" text={error} onDismiss={() => setError(null)} />
      )}
      <ul className="-mx-4 -my-3 flex flex-col divide-y divide-line">
        {entries?.map((entry) => {
          const closed = state(entry, now);
          return (
            <li
              key={entry.exception_id}
              data-testid={`exception-${entry.exception_id}`}
              className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3"
            >
              <span className="flex min-w-0 flex-1 basis-48 flex-col">
                <span className="font-medium">
                  {entry.rule}{" "}
                  <span className="text-muted">({entry.category})</span>
                </span>
                <span className="text-xs text-muted">
                  {entry.writer_id} in {entry.bank_id ?? "all banks"} · from{" "}
                  {entry.source_quarantine_id.slice(0, 8)}
                </span>
              </span>
              <span className="text-xs text-muted">
                {entry.uses} of {entry.max_uses} uses · expires{" "}
                {formatTime(entry.expires_at)}
              </span>
              {closed ? (
                <Chip>{closed}</Chip>
              ) : (
                <Button
                  tone="danger"
                  size="sm"
                  icon={Undo2}
                  disabled={busy || !canChange}
                  data-testid={`revoke-exception-${entry.exception_id}`}
                  onClick={() => {
                    revoke(entry).catch(() => undefined);
                  }}
                >
                  Revoke
                </Button>
              )}
            </li>
          );
        })}
        {entries?.length === 0 && (
          <li className="px-4 py-3 text-muted">No exception exists.</li>
        )}
      </ul>
    </Section>
  );
}

interface FormProps {
  readonly session: AdminSession;
  readonly request: Pick<
    ExceptionRequest,
    "quarantine_id" | "category" | "rule" | "excerpt"
  >;
  readonly writer: string;
  readonly onDone: (message: string) => void;
  readonly onCancel: () => void;
  readonly onUnauthorized: () => void;
}

// Creates an exception for one excerpt of one finding. Later retains of the
// writer pass that excerpt until the exception expires or reaches its use limit.
export function ExceptionForm({
  session,
  request,
  writer,
  onDone,
  onCancel,
  onUnauthorized,
}: FormProps) {
  const [bankScoped, setBankScoped] = useState(true);
  const [days, setDays] = useState(7);
  const [uses, setUses] = useState(20);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid =
    Number.isInteger(days) &&
    days >= 1 &&
    days <= 30 &&
    Number.isInteger(uses) &&
    uses >= 1 &&
    uses <= 1000;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await createException(session, {
        ...request,
        bank_scoped: bankScoped,
        expires_in_days: days,
        max_uses: uses,
      });
      onDone(`later retains of ${writer} pass this excerpt`);
    } catch (err) {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describe(err, "could not create the exception"));
      setBusy(false);
    }
  };

  return (
    <form
      data-testid="exception-form"
      className="flex flex-col gap-2 rounded-lg border border-line bg-raised px-3 py-2 text-sm"
      onSubmit={(event) => {
        event.preventDefault();
        if (valid) submit().catch(() => undefined);
      }}
    >
      <p>
        Allow <span className="mono">{request.excerpt}</span> for {writer}{" "}
        wherever it appears in a later retain. Allow only text that is harmless
        in any context. A different match of this rule stays held.
      </p>
      {error && (
        <Banner kind="error" text={error} onDismiss={() => setError(null)} />
      )}
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          checked={bankScoped}
          onChange={(event) => setBankScoped(event.target.checked)}
          data-testid="exception-bank"
        />
        <span>Only in the bank of this item</span>
      </label>
      <label className="flex items-center gap-2">
        <span>Expires after</span>
        <input
          type="number"
          min={1}
          max={30}
          value={days}
          onChange={(event) => setDays(Number(event.target.value))}
          aria-label="days"
          data-testid="exception-days"
          className="w-16 rounded border border-line bg-page px-2 py-1"
        />
        <span>days, after</span>
        <input
          type="number"
          min={1}
          max={1000}
          value={uses}
          onChange={(event) => setUses(Number(event.target.value))}
          aria-label="uses"
          data-testid="exception-uses"
          className="w-20 rounded border border-line bg-page px-2 py-1"
        />
        <span>uses</span>
      </label>
      <span className="flex gap-2">
        <Button
          type="submit"
          tone="primary"
          size="sm"
          disabled={busy || !valid}
          data-testid="exception-create"
        >
          {busy ? "Waiting for the security key..." : "Create exception"}
        </Button>
        <Button size="sm" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </span>
    </form>
  );
}
