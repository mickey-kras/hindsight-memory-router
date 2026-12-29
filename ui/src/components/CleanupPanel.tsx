import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import { ApiError, hasScope, runCleanup, sessionExpired, type AdminSession } from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import type { CleanupRequest, CleanupResponse, QuarantineStats, ReviewReason } from "../lib/types";
import { formatBytes, plural, REASON_LABEL, sentence } from "../lib/format";
import { describeError, type ErrorText } from "../lib/reviewText";
import { Banner } from "./Banner";
import { TokenPrompt } from "./TokenPrompt";
import { Button, Dialog, Section, Select } from "./ui";

// The Clean up page: one question, a count that updates by itself, and one delete button.

interface Props {
  readonly tokens: AdminSession;
  readonly stats?: QuarantineStats | null;
  readonly onUnauthorized: () => void;
  readonly onDone: (message: string) => void;
  readonly onAddToken?: (token: string) => void;
}

type Choice = "old" | "type" | "all";
type Filter = Omit<CleanupRequest, "dry_run" | "expected_count">;

const DAY_MS = 86_400_000;
const AGES = [7, 30, 90] as const;

// The kinds of held items by their plain name. An earlier reason code has the name
// of its current code, so one name can select more than one code.
interface ItemType {
  readonly label: string;
  readonly codes: readonly ReviewReason[];
  readonly count: number;
}

function itemTypes(entries: CleanupResponse["by_reason"]): ItemType[] {
  const types = new Map<string, ItemType>();
  for (const { reason, count } of entries ?? []) {
    const label = REASON_LABEL[reason];
    const known = types.get(label);
    types.set(label, { label, codes: [...(known?.codes ?? []), reason], count: (known?.count ?? 0) + count });
  }
  return [...types.values()].sort((a, b) => b.count - a.count);
}

// What a delete would remove, with the exact filter that gave the count.
interface Preview {
  readonly filter: Filter;
  readonly result: CleanupResponse;
}

function StorageDetails({ stats }: Readonly<{ stats: QuarantineStats }>) {
  const facts: Array<[string, string]> = [
    ["Waiting", `${stats.pending_items + stats.postponed_items} (${stats.postponed_items} postponed)`],
    ["Replaced by a newer item", String(stats.superseded_items)],
    ["Unfinished reviews", String(stats.review_side_effect_started_items + stats.review_side_effect_completed_items)],
    ["Already reviewed", `${stats.reviewed_allowed_items} kept, ${stats.reviewed_blocked_items} dropped`],
    ["Encrypted size", formatBytes(stats.encrypted_bytes)],
    ["Audit events", String(stats.event_count)],
  ];
  return (
    <details data-testid="cleanup-stats" className="text-sm">
      <summary className="cursor-pointer text-muted hover:text-fg">Storage details</summary>
      <dl className="mt-3 grid max-w-md grid-cols-[1fr_auto] gap-x-6 gap-y-1.5">
        {facts.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted">{label}</dt>
            <dd className="text-right">{value}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}

interface OptionProps {
  readonly value: Choice;
  readonly chosen: Choice;
  readonly label: string;
  readonly onChoose: (value: Choice) => void;
  readonly children?: ReactNode;
}

function Option({ value, chosen, label, onChoose, children }: OptionProps) {
  const on = value === chosen;
  return (
    <div className={`flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border px-4 py-3 transition ${on ? "border-brand bg-brand/12" : "border-line hover:bg-raised"}`}>
      <label className="flex min-w-40 flex-1 cursor-pointer items-center gap-3 font-medium">
        <input type="radio" name="cleanup-choice" value={value} checked={on} data-testid={`cleanup-${value}`} onChange={() => onChoose(value)} className="size-4" />
        {label}
      </label>
      {children}
    </div>
  );
}

export function CleanupPanel({ tokens, stats = null, onDone, onUnauthorized, onAddToken }: Props) {
  const [choice, setChoice] = useState<Choice>("old");
  const [days, setDays] = useState<number>(30);
  const [typeLabel, setTypeLabel] = useState("");
  // Everything that waits, by type; it fills the list of types.
  const [types, setTypes] = useState<readonly ItemType[]>([]);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<ErrorText | null>(null);
  const [busy, setBusy] = useState(false);
  // A new value counts again with the same choice.
  const [version, setVersion] = useState(0);
  const request = useRef(0);
  const canClean = hasScope(tokens, "cleanup");
  const type = types.find((entry) => entry.label === typeLabel) ?? types[0];
  // Only the type choice depends on the list of types, so the other counts do not run again.
  const codes = choice === "type" ? (type?.codes.join(",") ?? "") : "";

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(tokens, err)) onUnauthorized();
      setError(describeError(err, fallback));
    },
    [tokens, onUnauthorized],
  );

  useEffect(() => {
    if (!canClean) return;
    let current = true;
    runCleanup(tokens, { scope: "pending", dry_run: true }).then(
      (result) => {
        if (current) setTypes(itemTypes(result.by_reason));
      },
      (err: unknown) => {
        if (current) fail(err, "could not count the items");
      },
    );
    return () => {
      current = false;
    };
  }, [tokens, canClean, version, fail]);

  // Counts what the choice selects. Only the latest answer applies.
  useEffect(() => {
    const id = ++request.current;
    setPreview(null);
    if (!canClean || (choice === "type" && codes === "")) return;
    const filter: Filter = {
      scope: "pending",
      ...(choice === "old" ? { older_than: new Date(Date.now() - days * DAY_MS).toISOString() } : {}),
      ...(choice === "type" ? { reasons: codes.split(",") as ReviewReason[] } : {}),
    };
    runCleanup(tokens, { ...filter, dry_run: true }).then(
      (result) => {
        if (id === request.current) setPreview({ filter, result });
      },
      (err: unknown) => {
        if (id === request.current) fail(err, "could not count the items");
      },
    );
  }, [tokens, canClean, choice, days, codes, version, fail]);

  const choose = (next: Choice) => {
    setChoice(next);
    setError(null);
  };

  const remove = async ({ filter, result }: Preview) => {
    setBusy(true);
    setError(null);
    try {
      const done = await runCleanup(tokens, { ...filter, dry_run: false, expected_count: result.count });
      onDone(`${plural(done.count, "item")} deleted (${formatBytes(done.encrypted_bytes)})`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError({ text: "The list changed, so nothing was deleted. Check the new count.", code: err.code });
      } else {
        fail(err, "the delete failed");
      }
    } finally {
      setBusy(false);
      setConfirming(false);
      setVersion((value) => value + 1);
    }
  };

  const count = preview?.result.count ?? 0;
  const nothing = choice === "type" && types.length === 0 ? "Nothing is waiting." : "Nothing matches, so there is nothing to delete.";
  const summary = preview === null && !(choice === "type" && codes === "") ? "Counting..." : nothing;

  return (
    <div data-testid="cleanup" className="flex max-w-3xl flex-col gap-4">
      {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}
      {!canClean && onAddToken && <TokenPrompt scope="cleanup" onSubmit={onAddToken} />}
      <Section title="What should be deleted?" icon={Trash2}>
        <fieldset disabled={busy || !canClean} className="flex flex-col gap-2 py-1">
          <legend className="sr-only">What should be deleted?</legend>
          <Option value="old" chosen={choice} label="Old items" onChoose={choose}>
            <Select
              value={days}
              aria-label="Age"
              data-testid="cleanup-days"
              onChange={(event) => {
                setDays(Number(event.target.value));
                choose("old");
              }}
            >
              {AGES.map((age) => (
                <option key={age} value={age}>
                  older than {age} days
                </option>
              ))}
            </Select>
          </Option>
          <Option value="type" chosen={choice} label="One type of item" onChoose={choose}>
            {type && (
              <Select
                value={type.label}
                aria-label="Type"
                data-testid="cleanup-reason"
                onChange={(event) => {
                  setTypeLabel(event.target.value);
                  choose("type");
                }}
              >
                {types.map((entry) => (
                  <option key={entry.label} value={entry.label}>
                    {sentence(entry.label)} ({entry.count})
                  </option>
                ))}
              </Select>
            )}
          </Option>
          <Option value="all" chosen={choice} label="Everything that is waiting" onChoose={choose} />
        </fieldset>
        {canClean && (
          <div className="flex min-h-10 flex-wrap items-center gap-3">
            <p data-testid="cleanup-preview" aria-live="polite" className="min-w-0 flex-1">
              {count > 0 ? `${plural(count, "item")} will be deleted.` : summary}
            </p>
            {count > 0 && (
              <Button tone="solidDanger" icon={Trash2} disabled={busy} data-testid="cleanup-execute" onClick={() => setConfirming(true)}>
                Delete {plural(count, "item")}
              </Button>
            )}
          </div>
        )}
        <p className="text-xs text-muted">Only held items are deleted. Approved memories stay.</p>
      </Section>
      {stats && <StorageDetails stats={stats} />}
      {confirming && preview && count > 0 && (
        <Dialog
          title={`Delete ${plural(count, "item")}?`}
          testId="cleanup-confirm-dialog"
          onClose={() => {
            if (!busy) setConfirming(false);
          }}
          footer={
            <>
              <Button disabled={busy} onClick={() => setConfirming(false)}>
                Cancel
              </Button>
              <Button
                tone="solidDanger"
                icon={isHardwareSession(tokens) ? KeyRound : Trash2}
                disabled={busy}
                data-testid="cleanup-confirm"
                onClick={() => {
                  remove(preview).catch(() => undefined);
                }}
              >
                {busy ? "Working..." : "Delete"}
              </Button>
            </>
          }
        >
          <p>This cannot be undone.</p>
          <ul data-testid="cleanup-by-reason" className="flex flex-col gap-0.5 text-muted">
            {itemTypes(preview.result.by_reason).map((entry) => (
              <li key={entry.label}>
                {sentence(entry.label)}: {entry.count}
              </li>
            ))}
          </ul>
          {isHardwareSession(tokens) && <p className="text-muted">Delete asks for a security key touch.</p>}
        </Dialog>
      )}
    </div>
  );
}
