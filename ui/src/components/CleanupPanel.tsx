import { useState } from "react";
import { Eye, KeyRound, Trash2 } from "lucide-react";
import { ApiError, hasScope, runCleanup, sessionExpired, type AdminSession } from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import { REASONS } from "../lib/types";
import type { CleanupResponse, QuarantineStats, ReviewReason } from "../lib/types";
import { formatBytes, REASON_LABEL, sentence } from "../lib/format";
import { describeError, type ErrorText } from "../lib/reviewText";
import { Banner } from "./Banner";
import { TokenPrompt } from "./TokenPrompt";
import { Button, CARD, Section } from "./ui";

interface Props {
  readonly tokens: AdminSession;
  readonly stats?: QuarantineStats | null;
  readonly onUnauthorized: () => void;
  readonly onDone: (message: string) => void;
  readonly onAddToken?: (token: string) => void;
}

// Plain reason names. An earlier code has the name of its current code, so one choice selects both.
const REASON_NAMES: ReadonlyArray<{ readonly label: string; readonly codes: readonly ReviewReason[] }> = [
  ...REASONS.reduce((names, reason) => {
    const label = REASON_LABEL[reason];
    names.set(label, [...(names.get(label) ?? []), reason]);
    return names;
  }, new Map<string, ReviewReason[]>()),
].map(([label, codes]) => ({ label, codes }));

function byReasonText(entries: NonNullable<CleanupResponse["by_reason"]>): string {
  const merged = new Map<string, number>();
  for (const entry of entries) merged.set(REASON_LABEL[entry.reason], (merged.get(REASON_LABEL[entry.reason]) ?? 0) + entry.count);
  return [...merged].map(([label, count]) => `${label} ${count}`).join(", ");
}

function StorageStats({ stats }: Readonly<{ stats: QuarantineStats }>) {
  const tiles: Array<{ label: string; value: string; testId?: string; detail?: string }> = [
    { label: "Held", value: String(stats.pending_items + stats.postponed_items), detail: `${stats.postponed_items} postponed, ${stats.superseded_items} superseded` },
    { label: "Encrypted size", value: formatBytes(stats.encrypted_bytes) },
    {
      label: "Need reconcile",
      value: String(stats.review_side_effect_started_items + stats.review_side_effect_completed_items),
    },
    {
      label: "Reviewed",
      value: `kept ${stats.reviewed_allowed_items} / dropped ${stats.reviewed_blocked_items}`,
      testId: "reviewed",
    },
    { label: "Audit events", value: String(stats.event_count) },
  ];
  return (
    <dl data-testid="cleanup-stats" className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
      {tiles.map((tile) => (
        <div key={tile.label} className={`${CARD} px-4 py-3`}>
          <dt className="text-xs text-muted">{tile.label}</dt>
          <dd data-testid={tile.testId} className="mt-1 text-lg font-semibold">
            {tile.value}
          </dd>
          {tile.detail && <dd className="text-xs text-muted">{tile.detail}</dd>}
        </div>
      ))}
    </dl>
  );
}

const FIELD_CLASS = "rounded-lg border border-line bg-page px-2.5 py-1.5 text-sm outline-none focus:border-brand";

export function CleanupPanel({ tokens, stats = null, onDone, onUnauthorized, onAddToken }: Props) {
  const [scope, setScope] = useState<"pending" | "all">("pending");
  const [reasons, setReasons] = useState<ReviewReason[]>([]);
  const [olderThan, setOlderThan] = useState("");
  const [preview, setPreview] = useState<CleanupResponse | null>(null);
  const [error, setError] = useState<ErrorText | null>(null);
  const [busy, setBusy] = useState(false);
  const canClean = hasScope(tokens, "cleanup");
  // Only a token session can lack the cleanup scope.
  const previewTitle = canClean ? "" : "cleanup token required";
  // The input holds local time; the request carries the same instant in UTC.
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const olderThanUtc = olderThan ? new Date(olderThan).toISOString() : null;

  const listed = (entries: CleanupResponse["by_writer"]) => (entries ?? []).reduce((sum, entry) => sum + entry.count, 0);

  const toggleReason = (codes: readonly ReviewReason[]) => {
    setReasons((current) =>
      codes.every((code) => current.includes(code)) ? current.filter((code) => !codes.includes(code)) : [...current, ...codes.filter((code) => !current.includes(code))],
    );
    setPreview(null);
  };

  const body = () => ({
    scope,
    ...(reasons.length > 0 ? { reasons } : {}),
    ...(olderThanUtc ? { older_than: olderThanUtc } : {}),
  });

  const run = async (dryRun: boolean) => {
    setBusy(true);
    setError(null);
    try {
      if (dryRun) {
        setPreview(await runCleanup(tokens, { ...body(), dry_run: true }));
      } else {
        if (!preview) throw new Error("run a preview first");
        const result = await runCleanup(tokens, {
          ...body(),
          dry_run: false,
          expected_count: preview.count,
        });
        setPreview(null);
        onDone(`cleanup removed ${result.count} items (${formatBytes(result.encrypted_bytes)})`);
      }
    } catch (err) {
      if (sessionExpired(tokens, err)) onUnauthorized();
      if (!dryRun && err instanceof ApiError && err.status === 409) setPreview(null);
      setError(describeError(err, "cleanup failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-testid="cleanup" className="flex flex-col gap-4">
      {stats && <StorageStats stats={stats} />}

      <Section title="Delete held items" icon={Trash2}>
        <div className="flex flex-wrap items-end gap-4">
          <label className="flex flex-col gap-1 text-xs text-muted">
            <span>Items</span>
            <select
              disabled={busy}
              value={scope}
              onChange={(e) => {
                setScope(e.target.value as "pending" | "all");
                setPreview(null);
              }}
              aria-label="Scope"
              className={FIELD_CLASS}
            >
              <option value="pending">Pending and postponed</option>
              <option value="all">All that cleanup can delete</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted">
            <span>Held before</span>
            <input
              disabled={busy}
              type="datetime-local"
              value={olderThan}
              onChange={(e) => {
                setOlderThan(e.target.value);
                setPreview(null);
              }}
              aria-label="Older than"
              className={FIELD_CLASS}
            />
          </label>
          <span data-testid="cleanup-time-zone" className="pb-2 text-xs text-muted">
            Local time ({timeZone}){olderThanUtc && ` = ${olderThanUtc} UTC`}
          </span>
        </div>

        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 text-xs text-muted">Reasons (none selected: all reasons)</legend>
          <div className="flex flex-wrap gap-2">
            {REASON_NAMES.map(({ label, codes }) => {
              const on = codes.every((code) => reasons.includes(code));
              return (
                <label
                  key={label}
                  className={`cursor-pointer rounded-full border px-3 py-1 text-xs font-medium transition ${
                    on ? "border-brand/50 bg-brand/12 text-brand-fg" : "border-line text-muted hover:text-fg"
                  }`}
                >
                  <input disabled={busy} type="checkbox" className="sr-only" checked={on} onChange={() => toggleReason(codes)} />
                  <span title={codes.join(", ")}>{sentence(label)}</span>
                </label>
              );
            })}
          </div>
        </fieldset>

        {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}

        {!canClean && onAddToken && <TokenPrompt scope="cleanup" onSubmit={onAddToken} />}

        {preview && (
          <div data-testid="cleanup-preview" className="flex flex-col gap-1 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2">
            <p className="font-medium">
              Preview: {preview.count} items, {formatBytes(preview.encrypted_bytes)} would be removed.
            </p>
            {preview.count > 0 && (preview.by_reason?.length ?? 0) > 0 && (
              <p data-testid="cleanup-by-reason" className="text-xs text-muted">
                By reason: {byReasonText(preview.by_reason ?? [])}
              </p>
            )}
            {preview.count > 0 && (preview.by_writer?.length ?? 0) > 0 && (
              <p data-testid="cleanup-by-writer" className="text-xs text-muted">
                By writer: {preview.by_writer?.map((entry) => `${entry.writer_id ?? "no writer"} ${entry.count}`).join(", ")}
                {listed(preview.by_writer) < preview.count && `, other writers ${preview.count - listed(preview.by_writer)}`}
              </p>
            )}
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <Button tone="secondary" icon={Eye} onClick={() => void run(true)} disabled={busy || !canClean} data-testid="cleanup-preview-run" title={previewTitle}>
            Preview
          </Button>
          <Button
            tone="solidDanger"
            icon={isHardwareSession(tokens) ? KeyRound : Trash2}
            onClick={() => void run(false)}
            disabled={busy || !preview || preview.count === 0}
            data-testid="cleanup-execute"
          >
            {busy ? "Working..." : "Delete"}
          </Button>
        </div>
        <p className="text-xs text-muted">
          {isHardwareSession(tokens) && "Delete asks for a security key touch. "}
          Delete sends the preview count; the router refuses (409) if the selection changed. Reviewed items are decision
          state and stay.
        </p>
      </Section>
    </div>
  );
}
