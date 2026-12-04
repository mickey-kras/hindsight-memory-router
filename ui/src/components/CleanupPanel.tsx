import { useState } from "react";
import { ApiError, hasScope, runCleanup, sessionExpired, type AdminSession } from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import { REASONS } from "../lib/types";
import type { CleanupResponse, ReviewReason } from "../lib/types";
import { formatBytes, REASON_LABEL } from "../lib/format";
import { describeError, type ErrorText } from "../lib/reviewText";
import { Banner } from "./Banner";
import { TokenPrompt } from "./TokenPrompt";

interface Props {
  readonly tokens: AdminSession;
  readonly onUnauthorized: () => void;
  readonly onDone: (message: string) => void;
  readonly onAddToken?: (token: string) => void;
}

export function CleanupPanel({ tokens, onDone, onUnauthorized, onAddToken }: Props) {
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

  const toggleReason = (reason: ReviewReason) => {
    setReasons((current) =>
      current.includes(reason) ? current.filter((r) => r !== reason) : [...current, reason],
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
    <section data-testid="cleanup" className="flex flex-col gap-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
      <h2 className="text-sm font-semibold text-zinc-200">Cleanup</h2>

      <div className="flex flex-wrap items-center gap-3 text-sm">
        <label className="flex items-center gap-2 text-zinc-300">
          <span>Scope</span>
          <select
            disabled={busy}
            value={scope}
            onChange={(e) => {
              setScope(e.target.value as "pending" | "all");
              setPreview(null);
            }}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm outline-none focus:border-sky-500"
          >
            <option value="pending">pending</option>
            <option value="all">all</option>
          </select>
        </label>
        <label className="flex items-center gap-2 text-zinc-300">
          <span>Older than</span>
          <input
            disabled={busy}
            type="datetime-local"
            value={olderThan}
            onChange={(e) => {
              setOlderThan(e.target.value);
              setPreview(null);
            }}
            className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm outline-none focus:border-sky-500 [color-scheme:dark]"
          />
        </label>
        <span data-testid="cleanup-time-zone" className="text-xs text-zinc-500">
          Local time ({timeZone}){olderThanUtc && ` = ${olderThanUtc} UTC`}
        </span>
      </div>

      <div className="flex flex-wrap gap-2">
        {REASONS.map((reason) => (
          <label
            key={reason}
            className={`cursor-pointer rounded-md border px-2 py-1 text-xs transition ${
              reasons.includes(reason)
                ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                : "border-zinc-700 text-zinc-400 hover:border-zinc-500"
            }`}
          >
            <input
              disabled={busy}
              type="checkbox"
              className="sr-only"
              checked={reasons.includes(reason)}
              onChange={() => toggleReason(reason)}
            />
            <span title={reason}>{REASON_LABEL[reason]}</span>
          </label>
        ))}
      </div>

      {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}

      {!canClean && onAddToken && (
        <TokenPrompt scope="cleanup" onSubmit={onAddToken} />
      )}

      {preview && (
        <div data-testid="cleanup-preview" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
          Preview: {preview.count} items, {formatBytes(preview.encrypted_bytes)} would be removed.
          {preview.count > 0 && (preview.by_reason?.length ?? 0) > 0 && (
            <div data-testid="cleanup-by-reason" className="mt-1 text-xs">
              By reason: {preview.by_reason?.map((entry) => `${REASON_LABEL[entry.reason]} ${entry.count}`).join(", ")}
            </div>
          )}
          {preview.count > 0 && (preview.by_writer?.length ?? 0) > 0 && (
            <div data-testid="cleanup-by-writer" className="mt-1 text-xs">
              By writer: {preview.by_writer?.map((entry) => `${entry.writer_id ?? "no writer"} ${entry.count}`).join(", ")}
              {listed(preview.by_writer) < preview.count && `, other writers ${preview.count - listed(preview.by_writer)}`}
            </div>
          )}
        </div>
      )}

      <div className="flex gap-2">
        <button
          onClick={() => void run(true)}
          disabled={busy || !canClean}
          data-testid="cleanup-preview-run"
          title={previewTitle}
          className="rounded-lg border border-zinc-600 px-4 py-2 text-sm font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
        >
          Preview
        </button>
        <button
          onClick={() => void run(false)}
          disabled={busy || !preview || preview.count === 0}
          data-testid="cleanup-execute"
          className="rounded-lg bg-red-600/80 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-40"
        >
          {busy ? "working..." : "Execute"}
        </button>
      </div>
      <p className="text-xs text-zinc-500">
        {isHardwareSession(tokens) && "Execute asks for a security key touch. "}
        Execution replays the preview count; the router rejects with 409 if the selection changed.
        Reviewed items are decision state and are never purged.
      </p>
    </section>
  );
}
