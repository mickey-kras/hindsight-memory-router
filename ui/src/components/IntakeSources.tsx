import { useEffect, useState } from "react";
import { CloudDownload, RefreshCw } from "lucide-react";
import { hasScope, listIntakeSources, sessionExpired, syncIntakeSource, type AdminSession } from "../lib/api";
import { intakeNotConfigured, syncCountsSummary, syncOutcomeLabel, syncOutcomeTone } from "../lib/intake";
import { formatTime, plural, timeAgo } from "../lib/format";
import type { IntakePullSource } from "../lib/types";
import { Button, Chip, Section } from "./ui";

// The pull sources of the Intake page: the sync status of each source and a
// button that makes it due at once. The router sends no credential of a source.

interface Props {
  readonly session: AdminSession;
  // A sync starts: the page clears its earlier messages.
  readonly onStart: () => void;
  readonly onError: (err: unknown, fallback: string) => void;
  readonly onNotice: (text: string) => void;
  // Shows the documents that wait for review.
  readonly onShowHeld: () => void;
}

function When({ iso }: Readonly<{ iso: string }>) {
  return (
    <time dateTime={iso} title={formatTime(iso)}>
      {timeAgo(iso)}
    </time>
  );
}

interface RowProps {
  readonly source: IntakePullSource;
  readonly busy: boolean;
  readonly canReview: boolean;
  readonly onSync: (sourceId: string) => void;
  readonly onShowHeld: () => void;
}

function SourceRow({ source, busy, canReview, onSync, onShowHeld }: RowProps) {
  const counts = syncCountsSummary(source.last_counts);
  let syncTitle = "";
  if (!canReview) syncTitle = "review token required";
  else if (source.running) syncTitle = "a run is in progress";
  return (
    <li data-testid={`intake-source-${source.source_id}`} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0">
      <span className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 flex-1 truncate font-medium">{source.source_id}</span>
        <Chip tone={syncOutcomeTone(source.last_outcome)} testId={`intake-source-outcome-${source.source_id}`}>
          {syncOutcomeLabel(source.last_outcome)}
        </Chip>
        {source.running && <Chip tone="brand">running</Chip>}
        <Button
          size="sm"
          icon={RefreshCw}
          disabled={busy || source.running || !canReview}
          title={syncTitle}
          aria-label={`Sync now: ${source.source_id}`}
          data-testid={`intake-sync-${source.source_id}`}
          onClick={() => onSync(source.source_id)}
        >
          Sync now
        </Button>
      </span>
      <span className="text-xs text-muted">
        {source.adapter} · bank {source.bank} · last run {source.last_run_at === null ? "never" : <When iso={source.last_run_at} />}
        {source.next_run_at !== null && (
          <>
            {" "}
            · next run <When iso={source.next_run_at} />
          </>
        )}
      </span>
      <span className="flex flex-wrap items-center gap-x-2 text-xs text-muted">
        {counts !== null && <span data-testid={`intake-source-counts-${source.source_id}`}>{counts}</span>}
        {source.held > 0 ? (
          <button
            type="button"
            data-testid={`intake-source-held-${source.source_id}`}
            onClick={onShowHeld}
            className="font-medium text-brand-fg hover:underline"
          >
            {plural(source.held, "document")} waiting for review
          </button>
        ) : (
          <span data-testid={`intake-source-held-${source.source_id}`}>none waiting for review</span>
        )}
      </span>
      {source.last_error !== null && (
        <p data-testid={`intake-source-error-${source.source_id}`} className="break-words text-xs text-danger-fg">
          Last error: {source.last_error}
        </p>
      )}
    </li>
  );
}

// How often the section reloads while a run is due or in progress.
export const SOURCES_POLL_MS = 5000;

function active(source: IntakePullSource, now: number): boolean {
  return source.running || (source.next_run_at !== null && Date.parse(source.next_run_at) <= now);
}

// Renders nothing while it loads and when the router has no pull source.
export function PullSourcesSection({ session, onStart, onError, onNotice, onShowHeld }: Props) {
  const [sources, setSources] = useState<IntakePullSource[] | null>(null);
  const [busy, setBusy] = useState(false);
  // A new value loads the sources again.
  const [version, setVersion] = useState(0);

  // Only the latest request applies its result.
  useEffect(() => {
    let current = true;
    listIntakeSources(session).then(
      (result) => {
        if (current) setSources(result.items);
      },
      (err: unknown) => {
        if (!current) return;
        // A failed reload keeps the sources it showed.
        setSources((previous) => previous ?? []);
        if (!intakeNotConfigured(err)) onError(err, "could not list the pull sources");
      },
    );
    return () => {
      current = false;
    };
  }, [session, version, onError]);

  // A run finishes on the router: reload until no source is due or running.
  useEffect(() => {
    if (sources === null || !sources.some((source) => active(source, Date.now()))) return;
    const timer = setTimeout(() => setVersion((value) => value + 1), SOURCES_POLL_MS);
    return () => clearTimeout(timer);
  }, [sources]);

  const sync = async (sourceId: string) => {
    setBusy(true);
    onStart();
    try {
      await syncIntakeSource(session, sourceId);
      onNotice(`${sourceId}: sync scheduled`);
    } catch (err) {
      onError(err, "could not start the sync");
      if (sessionExpired(session, err)) return;
    } finally {
      setBusy(false);
    }
    setVersion((value) => value + 1);
  };

  if (sources === null || sources.length === 0) return null;
  const canReview = hasScope(session, "review");
  return (
    <Section title="Pull sources" icon={CloudDownload} testId="intake-sources">
      <ul aria-label="Pull sources" className="flex flex-col divide-y divide-line">
        {sources.map((source) => (
          <SourceRow
            key={source.source_id}
            source={source}
            busy={busy}
            canReview={canReview}
            onShowHeld={onShowHeld}
            onSync={(sourceId) => {
              sync(sourceId).catch(() => undefined);
            }}
          />
        ))}
      </ul>
    </Section>
  );
}
