import type { CapacityBucket, QuarantinePrincipalUsage, QuarantineStats } from "../lib/types";
import { BUCKET_LABEL, BUCKETS, formatBytes } from "../lib/format";

interface Props {
  readonly stats: QuarantineStats;
  // Reviewable items in each list; undefined until loaded.
  readonly counts?: Partial<Record<CapacityBucket, number>>;
  readonly active?: CapacityBucket;
  readonly onSelectBucket?: (bucket: CapacityBucket) => void;
}

function usageTone(pending: number, limit: number | undefined): string {
  if (limit === undefined) return "border-zinc-700 text-zinc-300";
  if (pending >= limit) return "border-red-500/50 bg-red-500/10 text-red-200";
  if (pending >= limit * 0.8) return "border-amber-500/50 bg-amber-500/10 text-amber-200";
  return "border-zinc-700 text-zinc-300";
}

function principalLabel(entry: QuarantinePrincipalUsage): string {
  return entry.unknown_writer ? "unknown writers" : (entry.principal_id ?? "-");
}

function UsageChips({ stats, bucket }: Readonly<{ stats: QuarantineStats; bucket: CapacityBucket }>) {
  const capacity = stats.capacity;
  if (!capacity) return null;
  if (bucket === "security") {
    const { security_event_identities: used, security_event_identity_limit: limit } = capacity;
    return (
      <div className="flex flex-wrap gap-1.5" data-testid="usage">
        <span className={`mono rounded-md border px-2 py-0.5 text-xs ${usageTone(used, limit)}`} title="stored security-event identities against their limit">
          identities {used}/{limit}
        </span>
      </div>
    );
  }
  const entries = capacity.principals.filter((entry) => entry.bucket === bucket);
  if (entries.length === 0) return null;
  const what = bucket === "write" ? "blocked writes" : "blocked reads";
  return (
    <div className="flex flex-wrap gap-1.5" data-testid="usage">
      {entries.map((entry) => (
        <span
          key={principalLabel(entry)}
          title={`pending ${what} for ${principalLabel(entry)} against its cap`}
          className={`mono rounded-md border px-2 py-0.5 text-xs ${usageTone(entry.pending_items, entry.limit)}`}
        >
          {principalLabel(entry)} {entry.pending_items}/{entry.limit ?? "∞"}
        </span>
      ))}
    </div>
  );
}

export function StatsBar({ stats, counts = {}, active, onSelectBucket }: Props) {
  const waiting: Array<{ label: string; value: string; tone?: string }> = [
    { label: "Postponed", value: String(stats.postponed_items) },
    {
      label: "Stuck",
      value: String(stats.review_side_effect_started_items + stats.review_side_effect_completed_items),
      tone: "text-amber-300",
    },
  ];
  const totals: Array<{ label: string; value: string; tone?: string }> = [
    { label: "Total", value: String(stats.total_items) },
    { label: "Encrypted", value: formatBytes(stats.encrypted_bytes) },
    { label: "Events", value: String(stats.event_count) },
  ];
  return (
    <div className="flex flex-col gap-2" data-testid="stats">
      <div className="flex flex-wrap items-stretch gap-2">
        <div className="rounded-xl border border-sky-500/40 bg-sky-500/10 px-4 py-2">
          <div className="text-[11px] uppercase tracking-wide text-sky-300">Pending</div>
          <div className="mono text-2xl font-semibold text-sky-200" data-testid="pending">
            {stats.pending_items}
          </div>
        </div>
        {onSelectBucket && (
          <div role="tablist" aria-label="review lists" className="flex flex-wrap gap-2">
            {BUCKETS.map((bucket) => (
              <button
                key={bucket}
                type="button"
                role="tab"
                aria-selected={active === bucket}
                data-testid={`tab-${bucket}`}
                onClick={() => onSelectBucket(bucket)}
                className={`rounded-xl border px-4 py-2 text-left transition ${
                  active === bucket
                    ? "border-sky-500/60 bg-zinc-800 text-zinc-100"
                    : "border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:bg-zinc-800/60"
                }`}
              >
                <div className="text-[11px] uppercase tracking-wide">{BUCKET_LABEL[bucket]}</div>
                <div className="mono text-lg font-semibold">{counts[bucket] ?? "…"}</div>
              </button>
            ))}
          </div>
        )}
        <dl className="ml-auto flex flex-wrap items-center gap-x-4 gap-y-1 self-center text-xs">
          {waiting.map((card) => (
            <div key={card.label} className="flex gap-1.5">
              <dt className="text-zinc-500">{card.label}</dt>
              <dd className={`mono ${card.tone ?? "text-zinc-300"}`}>{card.value}</dd>
            </div>
          ))}
          {/* Review outcomes. "Blocked" and "Allowed" read like the list tabs, so the names differ. */}
          <div className="flex gap-1.5" data-testid="reviewed">
            <dt className="text-zinc-500">Reviewed:</dt>
            <dd className="mono text-zinc-500">
              <span className="text-emerald-300" title="reviewed_allowed: approved into memory, kept, or reported as a false positive">
                kept {stats.reviewed_allowed_items}
              </span>
              {" / "}
              <span className="text-red-300" title="reviewed_blocked: rejected, invalidated, dismissed, or confirmed as blocked">
                dropped {stats.reviewed_blocked_items}
              </span>
            </dd>
          </div>
          {totals.map((card) => (
            <div key={card.label} className="flex gap-1.5">
              <dt className="text-zinc-500">{card.label}</dt>
              <dd className={`mono ${card.tone ?? "text-zinc-300"}`}>{card.value}</dd>
            </div>
          ))}
        </dl>
      </div>
      {active && <UsageChips stats={stats} bucket={active} />}
    </div>
  );
}
