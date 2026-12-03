import { useEffect, useMemo, useState } from "react";
import type { QuarantineItemSummary } from "../lib/types";
import {
  formatBytes,
  formatTime,
  KIND_LABEL,
  REASON_LABEL,
  REASON_STYLE,
  shortId,
  STATUS_LABEL,
  STATUS_STYLE,
  timeAgo,
  writerLabel,
} from "../lib/format";
import { summarize, summaryLine } from "../lib/itemSummary";

interface Props {
  readonly items: QuarantineItemSummary[];
  readonly total: number;
  readonly selectedId: string | null;
  readonly loadingMore: boolean;
  readonly emptyText?: string;
  // Present when bulk review is allowed (review token or host session).
  readonly bulk?: {
    readonly selected: ReadonlySet<string>;
    readonly onChange: (next: ReadonlySet<string>) => void;
  };
  readonly onSelect: (item: QuarantineItemSummary) => void;
  readonly onNavigate?: (item: QuarantineItemSummary) => void;
  readonly onLoadMore: () => void;
}

type SortOrder = "oldest" | "newest";

// Bulk actions apply to one reason and writer at a time.
export function groupKey(item: QuarantineItemSummary): string {
  return `${item.kind}\u0000${item.reason}\u0000${item.writer_id ?? ""}`;
}

function groupLabel(item: QuarantineItemSummary): string {
  return `${KIND_LABEL[item.kind]} · ${REASON_LABEL[item.reason]} · ${writerLabel(item)}`;
}

function Badge({ text, style, title }: Readonly<{ text: string; style: string; title?: string }>) {
  return (
    <span title={title} className={`inline-block whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] ${style}`}>
      {text}
    </span>
  );
}

function ReviewHistory({ item }: Readonly<{ item: QuarantineItemSummary }>) {
  const parts: string[] = [];
  if (item.postpone_count > 0) parts.push(`postponed ×${item.postpone_count}`);
  if (item.requarantine_count > 0) {
    // A security event is one record for each group of equal events; the count is its repeats.
    parts.push(
      item.kind === "security_event"
        ? `seen ×${item.requarantine_count + 1}, last ${formatTime(item.updated_at)}`
        : `requarantined ×${item.requarantine_count}`,
    );
  }
  if (parts.length === 0) return null;
  return <span className="whitespace-nowrap text-[11px] text-zinc-500">{parts.join(", ")}</span>;
}

// Shows the short ID, or the whole ID with full, and copies the whole ID.
export function CopyId({ id, full = false }: Readonly<{ id: string; full?: boolean }>) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = (event: React.MouseEvent) => {
    event.stopPropagation();
    navigator.clipboard
      .writeText(id)
      .then(() => setState("copied"))
      .catch(() => setState("failed"));
  };
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className={full ? "mono break-all" : "mono whitespace-nowrap"} title={id}>
        {full ? id : shortId(id)}
      </span>
      <button
        type="button"
        onClick={copy}
        aria-label={`copy ID ${id}`}
        className="rounded border border-zinc-700 px-1 text-[10px] text-zinc-400 hover:bg-zinc-800"
      >
        {state === "idle" ? "copy" : state}
      </button>
    </span>
  );
}

function isEditable(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLElement &&
    (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
  );
}

function unique(values: Array<string | undefined>): string[] {
  return [...new Set(values.filter((value): value is string => value !== undefined))].sort((a, b) =>
    a.localeCompare(b),
  );
}

export function QueueView({
  items,
  total,
  selectedId,
  loadingMore,
  emptyText = "Nothing to review.",
  bulk,
  onSelect,
  onNavigate,
  onLoadMore,
}: Props) {
  const [kind, setKind] = useState("");
  const [reason, setReason] = useState("");
  const [writer, setWriter] = useState("");
  const [order, setOrder] = useState<SortOrder>("oldest");
  const [grouped, setGrouped] = useState(true);

  const visible = useMemo(() => {
    const filtered = items.filter(
      (item) =>
        (kind === "" || item.kind === kind) &&
        (reason === "" || item.reason === reason) &&
        (writer === "" || writerLabel(item) === writer),
    );
    const direction = order === "oldest" ? 1 : -1;
    filtered.sort((a, b) => direction * a.created_at.localeCompare(b.created_at));
    if (!grouped) return filtered;
    // Keep groups in order of their first item, items in age order within a group.
    const groups = new Map<string, QuarantineItemSummary[]>();
    for (const item of filtered) {
      const key = groupKey(item);
      groups.set(key, [...(groups.get(key) ?? []), item]);
    }
    return [...groups.values()].flat();
  }, [items, kind, reason, writer, order, grouped]);

  const groupCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of visible) counts.set(groupKey(item), (counts.get(groupKey(item)) ?? 0) + 1);
    return counts;
  }, [visible]);

  useEffect(() => {
    const navigate = onNavigate;
    if (!navigate) return;
    const onKey = (event: KeyboardEvent) => {
      if (isEditable(event.target) || event.altKey || event.ctrlKey || event.metaKey) return;
      const step = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[event.key];
      if (step === undefined || visible.length === 0) return;
      event.preventDefault();
      const index = visible.findIndex((item) => item.quarantine_id === selectedId);
      let next = index + step;
      if (index === -1) next = step > 0 ? 0 : visible.length - 1;
      const item = visible[Math.min(Math.max(next, 0), visible.length - 1)];
      if (!item) return;
      navigate(item);
      document.querySelector(`[data-row-id="${CSS.escape(item.quarantine_id)}"]`)?.scrollIntoView({ block: "nearest" });
    };
    globalThis.addEventListener("keydown", onKey);
    return () => globalThis.removeEventListener("keydown", onKey);
  }, [visible, selectedId, onNavigate]);

  if (items.length === 0) {
    return (
      <div data-testid="queue-empty" className="rounded-xl border border-zinc-800 bg-zinc-900/60 px-4 py-10 text-center text-sm text-zinc-500">
        {emptyText}
      </div>
    );
  }

  const firstSelected = bulk ? items.find((item) => bulk.selected.has(item.quarantine_id)) : undefined;
  const bulkGroup = firstSelected ? groupKey(firstSelected) : null;
  const canBulk = (item: QuarantineItemSummary) => bulkGroup === null || groupKey(item) === bulkGroup;
  const toggle = (item: QuarantineItemSummary) => {
    if (!bulk) return;
    const next = new Set(bulk.selected);
    if (next.has(item.quarantine_id)) next.delete(item.quarantine_id);
    else next.add(item.quarantine_id);
    bulk.onChange(next);
  };
  const selectGroup = (key: string) => {
    if (!bulk) return;
    bulk.onChange(new Set(visible.filter((item) => groupKey(item) === key).map((item) => item.quarantine_id)));
  };

  // Other groups cannot join the selection. The table says so; a tooltip alone is easy to miss.
  const bulkLocked = bulkGroup !== null && visible.some((item) => !canBulk(item));
  // The group header already shows the kind, the reason, and the writer.
  const columns = (bulk ? 1 : 0) + (grouped ? 3 : 4);

  const select = (label: string, value: string, set: (value: string) => void, options: Array<[string, string]>) => (
    <label className="flex items-center gap-1.5 text-xs text-zinc-400">
      {label}
      <select
        value={value}
        onChange={(event) => set(event.target.value)}
        aria-label={`filter by ${label.toLowerCase()}`}
        className="rounded-md border border-zinc-700 bg-zinc-950 px-1.5 py-1 text-xs text-zinc-200"
      >
        <option value="">all</option>
        {options.map(([optionValue, optionLabel]) => (
          <option key={optionValue} value={optionValue}>
            {optionLabel}
          </option>
        ))}
      </select>
    </label>
  );

  return (
    <div data-testid="queue" className="min-w-0">
      <div className="mb-2 flex flex-wrap items-center gap-3">
        <span className="text-xs text-zinc-500">
          {visible.length === items.length ? `${items.length}` : `${visible.length} of ${items.length}`} shown / {total} in this list
        </span>
        {select("Kind", kind, setKind, unique(items.map((item) => item.kind)).map((value) => [value, KIND_LABEL[value as QuarantineItemSummary["kind"]]]))}
        {select("Reason", reason, setReason, unique(items.map((item) => item.reason)).map((value) => [value, REASON_LABEL[value as QuarantineItemSummary["reason"]]]))}
        {select("Writer", writer, setWriter, unique(items.map((item) => writerLabel(item))).map((value) => [value, value]))}
        <label className="flex items-center gap-1.5 text-xs text-zinc-400">
          <span>Age</span>
          <select
            value={order}
            onChange={(event) => setOrder(event.target.value as SortOrder)}
            aria-label="sort by age"
            className="rounded-md border border-zinc-700 bg-zinc-950 px-1.5 py-1 text-xs text-zinc-200"
          >
            <option value="oldest">oldest first</option>
            <option value="newest">newest first</option>
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-xs text-zinc-400">
          <input type="checkbox" checked={grouped} onChange={(event) => setGrouped(event.target.checked)} />
          <span>Group by kind, reason and writer</span>
        </label>
        {onNavigate && <span className="ml-auto hidden text-[11px] text-zinc-600 md:inline">↑/↓ or j/k to move</span>}
      </div>

      {bulkLocked && (
        <p data-testid="bulk-scope-note" className="mb-2 rounded-lg border border-zinc-800 bg-zinc-900/60 px-3 py-1.5 text-xs text-zinc-400">
          Bulk review takes one kind, reason, and writer at a time, so the checkboxes of the other items are off.
          {grouped && " Use \"select group\" to change to another group."} Clear the selection to select other items.
        </p>
      )}

      {/* Desktop table */}
      <div className="hidden overflow-x-auto rounded-xl border border-zinc-800 md:block">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-900 text-xs uppercase tracking-wide text-zinc-500">
            <tr>
              {bulk && <th className="w-8 px-3 py-2"><span className="sr-only">select</span></th>}
              <th className="px-3 py-2">Item</th>
              {!grouped && <th className="px-3 py-2">Reason</th>}
              <th className="px-3 py-2">Age</th>
              <th className="px-3 py-2">Size</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800 bg-zinc-900/40">
            {visible.map((item, index) => {
              const key = groupKey(item);
              const previous = visible[index - 1];
              const firstOfGroup = grouped && (previous === undefined || groupKey(previous) !== key);
              const selected = selectedId === item.quarantine_id;
              return [
                firstOfGroup && (
                  <tr key={`group-${key}`} data-testid="queue-group" className="bg-zinc-950/80">
                    <td colSpan={columns} className="px-3 py-1.5 text-xs text-zinc-400">
                      <span className="font-medium text-zinc-300">{groupLabel(item)}</span> ({groupCounts.get(key)})
                      {bulk && (
                        <button
                          type="button"
                          onClick={() => selectGroup(key)}
                          className="ml-3 rounded border border-zinc-700 px-1.5 text-[11px] text-zinc-300 hover:bg-zinc-800"
                        >
                          select group
                        </button>
                      )}
                    </td>
                  </tr>
                ),
                <tr
                  key={item.quarantine_id}
                  onClick={() => onSelect(item)}
                  data-testid={`row-${item.quarantine_id}`}
                  data-row-id={item.quarantine_id}
                  aria-selected={selected}
                  className={`cursor-pointer transition hover:bg-zinc-800/60 ${
                    selected ? "bg-sky-500/10 outline outline-1 -outline-offset-1 outline-sky-500/60" : ""
                  }`}
                >
                  {bulk && (
                    <td className="px-3 py-2" onClick={(event) => event.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={`select ${item.quarantine_id} for bulk review`}
                        checked={bulk.selected.has(item.quarantine_id)}
                        disabled={!canBulk(item)}
                        title={canBulk(item) ? "" : "bulk review takes one kind, reason, and writer at a time"}
                        onChange={() => toggle(item)}
                      />
                    </td>
                  )}
                  <td className="px-3 py-2 text-xs text-zinc-300" title={item.quarantine_id}>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span data-testid="queue-summary" className="break-words">
                        {summaryLine(summarize(item), !grouped)}
                      </span>
                      {item.status !== "pending" && (
                        <Badge text={STATUS_LABEL[item.status]} title={item.status} style={STATUS_STYLE[item.status]} />
                      )}
                      <ReviewHistory item={item} />
                    </div>
                  </td>
                  {!grouped && (
                    <td className="px-3 py-2">
                      <Badge text={REASON_LABEL[item.reason]} title={item.reason} style={REASON_STYLE[item.reason]} />
                    </td>
                  )}
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-zinc-400" title={formatTime(item.created_at)}>
                    {timeAgo(item.created_at)}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-zinc-500">{formatBytes(item.encrypted_bytes)}</td>
                </tr>,
              ];
            })}
          </tbody>
        </table>
      </div>

      {/* Mobile cards */}
      <div className="flex flex-col gap-2 md:hidden">
        {visible.map((item) => (
          <button
            key={item.quarantine_id}
            onClick={() => onSelect(item)}
            data-testid={`card-${item.quarantine_id}`}
            className={`rounded-xl border p-3 text-left transition active:bg-zinc-800 ${
              selectedId === item.quarantine_id
                ? "border-sky-500/50 bg-zinc-800/70"
                : "border-zinc-800 bg-zinc-900/60"
            }`}
          >
            <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
              <Badge text={REASON_LABEL[item.reason]} style={REASON_STYLE[item.reason]} />
              {item.status !== "pending" && <Badge text={STATUS_LABEL[item.status]} style={STATUS_STYLE[item.status]} />}
              <span className="ml-auto text-[11px] text-zinc-500" title={formatTime(item.created_at)}>
                {timeAgo(item.created_at)}
              </span>
            </div>
            <div className="break-words text-xs text-zinc-300" title={item.quarantine_id}>
              {summaryLine(summarize(item))}
            </div>
            <ReviewHistory item={item} />
          </button>
        ))}
      </div>

      {items.length < total && (
        <button
          type="button"
          onClick={onLoadMore}
          disabled={loadingMore}
          data-testid="load-more"
          className="mt-3 w-full rounded-lg border border-zinc-700 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800 disabled:opacity-40"
        >
          {loadingMore ? "Loading..." : `Load more (${total - items.length} remaining)`}
        </button>
      )}
    </div>
  );
}
