import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, CircleCheck, Clock, Database, Filter, Lock, LockOpen, Repeat, X } from "lucide-react";
import type { QuarantineItemSummary, QuarantineKind, ReviewReason } from "../lib/types";
import { MAX_BULK_ITEMS } from "../lib/api";
import { formatBytes, formatTime, KIND_LABEL, REASON_LABEL, REASON_TONE, sentence, shortId, STATUS_LABEL, timeAgo, writerLabel } from "../lib/format";
import { expiresInDays, lastSeen, repeatText, rowText } from "../lib/itemSummary";
import { pairedEventIds } from "../lib/responseView";
import { Button, CARD, Chip, Segmented } from "./ui";

// The list of one review list: a status toggle, filters as chips, groups by
// reason and writer, and rows with the facts that tell items apart.

export type QueueStatus = "pending" | "postponed" | "action";

interface Props {
  readonly items: readonly QuarantineItemSummary[];
  readonly total: number;
  readonly selectedId: string | null;
  readonly loadingMore: boolean;
  readonly emptyText?: string;
  readonly status: QueueStatus;
  // Items in each status of this list; "action" shows only when it has items.
  readonly statusCounts: Partial<Record<QueueStatus, number>>;
  readonly onStatus: (status: QueueStatus) => void;
  // Server filter: only the items that pass the current rules.
  readonly wouldPass: boolean;
  readonly onWouldPass: (next: boolean) => void;
  // Two-line rows, for the split view and narrow screens.
  readonly compact: boolean;
  // Titles of the items decrypted in this tab.
  readonly decryptedTitles: ReadonlyMap<string, string>;
  // The expiry chip shows inside this many days.
  readonly expiryWindowDays: number;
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
// Rows shown per group before "Show N more".
const GROUP_ROWS = 10;

// Bulk actions apply to one kind, reason and writer at a time.
export function groupKey(item: QuarantineItemSummary): string {
  return `${item.kind}\u0000${item.reason}\u0000${item.writer_id ?? ""}`;
}

// The items a "Select group" takes: the oldest ones, up to the bulk limit.
export function groupSelection(items: readonly QuarantineItemSummary[], key: string): string[] {
  return items
    .filter((item) => groupKey(item) === key)
    .sort((a, b) => a.created_at.localeCompare(b.created_at))
    .slice(0, MAX_BULK_ITEMS)
    .map((item) => item.quarantine_id);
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
        className="rounded border border-line px-1 text-[10px] text-muted hover:bg-raised"
      >
        {state === "idle" ? "copy" : state}
      </button>
    </span>
  );
}

// Single-key shortcuts stop while the user types or while a dialog is open:
// a key must not act on the list or the item behind a dialog.
export function shortcutsOff(event: KeyboardEvent): boolean {
  const target = event.target;
  return (
    event.altKey ||
    event.ctrlKey ||
    event.metaKey ||
    document.querySelector('[aria-modal="true"]') !== null ||
    (target instanceof HTMLElement && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)))
  );
}

function unique(values: Array<string | undefined>): string[] {
  return [...new Set(values.filter((value): value is string => value !== undefined))].sort((a, b) => a.localeCompare(b));
}

interface Filters {
  readonly kind: string;
  readonly reason: string;
  readonly writer: string;
}

const NO_FILTERS: Filters = { kind: "", reason: "", writer: "" };

const SELECT_CLASS = "rounded-md border border-line bg-card px-2 py-1 text-sm text-fg";

function MenuSelect({ label, value, onChange, options }: Readonly<{
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<[string, string]>;
}>) {
  return (
    <label className="flex items-center gap-1.5 rounded-lg border border-line bg-card py-0.5 pl-2.5 pr-1 text-sm text-muted">
      {label}
      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-label={`${label.toLowerCase()} by`}
        className="rounded-md bg-transparent py-1 font-medium text-fg outline-none"
      >
        {options.map(([optionValue, optionLabel]) => (
          <option key={optionValue} value={optionValue}>
            {optionLabel}
          </option>
        ))}
      </select>
    </label>
  );
}

interface FilterMenuProps {
  readonly items: readonly QuarantineItemSummary[];
  readonly filters: Filters;
  readonly onFilters: (next: Filters) => void;
  readonly wouldPass: boolean;
  readonly onWouldPass: (next: boolean) => void;
}

function FilterMenu({ items, filters, onFilters, wouldPass, onWouldPass }: FilterMenuProps) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => {
      if (!box.current?.contains(event.target as Node)) setOpen(false);
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", close);
    globalThis.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("mousedown", close);
      globalThis.removeEventListener("keydown", escape);
    };
  }, [open]);
  const active = (wouldPass ? 1 : 0) + Object.values(filters).filter((value) => value !== "").length;
  const select = (label: string, key: keyof Filters, options: Array<[string, string]>) => (
    <label className="flex flex-col gap-1 text-xs text-muted">
      {label}
      <select
        value={filters[key]}
        onChange={(event) => onFilters({ ...filters, [key]: event.target.value })}
        aria-label={`filter by ${label.toLowerCase()}`}
        className={SELECT_CLASS}
      >
        <option value="">All</option>
        {options.map(([value, text]) => (
          <option key={value} value={value}>
            {text}
          </option>
        ))}
      </select>
    </label>
  );
  const reasons = unique(items.map((item) => item.reason)) as ReviewReason[];
  return (
    <div ref={box} className="relative">
      <Button tone="secondary" size="md" icon={Filter} aria-expanded={open} data-testid="filter-open" onClick={() => setOpen(!open)}>
        Filter{active > 0 && <span className="text-brand-fg">{active}</span>}
      </Button>
      {open && (
        <div className={`${CARD} absolute left-0 top-full z-20 mt-1 flex w-64 flex-col gap-3 p-3 shadow-xl`} data-testid="filter-menu">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={wouldPass} onChange={() => onWouldPass(!wouldPass)} data-testid="clean-only" />
            <span>Passes the current rules</span>
          </label>
          {select("Kind", "kind", unique(items.map((item) => item.kind)).map((value) => [value, sentence(KIND_LABEL[value as QuarantineKind])]))}
          {select("Reason", "reason", unique(reasons.map((reason) => REASON_LABEL[reason])).map((label) => [label, sentence(label)]))}
          {select("Writer", "writer", unique(items.map((item) => writerLabel(item))).map((value) => [value, value]))}
        </div>
      )}
    </div>
  );
}

function FilterChip({ label, onRemove }: Readonly<{ label: string; onRemove: () => void }>) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-brand/40 bg-brand/12 py-0.5 pl-2.5 pr-1 text-xs font-medium text-brand-fg">
      {label}
      <button type="button" aria-label={`remove filter ${label}`} onClick={onRemove} className="rounded-full p-0.5 hover:bg-brand/20">
        <X aria-hidden="true" className="size-3" />
      </button>
    </span>
  );
}

function Flags({ item, expiryWindowDays }: Readonly<{ item: QuarantineItemSummary; expiryWindowDays: number }>) {
  const days = expiresInDays(item, expiryWindowDays);
  const repeat = repeatText(item);
  const flags: ReactNode[] = [];
  if (item.reevaluation?.would_pass) {
    flags.push(
      <Chip key="pass" tone="ok" icon={CircleCheck} testId="flag-passes">
        Passes current rules
      </Chip>,
    );
  }
  const last = lastSeen(item);
  if (repeat) {
    flags.push(
      <Chip key="repeat" icon={Repeat} title={last ? `last ${formatTime(last)}` : undefined}>
        {last ? `${repeat} · last ${timeAgo(last)}` : repeat}
      </Chip>,
    );
  }
  if (item.status !== "pending" && item.status !== "postponed") {
    flags.push(<Chip key="status" tone="warn" title={item.status}>{sentence(STATUS_LABEL[item.status])}</Chip>);
  }
  if (days !== null) {
    flags.push(
      <Chip key="expiry" tone="warn" icon={Clock} title={item.expires_at ? `expires ${formatTime(item.expires_at)}` : undefined}>
        {days === 0 ? "Expires today" : `Expires in ${days}d`}
      </Chip>,
    );
  }
  return <>{flags}</>;
}

interface RowProps {
  readonly item: QuarantineItemSummary;
  readonly selected: boolean;
  readonly compact: boolean;
  readonly grouped: boolean;
  readonly title: string | undefined;
  readonly expiryWindowDays: number;
  readonly bulk: { readonly checked: boolean; readonly enabled: boolean; readonly onToggle: () => void } | null;
  readonly onSelect: () => void;
}

function Row({ item, selected, compact, grouped, title, expiryWindowDays, bulk, onSelect }: RowProps) {
  const LockIcon = title === undefined ? Lock : LockOpen;
  const age = (
    <span title={formatTime(item.created_at)} className="whitespace-nowrap">
      {timeAgo(item.created_at)}
    </span>
  );
  const size = <span className="whitespace-nowrap">{formatBytes(item.encrypted_bytes)}</span>;
  return (
    <li
      data-testid={`row-${item.quarantine_id}`}
      data-row-id={item.quarantine_id}
      data-selected={selected}
      className={`flex items-start gap-3 border-t border-line px-3 transition first:border-t-0 ${
        selected ? "bg-brand/10 outline outline-1 -outline-offset-1 outline-brand/60" : "hover:bg-raised"
      }`}
    >
      {bulk && (
        <input
          type="checkbox"
          aria-label={`select ${item.quarantine_id} for bulk review`}
          checked={bulk.checked}
          disabled={!bulk.enabled}
          title={bulk.enabled ? "" : "Bulk review takes one group at a time"}
          onChange={bulk.onToggle}
          className="mt-3.5 size-4 shrink-0"
        />
      )}
      <button
        type="button"
        onClick={onSelect}
        aria-current={selected}
        title={item.quarantine_id}
        className={`flex min-w-0 flex-1 gap-x-3 py-2.5 text-left ${compact ? "flex-col gap-y-1" : "flex-wrap items-center"}`}
      >
        <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
          <LockIcon aria-hidden="true" className={`size-4 shrink-0 ${title === undefined ? "text-muted" : "text-ok-fg"}`} />
          <span data-testid="queue-summary" className={`min-w-0 break-words text-sm ${title === undefined && !item.audit_summary ? "text-muted" : "font-medium"}`}>
            {rowText(item, title)}
          </span>
          {!grouped && <Chip tone={REASON_TONE[item.reason]} title={item.reason}>{sentence(REASON_LABEL[item.reason])}</Chip>}
          {!compact && <Flags item={item} expiryWindowDays={expiryWindowDays} />}
        </span>
        {compact ? (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1 pl-6 text-xs text-muted">
            <Flags item={item} expiryWindowDays={expiryWindowDays} />
            {!grouped && <span>{writerLabel(item)}</span>}
            {age}
            <span aria-hidden="true">·</span>
            {size}
          </span>
        ) : (
          <span className="flex items-center gap-6 text-sm text-muted">
            {!grouped && <span>{writerLabel(item)}</span>}
            <span className="w-16 text-right">{age}</span>
            <span className="w-16 text-right">{size}</span>
          </span>
        )}
      </button>
    </li>
  );
}

interface Group {
  readonly key: string;
  readonly items: QuarantineItemSummary[];
}

function bankText(items: readonly QuarantineItemSummary[]): string | null {
  const banks = unique(items.map((item) => item.bank_id ?? item.source_bank));
  if (banks.length === 0) return null;
  return banks.length === 1 ? (banks[0] ?? null) : `${banks.length} banks`;
}

export function QueueView({
  items,
  total,
  selectedId,
  loadingMore,
  emptyText = "Nothing to review.",
  status,
  statusCounts,
  onStatus,
  wouldPass,
  onWouldPass,
  compact,
  decryptedTitles,
  expiryWindowDays,
  bulk,
  onSelect,
  onNavigate,
  onLoadMore,
}: Props) {
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [order, setOrder] = useState<SortOrder>("oldest");
  const [grouped, setGrouped] = useState(true);
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(new Set());
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());

  // The reason records of older blocked reads fold under their blocked content.
  const paired = useMemo(() => pairedEventIds(items), [items]);
  const [showPaired, setShowPaired] = useState(false);
  const filtered = useMemo(() => {
    const list = items.filter(
      (item) =>
        (showPaired || !paired.has(item.quarantine_id)) &&
        (filters.kind === "" || item.kind === filters.kind) &&
        (filters.reason === "" || REASON_LABEL[item.reason] === filters.reason) &&
        (filters.writer === "" || writerLabel(item) === filters.writer),
    );
    const direction = order === "oldest" ? 1 : -1;
    return list.sort((a, b) => direction * a.created_at.localeCompare(b.created_at));
  }, [items, filters, order, paired, showPaired]);

  // Groups in order of their first item; items in age order within a group.
  const groups = useMemo<Group[]>(() => {
    if (!grouped) return [{ key: "", items: filtered }];
    const byKey = new Map<string, QuarantineItemSummary[]>();
    for (const item of filtered) byKey.set(groupKey(item), [...(byKey.get(groupKey(item)) ?? []), item]);
    return [...byKey].map(([key, members]) => ({ key, items: members }));
  }, [filtered, grouped]);

  // The rows on screen, in order, for j/k.
  const shown = useMemo(
    () =>
      groups.flatMap((group) => {
        if (grouped && collapsed.has(group.key)) return [];
        return grouped && !expanded.has(group.key) ? group.items.slice(0, GROUP_ROWS) : group.items;
      }),
    [groups, grouped, collapsed, expanded],
  );

  const firstSelected = bulk ? items.find((item) => bulk.selected.has(item.quarantine_id)) : undefined;
  const bulkGroup = firstSelected ? groupKey(firstSelected) : null;

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (shortcutsOff(event)) return;
      if (event.key === "x" && bulk && selectedId !== null) {
        const item = items.find((entry) => entry.quarantine_id === selectedId);
        if (!item || (bulkGroup !== null && groupKey(item) !== bulkGroup)) return;
        event.preventDefault();
        const next = new Set(bulk.selected);
        if (next.has(selectedId)) next.delete(selectedId);
        else next.add(selectedId);
        bulk.onChange(next);
        return;
      }
      const step = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[event.key];
      if (!onNavigate || step === undefined || shown.length === 0) return;
      event.preventDefault();
      const index = shown.findIndex((item) => item.quarantine_id === selectedId);
      let next = index + step;
      if (index === -1) next = step > 0 ? 0 : shown.length - 1;
      const item = shown[Math.min(Math.max(next, 0), shown.length - 1)];
      if (!item) return;
      onNavigate(item);
      document.querySelector(`[data-row-id="${CSS.escape(item.quarantine_id)}"]`)?.scrollIntoView({ block: "nearest" });
    };
    globalThis.addEventListener("keydown", onKey);
    return () => globalThis.removeEventListener("keydown", onKey);
  }, [shown, selectedId, onNavigate, bulk, bulkGroup, items]);

  const toggle = (item: QuarantineItemSummary) => {
    if (!bulk) return;
    const next = new Set(bulk.selected);
    if (next.has(item.quarantine_id)) next.delete(item.quarantine_id);
    else next.add(item.quarantine_id);
    bulk.onChange(next);
  };
  const toggleGroup = (group: Group) => {
    if (!bulk) return;
    const all = group.items.every((item) => bulk.selected.has(item.quarantine_id)) || group.items.filter((item) => bulk.selected.has(item.quarantine_id)).length >= MAX_BULK_ITEMS;
    bulk.onChange(all ? new Set() : new Set(groupSelection(group.items, group.key)));
  };
  const flip = (set: ReadonlySet<string>, key: string): Set<string> => {
    const next = new Set(set);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return next;
  };

  const statusOptions: Array<{ value: QueueStatus; label: string; count?: number }> = [
    { value: "pending", label: "Pending", count: statusCounts.pending },
    { value: "postponed", label: "Postponed", count: statusCounts.postponed },
  ];
  if ((statusCounts.action ?? 0) > 0 || status === "action") {
    statusOptions.push({ value: "action", label: "Needs action", count: statusCounts.action });
  }
  const chips: Array<{ label: string; onRemove: () => void }> = [];
  if (wouldPass) chips.push({ label: "Passes current rules", onRemove: () => onWouldPass(false) });
  if (filters.kind) chips.push({ label: `Kind: ${KIND_LABEL[filters.kind as QuarantineKind]}`, onRemove: () => setFilters({ ...filters, kind: "" }) });
  if (filters.reason) chips.push({ label: `Reason: ${filters.reason}`, onRemove: () => setFilters({ ...filters, reason: "" }) });
  if (filters.writer) chips.push({ label: `Writer: ${filters.writer}`, onRemove: () => setFilters({ ...filters, writer: "" }) });

  const toolbar = (
    <div className="flex flex-wrap items-center gap-2">
      <Segmented label="status" value={status} options={statusOptions} onChange={onStatus} />
      <FilterMenu items={items} filters={filters} onFilters={setFilters} wouldPass={wouldPass} onWouldPass={onWouldPass} />
      {chips.map((chip) => (
        <FilterChip key={chip.label} label={chip.label} onRemove={chip.onRemove} />
      ))}
      {!compact && (
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <MenuSelect label="Group" value={grouped ? "group" : "none"} onChange={(value) => setGrouped(value === "group")} options={[["group", "Reason, writer"], ["none", "None"]]} />
          <MenuSelect label="Sort" value={order} onChange={(value) => setOrder(value as SortOrder)} options={[["oldest", "Oldest first"], ["newest", "Newest first"]]} />
        </div>
      )}
    </div>
  );

  if (items.length === 0) {
    return (
      <div data-testid="queue" className="flex min-w-0 flex-col gap-3">
        {toolbar}
        <div data-testid="queue-empty" className={`${CARD} px-4 py-12 text-center text-sm text-muted`}>
          {emptyText}
        </div>
      </div>
    );
  }

  return (
    <div data-testid="queue" className="flex min-w-0 flex-col gap-3">
      {toolbar}
      {paired.size > 0 && (
        <p data-testid="paired-events" className="text-sm text-muted">
          {showPaired ? `${paired.size} reason records of older blocked reads are in the list.` : `${paired.size} reason records of older blocked reads are folded under their blocked content.`}{" "}
          <button type="button" onClick={() => setShowPaired(!showPaired)} className="font-medium text-brand-fg hover:underline">
            {showPaired ? "Fold them" : "Show them"}
          </button>
        </p>
      )}
      {bulkGroup !== null && groups.length > 1 && (
        <p data-testid="bulk-scope-note" className="text-xs text-muted">
          Bulk review takes one group at a time: one kind, reason, and writer. Clear the selection to pick another group.
        </p>
      )}
      <p className="sr-only" aria-live="polite">
        {filtered.length === items.length ? `${items.length}` : `${filtered.length} of ${items.length}`} shown / {total} in this list
      </p>
      <div className={`${CARD} overflow-hidden`}>
        {groups.map((group) => {
          const first = group.items[0];
          if (!first) return null;
          const isCollapsed = grouped && collapsed.has(group.key);
          const rows = grouped && !expanded.has(group.key) ? group.items.slice(0, GROUP_ROWS) : group.items;
          const selectedCount = bulk ? group.items.filter((item) => bulk.selected.has(item.quarantine_id)).length : 0;
          const groupEnabled = bulkGroup === null || bulkGroup === group.key;
          const bank = bankText(group.items);
          return (
            <section key={group.key} className="border-t border-line first:border-t-0">
              {grouped && (
                <header data-testid="queue-group" className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-raised px-3 py-2 text-sm">
                  <button
                    type="button"
                    aria-label={isCollapsed ? "expand group" : "collapse group"}
                    aria-expanded={!isCollapsed}
                    onClick={() => setCollapsed(flip(collapsed, group.key))}
                    className="rounded p-0.5 text-muted hover:text-fg"
                  >
                    {isCollapsed ? <ChevronRight aria-hidden="true" className="size-4" /> : <ChevronDown aria-hidden="true" className="size-4" />}
                  </button>
                  {bulk && (
                    <input
                      type="checkbox"
                      aria-label="select group"
                      data-testid="select-group"
                      checked={selectedCount > 0 && (selectedCount === group.items.length || selectedCount >= MAX_BULK_ITEMS)}
                      ref={(element) => {
                        if (element) element.indeterminate = selectedCount > 0 && selectedCount < Math.min(group.items.length, MAX_BULK_ITEMS);
                      }}
                      disabled={!groupEnabled}
                      title={groupEnabled ? `Select the ${Math.min(group.items.length, MAX_BULK_ITEMS)} oldest items of this group` : "Bulk review takes one group at a time"}
                      onChange={() => toggleGroup(group)}
                      className="size-4"
                    />
                  )}
                  <Chip tone={REASON_TONE[first.reason]} title={first.reason}>{sentence(REASON_LABEL[first.reason])}</Chip>
                  <span className="font-semibold">{writerLabel(first)}</span>
                  {bank && (
                    <span className="inline-flex items-center gap-1 text-muted">
                      <Database aria-hidden="true" className="size-3.5" />
                      {bank}
                    </span>
                  )}
                  <span className="text-muted">
                    {group.items.length} {group.items.length === 1 ? "item" : "items"}
                  </span>
                  {first.kind !== "retain_request" && <span className="text-xs text-muted">{KIND_LABEL[first.kind]}</span>}
                </header>
              )}
              {!isCollapsed && (
                <ul>
                  {rows.map((item) => (
                    <Row
                      key={item.quarantine_id}
                      item={item}
                      selected={selectedId === item.quarantine_id}
                      compact={compact}
                      grouped={grouped}
                      title={decryptedTitles.get(item.quarantine_id)}
                      expiryWindowDays={expiryWindowDays}
                      bulk={
                        bulk
                          ? {
                              checked: bulk.selected.has(item.quarantine_id),
                              enabled: bulkGroup === null || groupKey(item) === bulkGroup,
                              onToggle: () => toggle(item),
                            }
                          : null
                      }
                      onSelect={() => onSelect(item)}
                    />
                  ))}
                  {rows.length < group.items.length && (
                    <li className="border-t border-line px-3 py-2">
                      <button
                        type="button"
                        onClick={() => setExpanded(flip(expanded, group.key))}
                        className="inline-flex items-center gap-1 pl-7 text-sm font-medium text-brand-fg hover:underline"
                      >
                        Show {group.items.length - rows.length} more
                        <ChevronDown aria-hidden="true" className="size-4" />
                      </button>
                    </li>
                  )}
                </ul>
              )}
            </section>
          );
        })}
      </div>

      {items.length < total && (
        <Button tone="secondary" onClick={onLoadMore} disabled={loadingMore} data-testid="load-more" className="w-full">
          {loadingMore ? "Loading..." : `Load more (${total - items.length} remaining)`}
        </Button>
      )}
    </div>
  );
}
