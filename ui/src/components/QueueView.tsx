import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ChevronDown, ChevronRight, CircleCheck, Clock, Database, Filter, Lock, LockOpen, Repeat, X } from "lucide-react";
import type { QuarantineItemSummary, QuarantineKind, ReviewReason } from "../lib/types";
import { formatBytes, formatTime, KIND_LABEL, REASON_LABEL, REASON_TONE, sentence, shortId, STATUS_LABEL, timeAgo, writerLabel } from "../lib/format";
import { agentName } from "../lib/agentName";
import { expiresInDays, lastSeen, repeatText, rowText } from "../lib/itemSummary";
import { pairedEventIds } from "../lib/responseView";
import { AgentIcon } from "./AgentIcon";
import { Button, CARD, Chip, Segmented, Select } from "./ui";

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

// A group holds the items with one kind, reason and writer.
export function groupKey(item: QuarantineItemSummary): string {
  return `${item.kind}\u0000${item.reason}\u0000${item.writer_id ?? ""}`;
}

// Selects each of the items, or clears them when all of them are selected. Other items keep their state.
export function toggleItems(selected: ReadonlySet<string>, items: readonly QuarantineItemSummary[]): Set<string> {
  const next = new Set(selected);
  const all = items.every((item) => next.has(item.quarantine_id));
  for (const item of items) {
    if (all) next.delete(item.quarantine_id);
    else next.add(item.quarantine_id);
  }
  return next;
}

interface SelectBoxProps {
  readonly items: readonly QuarantineItemSummary[];
  readonly selected: ReadonlySet<string>;
  readonly label: string;
  readonly testId: string;
  readonly onChange: (next: ReadonlySet<string>) => void;
}

// One checkbox for a set of items; it is indeterminate while only some are selected.
function SelectBox({ items, selected, label, testId, onChange }: SelectBoxProps) {
  const count = items.filter((item) => selected.has(item.quarantine_id)).length;
  return (
    <input
      type="checkbox"
      aria-label={label}
      data-testid={testId}
      checked={count > 0 && count === items.length}
      ref={(element) => {
        if (element) element.indeterminate = count > 0 && count < items.length;
      }}
      onChange={() => onChange(toggleItems(selected, items))}
      className="size-4"
    />
  );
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

function MenuSelect({ label, value, onChange, options }: Readonly<{
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<[string, string]>;
}>) {
  return (
    <label className="flex items-center gap-1.5 text-sm text-muted">
      {label}
      <Select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-label={`${label.toLowerCase()} by`}
      >
        {options.map(([optionValue, optionLabel]) => (
          <option key={optionValue} value={optionValue}>
            {optionLabel}
          </option>
        ))}
      </Select>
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
      <Select
        value={filters[key]}
        onChange={(event) => onFilters({ ...filters, [key]: event.target.value })}
        aria-label={`filter by ${label.toLowerCase()}`}
      >
        <option value="">All</option>
        {options.map(([value, text]) => (
          <option key={value} value={value}>
            {text}
          </option>
        ))}
      </Select>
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
  readonly bulk: { readonly checked: boolean; readonly onToggle: () => void } | null;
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

function bankNames(items: readonly QuarantineItemSummary[]): string[] {
  return unique(items.map((item) => item.bank_id ?? item.source_bank));
}

// One grid for the whole list; each header is a subgrid of it, so the columns
// line up across groups: controls and icon, name, reason, count, bank.
const GROUP_COLUMNS = "gap-x-4 grid-cols-[auto_fit-content(22rem)_1fr_auto_fit-content(14rem)]";
// Narrow lists put the rest of the name, then the reason, under the name.
const GROUP_COLUMNS_COMPACT = "gap-x-2 grid-cols-[auto_minmax(0,1fr)_auto_fit-content(6.5rem)]";

// The friendly name of the writer. The exact id is the tooltip and the text for screen readers.
// Long names wrap: a cut name could hide which writer it is.
function GroupWriter({ item, compact }: Readonly<{ item: QuarantineItemSummary; compact: boolean }>) {
  if (!item.writer_id) return <span className="font-semibold">{writerLabel(item)}</span>;
  const { family, name, detail } = agentName(item.writer_id);
  // A raw id has the mono font, so an id such as "Claude Code" does not pass for the product name.
  if (family === "other") return <span title={item.writer_id} className="mono text-[13px] font-semibold wrap-anywhere">{name}</span>;
  return (
    <span title={item.writer_id} className="wrap-anywhere">
      <span aria-hidden="true">
        <span className="whitespace-nowrap font-semibold">{name}</span>
        {detail && !compact && <span className="text-muted"> {detail}</span>}
      </span>
      <span className="sr-only">{item.writer_id}</span>
    </span>
  );
}

interface GroupHeaderProps {
  readonly items: readonly QuarantineItemSummary[];
  readonly first: QuarantineItemSummary;
  readonly collapsed: boolean;
  readonly compact: boolean;
  readonly onToggle: () => void;
  readonly bulk: Props["bulk"];
}

function GroupHeader({ items, first, collapsed, compact, onToggle, bulk }: GroupHeaderProps) {
  const banks = bankNames(items);
  const subject = `${REASON_LABEL[first.reason]}, ${writerLabel(first)}`;
  const agent = first.writer_id ? agentName(first.writer_id) : null;
  const Chevron = collapsed ? ChevronRight : ChevronDown;
  return (
    <header data-testid="queue-group" className="col-span-full grid grid-cols-subgrid items-start gap-y-1 bg-raised px-3 py-2 text-sm">
      <span className="col-start-1 flex h-6 items-center gap-3">
        <button
          type="button"
          aria-label={`${collapsed ? "expand" : "collapse"} group: ${subject}`}
          aria-expanded={!collapsed}
          onClick={onToggle}
          className="rounded p-0.5 text-muted hover:text-fg"
        >
          <Chevron aria-hidden="true" className="size-4" />
        </button>
        {bulk && <SelectBox items={items} selected={bulk.selected} label={`select group: ${subject}`} testId="select-group" onChange={bulk.onChange} />}
        <AgentIcon family={agent?.family ?? "other"} />
      </span>
      <span data-testid="group-writer" className="col-start-2 min-w-0 py-0.5">
        <GroupWriter item={first} compact={compact} />
      </span>
      <span className={`flex min-h-6 flex-wrap items-center gap-x-3 gap-y-1 ${compact ? "col-span-3 col-start-2 row-start-2" : "col-start-3"}`}>
        {compact && agent?.detail && (
          <span aria-hidden="true" title={first.writer_id} className="w-full text-muted wrap-anywhere">{agent.detail}</span>
        )}
        <Chip tone={REASON_TONE[first.reason]} title={first.reason}>{sentence(REASON_LABEL[first.reason])}</Chip>
        {first.kind !== "retain_request" && <span className="text-xs text-muted">{KIND_LABEL[first.kind]}</span>}
      </span>
      <span data-testid="group-count" className={`whitespace-nowrap py-0.5 text-right tabular-nums text-muted ${compact ? "col-start-3" : "col-start-4"}`}>
        {items.length} <span className="inline-block w-[2.6em] text-left">{items.length === 1 ? "item" : "items"}</span>
      </span>
      {banks.length > 0 && (
        <span
          data-testid="group-bank"
          title={banks.join(", ")}
          className={`flex min-w-0 items-start justify-end gap-1 py-0.5 text-right text-muted ${compact ? "col-start-4" : "col-start-5"}`}
        >
          <Database aria-hidden="true" className="mt-[3px] size-3.5 shrink-0" />
          <span className="min-w-0 wrap-anywhere">{banks.length === 1 ? banks[0] : `${banks.length} banks`}</span>
        </span>
      )}
    </header>
  );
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

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (shortcutsOff(event)) return;
      if (event.key === "x" && bulk && selectedId !== null) {
        const item = items.find((entry) => entry.quarantine_id === selectedId);
        if (!item) return;
        event.preventDefault();
        bulk.onChange(toggleItems(bulk.selected, [item]));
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
  }, [shown, selectedId, onNavigate, bulk, items]);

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
      <p className="sr-only" aria-live="polite">
        {filtered.length === items.length ? `${items.length}` : `${filtered.length} of ${items.length}`} shown / {total} in this list
      </p>
      {bulk && filtered.length > 0 && (
        <label className="flex cursor-pointer items-center gap-2 self-start px-3 text-sm text-muted">
          <SelectBox items={filtered} selected={bulk.selected} label="select all" testId="select-all" onChange={bulk.onChange} />
          Select all {filtered.length}
        </label>
      )}
      <div className={`${CARD} grid overflow-hidden ${compact ? GROUP_COLUMNS_COMPACT : GROUP_COLUMNS}`}>
        {groups.map((group) => {
          const first = group.items[0];
          if (!first) return null;
          const isCollapsed = grouped && collapsed.has(group.key);
          const rows = grouped && !expanded.has(group.key) ? group.items.slice(0, GROUP_ROWS) : group.items;
          return (
            <section key={group.key} className="col-span-full grid grid-cols-subgrid border-t border-line first:border-t-0">
              {grouped && (
                <GroupHeader
                  items={group.items}
                  first={first}
                  collapsed={isCollapsed}
                  compact={compact}
                  onToggle={() => setCollapsed(flip(collapsed, group.key))}
                  bulk={bulk}
                />
              )}
              {!isCollapsed && (
                <ul className="col-span-full w-0 min-w-full">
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
                              onToggle: () => bulk.onChange(toggleItems(bulk.selected, [item])),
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
