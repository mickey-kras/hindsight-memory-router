import { useState } from "react";
import { Check, Clock, KeyRound, LockOpen, ScanSearch, X } from "lucide-react";
import { Button, Dialog, type ButtonTone } from "./ui";
import {
  bulkReview,
  fetchItem,
  MAX_BULK_ITEMS,
  reevaluateItem,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import { isHardwareSession } from "../lib/hardwareKey";
import { itemTitle } from "../lib/itemSummary";
import { DecryptError } from "../lib/quarantineCrypto";
import { plural } from "../lib/format";
import { bulkFailureText, describeError, errorText, type BulkFailure } from "../lib/reviewText";
import type { BulkApproveItem, BulkItemSnapshot, DecryptedQuarantineObject, QuarantineItemSummary } from "../lib/types";
import type { ImportedKey } from "./ItemDetail";
import { approveLabel, decryptItemWithKeyId, rejectLabel } from "./itemDetailLogic";

type BulkAction = "approve" | "reject" | "postpone";

const APPROVABLE_KINDS: ReadonlySet<QuarantineItemSummary["kind"]> = new Set(["retain_request", "recalled_memory", "blocked_content"]);
// The shortest credential that the review agent accepts.
const MIN_AGENT_CREDENTIAL = 32;
const NOT_REVIEWABLE = "This item waits for a reconcile or a finalize step. Open the item.";

// An item that the browser decrypted and digest-checked, ready for approval.
interface Opened {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject;
  readonly keyId?: string;
}

// The approval list that the reviewer confirms, for one exact selection.
interface Prepared {
  readonly selection: string;
  readonly opened: readonly Opened[];
  readonly failed: readonly BulkFailure[];
}

function failure(item: QuarantineItemSummary, err: unknown): BulkFailure {
  const fallback = err instanceof DecryptError ? err.message : "The request failed.";
  return { id: item.quarantine_id, reason: describeError(err, fallback).text };
}

function snapshot(record: QuarantineItemSummary): BulkItemSnapshot {
  return {
    quarantine_id: record.quarantine_id,
    expected_sha256: record.sha256,
    expected_updated_at: record.updated_at,
  };
}

function rescanNote(record: QuarantineItemSummary): string {
  if (!record.reevaluation) return "not scanned again";
  return record.reevaluation.would_pass ? "passes the current rules" : "still held by the current rules";
}

type Kind = QuarantineItemSummary["kind"];

const NOT_SENT = "Not sent. You stopped before this part.";

// The label of an action on the kinds of the selection: the exact label for one
// kind, and the general one when the kinds have different labels.
function kindLabel(kinds: readonly Kind[], label: (kind: Kind) => string, general: string): string {
  const labels = new Set(kinds.map(label));
  return labels.size === 1 ? ([...labels][0] ?? general) : general;
}

// What an action does to each kind of a mixed selection, for example "Keep memory: 2 items".
function effects(records: readonly QuarantineItemSummary[], label: (kind: Kind) => string): string[] {
  const counts = new Map<string, number>();
  for (const record of records) counts.set(label(record.kind), (counts.get(label(record.kind)) ?? 0) + 1);
  return counts.size < 2 ? [] : [...counts].map(([text, count]) => `${text}: ${plural(count, "item")}`);
}

interface HintState {
  readonly parts: number;
  readonly scannable: boolean;
  readonly approvable: boolean;
  readonly keyImported: boolean;
  readonly canOpen: boolean;
  readonly hardware: boolean;
}

// How the selection is confirmed. A set above the router limit goes in parts.
function confirmText(parts: number, hardware: boolean): string[] {
  if (parts > 1) return [`Sent in ${parts} parts of up to ${MAX_BULK_ITEMS} items. You confirm each part${hardware ? " with one security key touch" : ""}.`];
  return hardware ? ["One security key touch confirms the full set."] : [];
}

// What the reviewer must give, or should know, before an action on the set.
function bulkHint({ parts: partCount, scannable, approvable, keyImported, canOpen, hardware }: HintState): string | null {
  const parts: string[] = [];
  if (scannable && !keyImported) {
    const goal = approvable ? "To approve or scan a set," : "To scan a set,";
    const need = hardware ? "give the review agent credential." : "import the decryption key in an item or give the review agent credential.";
    parts.push(`${goal} ${need}`);
  }
  if (approvable && canOpen) parts.push("Approval decrypts each item and shows the list before it sends anything.");
  parts.push(...confirmText(partCount, hardware));
  return parts.length > 0 ? parts.join(" ") : null;
}

const CONFIRM_TONE: Record<BulkAction, ButtonTone> = { approve: "approve", reject: "solidDanger", postpone: "primary" };

function confirmButtonText(busy: boolean, part: number, parts: number): string {
  if (busy) return "Working...";
  return parts > 1 ? `Confirm part ${part + 1} of ${parts}` : "Confirm";
}

interface ConfirmDialogProps {
  readonly action: BulkAction;
  readonly actionText: string;
  readonly count: number;
  readonly selected: number;
  // The decrypted approval list; null for reject and postpone.
  readonly approval: Prepared | null;
  readonly listed: ReadonlyArray<{ readonly record: QuarantineItemSummary; readonly decrypted: DecryptedQuarantineObject | null }>;
  readonly notReviewable: number;
  // What the action does to each kind of a mixed selection.
  readonly effects: readonly string[];
  // The part that the next confirmation sends, from 0.
  readonly part: number;
  readonly parts: number;
  // Items of the earlier parts that the router did not change.
  readonly unchanged: number;
  readonly hardware: boolean;
  readonly busy: boolean;
  readonly onCancel: () => void;
  readonly onConfirm: () => void;
}

function ConfirmDialog({ action, actionText, count, selected, approval, listed, notReviewable, effects: effectLines, part, parts, unchanged, hardware, busy, onCancel, onConfirm }: ConfirmDialogProps) {
  return (
    <Dialog
      title={`${actionText} ${count} ${count === 1 ? "item" : "items"}?`}
      testId="bulk-confirm-dialog"
      onClose={() => {
        if (!busy) onCancel();
      }}
      footer={
        <>
          <Button tone="secondary" disabled={busy} onClick={onCancel}>
            {part > 0 ? "Stop here" : "Cancel"}
          </Button>
          <Button tone={CONFIRM_TONE[action]} icon={hardware ? KeyRound : undefined} disabled={busy} data-testid="bulk-confirm" onClick={onConfirm}>
            {confirmButtonText(busy, part, parts)}
          </Button>
        </>
      }
    >
      {part > 0 && (
        <p data-testid="bulk-part" className="font-medium">
          Part {part} of {parts} is done{unchanged > 0 && `, ${plural(unchanged, "item")} not changed`}. Confirm part {part + 1}.
        </p>
      )}
      {effectLines.length > 0 && (
        <ul data-testid="bulk-effects" className="flex flex-col gap-0.5 font-medium">
          {effectLines.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
      {approval && <p className="text-muted">These items are decrypted and each digest is correct. Examine the list, then confirm.</p>}
      <ul data-testid={approval ? "bulk-approve-list" : "bulk-list"} className="flex max-h-72 flex-col divide-y divide-line overflow-y-auto rounded-lg border border-line">
        {listed.map(({ record, decrypted }) => (
          <li key={record.quarantine_id} title={record.quarantine_id} className="flex flex-wrap items-center gap-2 px-3 py-2">
            <span className="min-w-0 flex-1 break-words">{itemTitle(record, decrypted)}</span>
            {approval && (
              <span className={record.reevaluation?.would_pass ? "text-xs text-ok-fg" : "text-xs text-warn-fg"}>{rescanNote(record)}</span>
            )}
          </li>
        ))}
      </ul>
      {approval && approval.failed.length > 0 && (
        <p data-testid="bulk-approve-skipped" className="text-warn-fg">
          {approval.failed.length} of {selected} selected items are not in the list. The result shows the cause.
        </p>
      )}
      {!approval && notReviewable > 0 && (
        <p className="text-warn-fg">{notReviewable} selected items wait for a reconcile or a finalize step and stay unchanged.</p>
      )}
      {confirmText(parts, hardware).map((line) => (
        <p key={line} className="text-muted">{line}</p>
      ))}
    </Dialog>
  );
}

// The result of a scan of one exact selection.
interface ScanResult {
  readonly selection: string;
  readonly text: string;
  readonly failed: readonly BulkFailure[];
}

// What is left of an action that goes in parts.
interface Progress {
  // The part that the next confirmation sends, from 0.
  readonly part: number;
  readonly rest: ReadonlyArray<BulkItemSnapshot | BulkApproveItem>;
  readonly failed: readonly BulkFailure[];
}

interface Props {
  readonly items: readonly QuarantineItemSummary[];
  readonly tokens: AdminSession;
  // The imported decryption key; approval and scan decrypt each item in the browser with it.
  readonly localKey?: ImportedKey | null;
  // Receives the records that a scan of the selection changed.
  readonly onReevaluated?: (records: readonly QuarantineItemSummary[]) => void;
  // failed lists items the router refused; the caller reports them.
  readonly onDone: (message: string, failed: readonly BulkFailure[]) => void;
  readonly onClear: () => void;
  readonly onUnauthorized: () => void;
}

// Approves, rejects, or postpones the selected items, from one group or more.
// Each part of up to MAX_BULK_ITEMS items is one request; a hardware-key session
// confirms it with one touch. Approval first decrypts and digest-checks each item, then shows the
// list for the reviewer to confirm. The decryption uses the imported key in the
// browser, or the review agent when no key is imported or the item needs it.
export function BulkBar({ items, tokens, localKey = null, onDone, onClear, onUnauthorized, onReevaluated }: Props) {
  const [pending, setPending] = useState<BulkAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [agentCredential, setAgentCredential] = useState("");
  const [prepared, setPrepared] = useState<Prepared | null>(null);
  // Set after the first part of a larger set; null before it.
  const [progress, setProgress] = useState<Progress | null>(null);
  const [scanState, setScanState] = useState<ScanResult | null>(null);
  if (items.length === 0) return null;
  const kinds = [...new Set(items.map((item) => item.kind))];
  const labelOf = { approve: (kind: Kind) => approveLabel(false, kind), reject: (kind: Kind) => rejectLabel(false, kind) } as const;
  const rejectText = kindLabel(kinds, labelOf.reject, "Reject");
  const approveText = kindLabel(kinds, labelOf.approve, "Approve");
  const actionText = { approve: approveText, reject: rejectText, postpone: "Postpone" } as const;
  const selection = items.map((item) => `${item.quarantine_id} ${item.updated_at}`).join("\n");
  // A list prepared for another selection is not shown and not sent.
  const current = prepared?.selection === selection ? prepared : null;
  // The bulk routes refuse the full set when one item is in a reconcile or finalize state.
  const reviewable = items.filter((item) => item.status === "pending" || item.status === "postponed");
  const notReviewable: BulkFailure[] = items
    .filter((item) => !reviewable.includes(item))
    .map((item) => ({ id: item.quarantine_id, reason: NOT_REVIEWABLE }));
  const hardware = isHardwareSession(tokens);

  const reset = () => {
    setBusy(false);
    setPending(null);
    setPrepared(null);
    setProgress(null);
  };

  // The selection stays; the reviewer signs in again and repeats the action.
  const stopIfSessionEnded = (err: unknown): boolean => {
    if (!sessionExpired(tokens, err)) return false;
    reset();
    onUnauthorized();
    return true;
  };

  const finish = (action: BulkAction, failed: readonly BulkFailure[]) => {
    reset();
    onDone(`${actionText[action].toLowerCase()}: ${items.length - failed.length} of ${items.length} items`, failed);
  };

  // Decrypts each reviewable item. Returns null when the session ended.
  const openItems = async (): Promise<Omit<Prepared, "selection"> | null> => {
    const opened: Opened[] = [];
    const failed: BulkFailure[] = [...notReviewable];
    for (const item of reviewable) {
      try {
        const detail = await fetchItem(tokens, item.quarantine_id);
        const result = await decryptItemWithKeyId(detail, {
          useAgent: !localKey?.key,
          agentCredential,
          tokens,
          localKey: localKey?.key ?? null,
          ...(localKey ? { localKeyId: localKey.keyId } : {}),
          ...(localKey?.pqSecret ? { pqKey: { secretKey: localKey.pqSecret, keyId: localKey.keyId } } : {}),
        });
        if (!result) throw new DecryptError("no decryption key");
        // Only the fetched record: it has a scan result only while that result is current.
        opened.push({ record: detail.record, decrypted: result.decrypted, ...(result.keyId ? { keyId: result.keyId } : {}) });
      } catch (err) {
        if (stopIfSessionEnded(err)) return null;
        failed.push(failure(item, err));
      }
    }
    return { opened, failed };
  };

  const prepareApproval = async () => {
    setBusy(true);
    const result = await openItems();
    if (!result) return;
    const { opened, failed } = result;
    setBusy(false);
    if (opened.length === 0) {
      finish("approve", failed);
      return;
    }
    setPrepared({ selection, opened, failed });
    setPending("approve");
  };

  // Scans each item with the current rules. Nothing is released.
  const scanAgain = async () => {
    setBusy(true);
    const result = await openItems();
    if (!result) return;
    const failed = [...result.failed];
    const scanned: QuarantineItemSummary[] = [];
    for (const { record, decrypted } of result.opened) {
      try {
        const response = await reevaluateItem(tokens, record.quarantine_id, decrypted);
        scanned.push({ ...record, reevaluation: response.reevaluation });
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        failed.push(failure(record, err));
      }
    }
    setBusy(false);
    onReevaluated?.(scanned);
    const passed = scanned.filter((record) => record.reevaluation?.would_pass).length;
    setScanState({ selection, text: `Scanned ${scanned.length} of ${items.length} items: ${passed} pass the current rules.`, failed });
  };

  // Everything that one action sends, and the selected items that it never sends.
  const firstPart = (action: BulkAction): Progress => {
    if (action !== "approve") return { part: 0, rest: reviewable.map(snapshot), failed: notReviewable };
    const rest = (current?.opened ?? []).map((entry) => ({
      ...snapshot(entry.record),
      decrypted: entry.decrypted,
      ...(entry.keyId ? { key_id: entry.keyId } : {}),
    }));
    return { part: 0, rest, failed: current?.failed ?? [] };
  };

  const runPart = async (action: BulkAction) => {
    const { part, rest, failed: before } = progress ?? firstPart(action);
    const entries = rest.slice(0, MAX_BULK_ITEMS);
    const failed = [...before];
    if (entries.length > 0) {
      try {
        const response = await bulkReview(tokens, action, entries);
        for (const result of response.results) {
          if (!result.ok) failed.push({ id: result.quarantine_id, reason: errorText(result.error, result.message).text });
        }
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        // The router refused the full part, or the touch was cancelled: nothing in it changed.
        const reason = describeError(err, "The request failed.").text;
        failed.push(...entries.map((entry) => ({ id: entry.quarantine_id, reason })));
      }
    }
    if (rest.length > entries.length) {
      // Each part waits for its own click: a browser can refuse a security key prompt without one.
      setProgress({ part: part + 1, rest: rest.slice(entries.length), failed });
      setBusy(false);
      return;
    }
    finish(action, failed);
  };

  // Before the first part, cancel changes nothing. After it, the parts that were not sent are reported.
  const cancel = (action: BulkAction) => {
    if (progress === null) reset();
    else finish(action, [...progress.failed, ...progress.rest.map((entry) => ({ id: entry.quarantine_id, reason: NOT_SENT }))]);
  };

  const confirm = (action: BulkAction) => {
    setBusy(true);
    runPart(action).catch(() => undefined);
  };

  const approvable = kinds.every((kind) => APPROVABLE_KINDS.has(kind));
  // The router can scan each kind again, but a security event holds no content.
  const scannable = !kinds.includes("security_event");
  const counts = { approve: current?.opened.length ?? 0, reject: reviewable.length, postpone: reviewable.length };
  // The review agent decrypts when no key is imported; it needs its credential.
  const canOpen = localKey !== null || agentCredential.length >= MIN_AGENT_CREDENTIAL;
  const scanned = scanState?.selection === selection ? scanState : null;
  const partsOf = (count: number) => Math.max(1, Math.ceil(count / MAX_BULK_ITEMS));
  const hint = bulkHint({ parts: partsOf(reviewable.length), scannable, approvable, keyImported: localKey !== null, canOpen, hardware });

  const approveList = pending === "approve" ? current : null;
  const listed = approveList ? approveList.opened.map(({ record, decrypted }) => ({ record, decrypted })) : reviewable.map((record) => ({ record, decrypted: null }));

  return (
    <div
      data-testid="bulk-bar"
      className="sticky bottom-0 z-20 -mx-1 flex flex-col gap-2 rounded-lg border border-brand/40 bg-card px-3 py-2.5 shadow-[0_-8px_24px_rgba(0,0,0,0.25)]"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Button tone="ghost" size="sm" icon={X} aria-label="Clear selection" disabled={busy} onClick={onClear} />
        <span className="text-sm font-medium">{items.length} selected</span>
        {scannable && (
          <input
            type="password"
            value={agentCredential}
            onChange={(event) => setAgentCredential(event.target.value)}
            placeholder={localKey ? "Review agent credential (provider-wrapped items)" : "Review agent credential"}
            aria-label="review agent credential"
            autoComplete="off"
            data-testid="bulk-agent-credential"
            className="min-w-0 flex-1 basis-56 rounded-lg border border-line bg-page px-2.5 py-1.5 text-xs outline-none focus:border-brand"
          />
        )}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {scannable && (
            <Button
              tone="secondary"
              size="sm"
              icon={ScanSearch}
              disabled={busy || !canOpen}
              data-testid="bulk-scan"
              onClick={() => {
                scanAgain().catch(() => undefined);
              }}
            >
              Scan again
            </Button>
          )}
          <Button tone="secondary" size="sm" icon={Clock} disabled={busy} data-testid="bulk-postpone" onClick={() => setPending("postpone")}>
            Postpone
          </Button>
          <Button tone="danger" size="sm" icon={X} disabled={busy} data-testid="bulk-reject" onClick={() => setPending("reject")}>
            {rejectText}
          </Button>
          {approvable && (
            <Button
              tone="approve"
              size="sm"
              icon={busy ? LockOpen : Check}
              disabled={busy || !canOpen}
              data-testid="bulk-approve"
              onClick={() => {
                prepareApproval().catch(() => undefined);
              }}
            >
              {busy && pending === null ? "Decrypting..." : approveText}
            </Button>
          )}
        </div>
      </div>
      {hint && <p data-testid="bulk-hint" className="text-xs text-muted">{hint}</p>}
      {scanned && pending === null && (
        <p data-testid="bulk-scan-result" className="text-xs">
          {scanned.text}
          {scanned.failed.length > 0 && <span className="text-warn-fg"> {bulkFailureText(scanned.failed)}</span>}
        </p>
      )}
      {pending !== null && (pending !== "approve" || current) && (
        <ConfirmDialog
          action={pending}
          actionText={actionText[pending]}
          count={counts[pending]}
          selected={items.length}
          approval={approveList}
          listed={listed}
          notReviewable={notReviewable.length}
          effects={pending === "postpone" ? [] : effects(listed.map((entry) => entry.record), labelOf[pending])}
          part={progress?.part ?? 0}
          unchanged={progress?.failed.length ?? 0}
          parts={partsOf(counts[pending])}
          hardware={hardware}
          busy={busy}
          onCancel={() => cancel(pending)}
          onConfirm={() => confirm(pending)}
        />
      )}
    </div>
  );
}
