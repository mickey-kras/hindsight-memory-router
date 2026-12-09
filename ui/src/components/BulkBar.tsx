import { useState } from "react";
import { Check, Clock, Info, KeyRound, LockOpen, ScanSearch, X } from "lucide-react";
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

// The note when the selection holds only the oldest items of a larger group.
function groupNoteText(selected: number, groupTotal: number): string | null {
  if (groupTotal <= selected || selected !== MAX_BULK_ITEMS) return null;
  return `Selected the ${MAX_BULK_ITEMS} oldest of ${groupTotal} in this group. The other ${groupTotal - MAX_BULK_ITEMS} stay in the list.`;
}

interface HintState {
  readonly overLimit: boolean;
  readonly scannable: boolean;
  readonly approvable: boolean;
  readonly keyImported: boolean;
  readonly canOpen: boolean;
  readonly hardware: boolean;
}

// What the reviewer must give, or should know, before an action on the set.
function bulkHint({ overLimit, scannable, approvable, keyImported, canOpen, hardware }: HintState): string | null {
  const parts: string[] = [];
  if (overLimit) parts.push(`One request takes at most ${MAX_BULK_ITEMS} items.`);
  if (scannable && !keyImported) {
    const goal = approvable ? "To approve or scan a set," : "To scan a set,";
    const need = hardware ? "give the review agent credential." : "import the decryption key in an item or give the review agent credential.";
    parts.push(`${goal} ${need}`);
  }
  if (approvable && canOpen) parts.push("Approval decrypts each item and shows the list before it sends anything.");
  if (hardware) parts.push("One security key touch confirms the full set.");
  return parts.length > 0 ? parts.join(" ") : null;
}

const CONFIRM_TONE: Record<BulkAction, ButtonTone> = { approve: "approve", reject: "solidDanger", postpone: "primary" };

interface ConfirmDialogProps {
  readonly action: BulkAction;
  readonly actionText: string;
  readonly count: number;
  readonly selected: number;
  // The decrypted approval list; null for reject and postpone.
  readonly approval: Prepared | null;
  readonly listed: ReadonlyArray<{ readonly record: QuarantineItemSummary; readonly decrypted: DecryptedQuarantineObject | null }>;
  readonly notReviewable: number;
  readonly hardware: boolean;
  readonly busy: boolean;
  readonly onCancel: () => void;
  readonly onConfirm: () => void;
}

function ConfirmDialog({ action, actionText, count, selected, approval, listed, notReviewable, hardware, busy, onCancel, onConfirm }: ConfirmDialogProps) {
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
            Cancel
          </Button>
          <Button tone={CONFIRM_TONE[action]} icon={hardware ? KeyRound : undefined} disabled={busy} data-testid="bulk-confirm" onClick={onConfirm}>
            {busy ? "Working..." : "Confirm"}
          </Button>
        </>
      }
    >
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
      {hardware && <p className="text-muted">One security key touch confirms the full set.</p>}
    </Dialog>
  );
}

// The result of a scan of one exact selection.
interface ScanResult {
  readonly selection: string;
  readonly text: string;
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
  // Items in the group of the selection; more than the limit means only the oldest are selected.
  readonly groupTotal?: number;
}

// Approves, rejects, or postpones one group of items. Each action goes to the
// router as one request; a hardware-key session confirms the set with one
// touch. Approval first decrypts and digest-checks each item, then shows the
// list for the reviewer to confirm. The decryption uses the imported key in the
// browser, or the review agent when no key is imported or the item needs it.
export function BulkBar({ items, tokens, localKey = null, onDone, onClear, onUnauthorized, onReevaluated, groupTotal = 0 }: Props) {
  const [pending, setPending] = useState<BulkAction | null>(null);
  const [busy, setBusy] = useState(false);
  const [agentCredential, setAgentCredential] = useState("");
  const [prepared, setPrepared] = useState<Prepared | null>(null);
  const [scanState, setScanState] = useState<ScanResult | null>(null);
  const first = items[0];
  if (!first) return null;
  const rejectText = rejectLabel(false, first.kind);
  const approveText = approveLabel(false, first.kind);
  const actionText = { approve: approveText, reject: rejectText, postpone: "Postpone" } as const;
  const selection = items.map((item) => `${item.quarantine_id} ${item.updated_at}`).join("\n");
  // A list prepared for another selection is not shown and not sent.
  const current = prepared?.selection === selection ? prepared : null;
  const overLimit = items.length > MAX_BULK_ITEMS;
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

  const runBulk = async (action: BulkAction) => {
    const opened = current?.opened ?? [];
    const failed: BulkFailure[] = action === "approve" ? [...(current?.failed ?? [])] : [...notReviewable];
    const entries: BulkItemSnapshot[] | BulkApproveItem[] =
      action === "approve"
        ? opened.map((entry) => ({
            ...snapshot(entry.record),
            decrypted: entry.decrypted,
            ...(entry.keyId ? { key_id: entry.keyId } : {}),
          }))
        : reviewable.map(snapshot);
    if (entries.length > 0) {
      try {
        const response = await bulkReview(tokens, action, entries);
        for (const result of response.results) {
          if (!result.ok) failed.push({ id: result.quarantine_id, reason: errorText(result.error, result.message).text });
        }
      } catch (err) {
        if (stopIfSessionEnded(err)) return;
        // The router refused the full set, or the touch was cancelled: nothing changed.
        const reason = describeError(err, "The request failed.").text;
        failed.push(...entries.map((entry) => ({ id: entry.quarantine_id, reason })));
      }
    }
    finish(action, failed);
  };

  const confirm = (action: BulkAction) => {
    setBusy(true);
    runBulk(action).catch(() => undefined);
  };

  const approvable = APPROVABLE_KINDS.has(first.kind);
  // The router can scan each kind again, but a security event holds no content.
  const scannable = first.kind !== "security_event";
  const counts = { approve: current?.opened.length ?? 0, reject: reviewable.length, postpone: reviewable.length };
  // The review agent decrypts when no key is imported; it needs its credential.
  const canOpen = localKey !== null || agentCredential.length >= MIN_AGENT_CREDENTIAL;
  const scanned = scanState?.selection === selection ? scanState : null;
  const groupNote = groupNoteText(items.length, groupTotal);
  const hint = bulkHint({ overLimit, scannable, approvable, keyImported: localKey !== null, canOpen, hardware });

  const approveList = pending === "approve" ? current : null;
  const listed = approveList ? approveList.opened.map(({ record, decrypted }) => ({ record, decrypted })) : reviewable.map((record) => ({ record, decrypted: null }));

  return (
    <div
      data-testid="bulk-bar"
      className="sticky bottom-0 z-20 -mx-1 flex flex-col gap-2 rounded-lg border border-brand/40 bg-card px-3 py-2.5 shadow-[0_-8px_24px_rgba(0,0,0,0.25)]"
    >
      {groupNote && <p data-testid="bulk-group-note" className="flex items-center gap-1.5 text-xs text-muted"><Info aria-hidden="true" className="size-3.5 text-brand-fg" />{groupNote}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <Button tone="ghost" size="sm" icon={X} aria-label="Clear selection" disabled={busy} onClick={onClear} />
        <span className="text-sm font-medium">{items.length} selected</span>
        <span className={`text-xs ${overLimit ? "text-danger-fg" : "text-muted"}`}>max {MAX_BULK_ITEMS}</span>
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
          <Button tone="secondary" size="sm" icon={Clock} disabled={busy || overLimit} data-testid="bulk-postpone" onClick={() => setPending("postpone")}>
            Postpone
          </Button>
          <Button tone="danger" size="sm" icon={X} disabled={busy || overLimit} data-testid="bulk-reject" onClick={() => setPending("reject")}>
            {rejectText}
          </Button>
          {approvable && (
            <Button
              tone="approve"
              size="sm"
              icon={busy ? LockOpen : Check}
              disabled={busy || overLimit || !canOpen}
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
          hardware={hardware}
          busy={busy}
          onCancel={reset}
          onConfirm={() => confirm(pending)}
        />
      )}
    </div>
  );
}
