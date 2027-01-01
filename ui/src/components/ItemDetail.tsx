import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, fetchItem, hasScope, reevaluateItem, sessionExpired, type AdminSession } from "../lib/api";
import {
  DecryptError,
  importDecryptionKeyPem,
  recipientKeyIdFromPem,
} from "../lib/quarantineCrypto";
import type {
  DecryptedQuarantineObject,
  QuarantineItemResponse,
  QuarantineItemSummary,
  QuarantineKind,
  QuarantineScanFinding,
} from "../lib/types";
import { ArrowLeft, Check, ChevronDown, ChevronUp, Clock, KeyRound, Lock, LockOpen, MessageSquare, X } from "lucide-react";
import { formatBytes } from "../lib/format";
import { HardwareKeyError, isHardwareSession } from "../lib/hardwareKey";
import { unlockDecryptKey, type DecryptKeys } from "../lib/prfDecrypt";
import { itemTitle, metaLine } from "../lib/itemSummary";
import { describeError, type ErrorText } from "../lib/reviewText";
import { Banner } from "./Banner";
import { TokenPrompt } from "./TokenPrompt";
import { DecryptedView } from "./DecryptedView";
import { blockedContentId } from "../lib/payloadView";
import { Details, StatusChips, WhyHeld } from "./ItemFacts";
import { ExceptionForm } from "./ExceptionsPanel";
import { canMask, MaskApprove } from "./MaskApprove";
import { shortcutsOff } from "./QueueView";
import { Button, Dialog, Section, type ButtonTone } from "./ui";
import {
  approveLabel,
  approveTitle,
  kindExplanation,
  confirmLabel,
  confirmPrompt,
  decryptItemWithKeyId,
  actionHint,
  decryptMethod,
  executeAction,
  decryptedWithLabel,
  type DecryptPath,
  itemSecurityKeys,
  pendingFor,
  rejectLabel,
  reviewState,
  securityKeyHint,
  reviewTokenTitle,
  type Confirmation,
  type DecryptMethod,
  type OpenAction,
  type PendingAction,
  type RunnableAction,
} from "./itemDetailLogic";

interface Props {
  readonly item: QuarantineItemSummary;
  readonly tokens: AdminSession;
  readonly onUnauthorized: () => void;
  readonly onAction: (message: string) => void;
  readonly onClose: () => void;
  // The imported local key is kept for the session; it stays non-extractable.
  readonly localKey?: ImportedKey | null;
  // null clears the session key (Replace key).
  readonly onKeyImported?: (imported: ImportedKey | null) => void;
  // Hardware-key mode: no pasted key; decryption uses the local review agent.
  readonly hardwareKeyMode?: boolean;
  // Decrypt keys of the enrolled security keys; a touch opens one for this tab.
  readonly securityKeys?: DecryptKeys | null;
  readonly onAddReviewToken?: (token: string) => void;
  // A scan with the current rules stored a new result on the item.
  readonly onReevaluated?: (record: QuarantineItemSummary) => void;
  // Opens another item by ID: the blocked content that a security event reports.
  readonly onOpenItem?: (quarantineId: string) => void;
  // The item was decrypted in this tab; the list shows its title from now on.
  readonly onDecrypted?: (record: QuarantineItemSummary, decrypted: DecryptedQuarantineObject) => void;
  // Where the item is in the list, with the previous and the next item.
  readonly position?: ItemPosition;
  // Narrow screens: a full page with the actions pinned at the bottom.
  readonly narrow?: boolean;
  // The expiry chip shows inside this many days.
  readonly expiryWindowDays?: number;
}

// Where the item is in its group, with the previous and the next item.
export interface ItemPosition {
  readonly text: string;
  readonly onPrevious?: () => void;
  readonly onNext?: () => void;
}


export interface ImportedKey {
  // null when the tab holds the ML-KEM key of a security key.
  readonly key: CryptoKey | null;
  // Recipient key id of the key; selects its wrap in version 2 and 3 envelopes.
  readonly keyId: string;
  readonly pqSecret?: Uint8Array;
}

function ItemNavigation({ narrow, position, onClose }: {
  readonly narrow: boolean;
  readonly position: ItemPosition | undefined;
  readonly onClose: () => void;
}) {
  return (
    <div className="flex items-center gap-1 text-sm text-muted">
      {narrow && (
        <Button tone="ghost" size="sm" icon={ArrowLeft} onClick={onClose} aria-label="close detail" className="-ml-2" />
      )}
      {position?.onPrevious !== undefined && (
        <Button tone="ghost" size="sm" icon={ChevronUp} aria-label="previous item" onClick={position.onPrevious} />
      )}
      {position?.onNext !== undefined && (
        <Button tone="ghost" size="sm" icon={ChevronDown} aria-label="next item" onClick={position.onNext} />
      )}
      {position && <span className="ml-1">{position.text}</span>}
      {!narrow && (
        <Button tone="ghost" size="sm" icon={X} onClick={onClose} aria-label="close detail" className="ml-auto" />
      )}
    </div>
  );
}

export function ItemDetail({
  item,
  tokens,
  onAction,
  onClose,
  onUnauthorized,
  localKey = null,
  onKeyImported,
  hardwareKeyMode = false,
  securityKeys = null,
  onAddReviewToken,
  onReevaluated,
  onOpenItem,
  onDecrypted,
  position,
  narrow = false,
  expiryWindowDays = 7,
}: Props) {
  const [detail, setDetail] = useState<QuarantineItemResponse | null>(null);
  const [loadError, setLoadError] = useState<ErrorText | null>(null);
  const [keyPem, setKeyPem] = useState("");
  const keyRef = useRef<CryptoKey | null>(localKey?.key ?? null);
  const keyIdRef = useRef<string | undefined>(localKey?.keyId);
  const pqSecretRef = useRef<Uint8Array | undefined>(localKey?.pqSecret);
  const [keyLoaded, setKeyLoaded] = useState(localKey !== null);
  const [decryptedWith, setDecryptedWith] = useState<DecryptPath | null>(null);
  const [agentCredential, setAgentCredential] = useState("");
  const [decrypted, setDecrypted] = useState<DecryptedQuarantineObject | null>(null);
  // Recipient key id that opened a version 2 envelope; a hardware-key approval reports it.
  const decryptKeyIdRef = useRef<string | undefined>(undefined);
  const [decryptError, setDecryptError] = useState<ErrorText | null>(null);
  // Findings of the last scan with the current rules in this view; they carry matched text.
  const [rescanFindings, setRescanFindings] = useState<QuarantineScanFinding[] | null>(null);
  const [scanning, setScanning] = useState(false);
  // The finding excerpt that the reviewer is about to allow for this writer.
  const [allowing, setAllowing] = useState<{ finding: QuarantineScanFinding; excerpt: string } | null>(null);
  const [decrypting, setDecrypting] = useState(false);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const [busy, setBusy] = useState(false);
  const selectionGeneration = useRef(0);
  // An import that finishes after this detail closes (disconnect, expired session) is dropped.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const record = detail?.record ?? item;
  // The loader reads the session through a ref. A new session (a new sign-in after
  // the old one ended, or an added token) must not reload the item: a reload
  // clears the decrypted view.
  const sessionRef = useRef({ tokens, onUnauthorized });
  useLayoutEffect(() => {
    sessionRef.current = { tokens, onUnauthorized };
  }, [tokens, onUnauthorized]);
  const loadFailed = useRef(false);

  const loadDetail = useCallback(async (generation: number) => {
    const session = sessionRef.current;
    loadFailed.current = false;
    try {
      const response = await fetchItem(session.tokens, item.quarantine_id);
      if (generation === selectionGeneration.current) setDetail(response);
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      loadFailed.current = true;
      if (sessionExpired(session.tokens, error)) session.onUnauthorized();
      setLoadError(describeError(error, "load failed"));
    }
  }, [item.quarantine_id]);

  // Invalidate old crypto completions and clear plaintext before selection can paint.
  useLayoutEffect(() => {
    const generation = ++selectionGeneration.current;
    setDetail(null);
    setDecrypted(null);
    setRescanFindings(null);
    setScanning(false);
    setAllowing(null);
    decryptKeyIdRef.current = undefined;
    setDecryptError(null);
    setConfirmation(null);
    setLoadError(null);
    setAgentCredential("");
    setBusy(false);
    setDecrypting(false);
    loadDetail(generation).catch(() => undefined);
    return () => {
      selectionGeneration.current += 1;
    };
  }, [loadDetail]);

  // A load that failed (for example, the session ended) runs again with the new session.
  useEffect(() => {
    if (!loadFailed.current) return;
    setLoadError(null);
    loadDetail(selectionGeneration.current).catch(() => undefined);
  }, [tokens, loadDetail]);

  const importKey = useCallback(async () => {
    setDecryptError(null);
    try {
      // Hardware-key mode shows no import control; the import refuses a call all the same.
      const key = await (hardwareKeyMode ? importDecryptionKeyPem(keyPem, true) : importDecryptionKeyPem(keyPem));
      const keyId = await recipientKeyIdFromPem(keyPem);
      if (!mounted.current) return;
      keyIdRef.current = keyId;
      keyRef.current = key;
      pqSecretRef.current = undefined;
      setKeyLoaded(true);
      onKeyImported?.({ key, keyId });
      setKeyPem(""); // drop the PEM text immediately; the CryptoKey is non-extractable
    } catch (error) {
      if (mounted.current) setDecryptError({ text: error instanceof DecryptError ? error.message : "key import failed" });
    }
  }, [keyPem, onKeyImported, hardwareKeyMode]);

  const replaceKey = useCallback(() => {
    keyRef.current = null;
    keyIdRef.current = undefined;
    pqSecretRef.current = undefined;
    setKeyLoaded(false);
    setDecryptError(null);
    onKeyImported?.(null);
  }, [onKeyImported]);

  const decryptContext = useCallback(
    () => ({
      hardwareKeyMode,
      keyLoaded: keyRef.current !== null || pqSecretRef.current !== undefined,
      pqUnlocked: pqSecretRef.current !== undefined,
      ...(keyIdRef.current === undefined ? {} : { localKeyId: keyIdRef.current }),
      securityKeys: securityKeys?.keys ?? [],
    }),
    [hardwareKeyMode, securityKeys],
  );

  const decrypt = useCallback(async () => {
    if (!detail) return;
    const agentPath = decryptMethod(detail, decryptContext()) !== "local";
    const pqSecret = pqSecretRef.current;
    const pqKeyId = keyIdRef.current;
    const generation = selectionGeneration.current;
    setDecryptError(null);
    try {
      const opened = await decryptItemWithKeyId(detail, {
        useAgent: agentPath,
        agentCredential,
        tokens,
        localKey: keyRef.current,
        localKeyId: keyIdRef.current,
        ...(pqSecret !== undefined && pqKeyId !== undefined ? { pqKey: { secretKey: pqSecret, keyId: pqKeyId } } : {}),
      });
      if (opened && generation === selectionGeneration.current) {
        decryptKeyIdRef.current = opened.keyId;
        setDecrypted(opened.decrypted);
        setDecryptedWith(decryptedWithLabel(detail, agentPath, hardwareKeyMode));
        onDecrypted?.(detail.record, opened.decrypted);
      }
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      setDecrypted(null);
      setDecryptError({ text: error instanceof DecryptError ? error.message : "decryption failed" });
    }
  }, [detail, decryptContext, hardwareKeyMode, agentCredential, tokens, onDecrypted]);

  // One touch opens the decrypt key of the security key, then the item.
  const decryptWithSecurityKey = useCallback(async () => {
    if (!detail || !securityKeys) return;
    const generation = selectionGeneration.current;
    setDecryptError(null);
    try {
      const unlocked = await unlockDecryptKey(securityKeys.rpId, itemSecurityKeys(detail, securityKeys.keys));
      if (!mounted.current) return;
      keyRef.current = unlocked.key;
      keyIdRef.current = unlocked.keyId;
      pqSecretRef.current = unlocked.pqSecret;
      setKeyLoaded(true);
      onKeyImported?.(unlocked);
    } catch (error) {
      if (mounted.current && generation === selectionGeneration.current) {
        setDecryptError({ text: error instanceof HardwareKeyError ? error.message : "security key decryption failed" });
      }
      return;
    }
    // The key stays loaded, but an item selected during the prompt must not get this item's content.
    if (generation !== selectionGeneration.current) return;
    // The hybrid key wrap also needs the review agent; without its credential the reviewer continues there.
    if (decryptMethod(detail, decryptContext()) === "agent" && agentCredential.length < 32) return;
    await decrypt();
  }, [detail, securityKeys, onKeyImported, decrypt, decryptContext, agentCredential]);

  const runAction = useCallback(
    async (action: RunnableAction) => {
      let generation = selectionGeneration.current;
      setBusy(true);
      setDecryptError(null);
      try {
        await executeAction(action, {
          tokens,
          item: record,
          decrypted,
          onAction,
          ...(decryptKeyIdRef.current ? { keyId: decryptKeyIdRef.current } : {}),
        });
      } catch (error) {
        if (generation !== selectionGeneration.current) return;
        if (sessionExpired(tokens, error)) onUnauthorized();
        setConfirmation(null);
        setDecryptError(describeError(error, "action failed"));
        if (
          error instanceof ApiError &&
          (error.code === "quarantine_review_changed" || error.code === "quarantine_hash_mismatch")
        ) {
          generation = ++selectionGeneration.current;
          setDetail(null);
          setDecrypted(null);
          setRescanFindings(null);
          setLoadError(null);
          await loadDetail(generation);
        }
        if (generation === selectionGeneration.current) setBusy(false);
      }
    },
    [decrypted, record, tokens, onAction, onUnauthorized, loadDetail],
  );

  const rescan = useCallback(async () => {
    if (!detail || !decrypted) return;
    const generation = selectionGeneration.current;
    setScanning(true);
    setDecryptError(null);
    try {
      const response = await reevaluateItem(tokens, detail.record.quarantine_id, decrypted);
      if (generation !== selectionGeneration.current) return;
      const next = { ...detail.record, reevaluation: response.reevaluation };
      setDetail({ ...detail, record: next });
      setRescanFindings(response.scan_findings);
      onReevaluated?.(next);
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      if (sessionExpired(tokens, error)) onUnauthorized();
      setDecryptError(describeError(error, "scan failed"));
    }
    if (generation === selectionGeneration.current) setScanning(false);
  }, [detail, decrypted, tokens, onReevaluated, onUnauthorized]);

  // importKey/decrypt/runAction handle their own errors internally; the catch is
  // only a safety net so the fire-and-forget call sites below stay lint-clean.
  const handleImport = useCallback(() => {
    importKey().catch(() => undefined);
  }, [importKey]);

  const handleDecrypt = useCallback(() => {
    setDecrypting(true);
    decrypt()
      .catch(() => undefined)
      .finally(() => {
        if (mounted.current) setDecrypting(false);
      });
  }, [decrypt]);

  const handleSecurityKey = useCallback(() => {
    setBusy(true);
    setDecrypting(true);
    decryptWithSecurityKey()
      .catch(() => undefined)
      .finally(() => {
        if (mounted.current) {
          setBusy(false);
          setDecrypting(false);
        }
      });
  }, [decryptWithSecurityKey]);

  const handleRunAction = useCallback(
    (action: RunnableAction) => {
      runAction(action).catch(() => undefined);
    },
    [runAction],
  );

  const pendingAction = pendingFor(confirmation, record);
  const { canReview, canApprove, canReject, canReconcile, canFinalize, supportsApproval, showApprove, actionable } = reviewState(record);
  const authorized = hasScope(tokens, "review");
  const method = detail ? decryptMethod(detail, { ...decryptContext(), keyLoaded }) : null;

  // d decrypts; a, r and p open approve, reject and postpone. Each action still asks for a confirmation.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (shortcutsOff(event) || busy) return;
      if (event.key === "d" && detail && !decrypted && !decrypting) {
        event.preventDefault();
        if (method === "key") handleSecurityKey();
        else if (method === "local") handleDecrypt();
        else document.querySelector<HTMLElement>('[data-testid="agent-credential"], [data-testid="key-input"]')?.focus();
        return;
      }
      if (!authorized) return;
      if (event.key === "a" && showApprove && decrypted) setConfirmation({ action: "approve", record });
      else if (event.key === "r" && (canReview || canReject)) setConfirmation({ action: "reject", record });
      else if (event.key === "p" && canReview) handleRunAction("postpone");
      else return;
      event.preventDefault();
    };
    globalThis.addEventListener("keydown", onKey);
    return () => globalThis.removeEventListener("keydown", onKey);
  }, [authorized, busy, canReject, canReview, decrypted, decrypting, detail, handleDecrypt, handleRunAction, handleSecurityKey, method, record, showApprove]);

  const actions = (
    <ActionBar
      visible={actionable}
      canReview={canReview}
      canApprove={canApprove}
      canReject={canReject}
      canReconcile={canReconcile}
      canFinalize={canFinalize}
      kind={record.kind}
      supportsApproval={supportsApproval}
      hasDecrypted={decrypted !== null}
      authorized={authorized}
      busy={busy}
      compact={narrow}
      touch={isHardwareSession(tokens)}
      pendingAction={pendingAction}
      onOpenAction={(action) => setConfirmation({ action, record })}
      onCancel={() => setConfirmation(null)}
      onRunAction={handleRunAction}
      masked={
        decrypted && canMask(record) ? (
          <MaskApprove
            key={`${record.quarantine_id}:${record.sha256}`}
            tokens={tokens}
            record={record}
            decrypted={decrypted}
            {...(decryptKeyIdRef.current ? { keyId: decryptKeyIdRef.current } : {})}
            disabled={busy || !authorized}
            compact={narrow}
            onAction={onAction}
            onUnauthorized={onUnauthorized}
          />
        ) : null
      }
    />
  );

  return (
    <section data-testid="item-detail" className={`flex min-w-0 flex-col ${narrow ? "pb-24" : ""}`}>
      <header className="flex flex-col gap-3 border-b border-line pb-4">
        <ItemNavigation narrow={narrow} position={position} onClose={onClose} />
        <div className="flex flex-wrap items-start gap-x-4 gap-y-3">
          <div className="flex min-w-0 flex-[1_1_16rem] flex-col gap-1.5">
            <h2 data-testid="item-summary" className="break-words text-lg font-semibold leading-snug">
              {itemTitle(record, decrypted)}
            </h2>
            <p data-testid="item-meta" className="text-sm text-muted">{metaLine(record)}</p>
            <StatusChips record={record} expiryWindowDays={expiryWindowDays} />
          </div>
          {!narrow && actions}
        </div>
      </header>

      <div className="flex flex-col gap-4 pt-4">
        {!authorized && onAddReviewToken && <TokenPrompt scope="review" onSubmit={onAddReviewToken} />}
        {loadError && <Banner kind="error" text={loadError.text} title={loadError.code} />}
        {decryptError && (
          <Banner kind="error" text={decryptError.text} title={decryptError.code} onDismiss={() => setDecryptError(null)} />
        )}
        {canReconcile && (
          <Banner
            kind="info"
            text="The review side effect may or may not have reached Hindsight. Reconcile explicitly; nothing is replayed automatically."
          />
        )}
        {canFinalize && (
          <Banner
            kind="info"
            text="Hindsight completed the original action. Finalize the same decision without calling Hindsight again. Retain approval still requires the exact decrypted object."
          />
        )}

        <ItemFindings
          record={record}
          decrypted={decrypted}
          rescanFindings={rescanFindings}
          scanning={scanning || busy}
          mayReview={canReview && authorized}
          canCreateException={tokens !== "host"}
          rescan={rescan}
          onOpenItem={onOpenItem}
          onAllow={(finding, excerpt) => setAllowing({ finding, excerpt })}
        />
        {allowing && record.writer_id && (
          <ExceptionForm
            key={`${allowing.finding.rule}:${allowing.excerpt}`}
            session={tokens}
            writer={record.writer_id}
            request={{
              quarantine_id: record.quarantine_id,
              category: allowing.finding.category,
              rule: allowing.finding.rule,
              excerpt: allowing.excerpt,
            }}
            onDone={(message) => {
              setAllowing(null);
              onAction(message);
            }}
            onCancel={() => setAllowing(null)}
            onUnauthorized={onUnauthorized}
          />
        )}

        {decrypted ? (
          <DecryptedView decryptedWith={decryptedWith} record={record} decrypted={decrypted} />
        ) : (
          detail &&
          method !== null && (
            <DecryptControls
              detail={detail}
              method={method}
              securityKeyHint={securityKeyHint(detail, { ...decryptContext(), keyLoaded })}
              onSecurityKey={handleSecurityKey}
              hardwareKeyMode={hardwareKeyMode}
              agentCredential={agentCredential}
              setAgentCredential={setAgentCredential}
              keyPem={keyPem}
              setKeyPem={setKeyPem}
              keyLoaded={keyLoaded}
              busy={busy}
              decrypting={decrypting}
              authorized={authorized}
              onImport={handleImport}
              onDecrypt={handleDecrypt}
              onReplaceKey={replaceKey}
            />
          )
        )}

        <Details record={record} decrypted={decrypted} />
      </div>

      {narrow && actionable && (
        <div className="fixed inset-x-0 bottom-0 z-30 border-t border-line bg-card px-3 py-2.5 pb-[max(0.625rem,env(safe-area-inset-bottom))]">
          {actions}
        </div>
      )}
    </section>
  );
}

function ItemFindings({ record, decrypted, rescanFindings, scanning, mayReview, canCreateException, rescan, onOpenItem, onAllow }: {
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject | null;
  readonly rescanFindings: QuarantineScanFinding[] | null;
  readonly scanning: boolean;
  readonly mayReview: boolean;
  readonly canCreateException: boolean;
  readonly rescan: () => Promise<void>;
  readonly onOpenItem: Props["onOpenItem"];
  readonly onAllow: (finding: QuarantineScanFinding, excerpt: string) => void;
}) {
  const linkedId = record.kind === "security_event" && decrypted ? blockedContentId(decrypted.payload) : null;
  return (
    <WhyHeld
      record={record}
      decrypted={decrypted}
      rescanFindings={rescanFindings}
      scanning={scanning}
      help={kindExplanation(record.kind)}
      onScan={
        decrypted && mayReview && record.kind !== "security_event"
          ? () => {
              rescan().catch(() => undefined);
            }
          : undefined
      }
      onOpenBlocked={onOpenItem && linkedId ? () => onOpenItem(linkedId) : undefined}
      onAllow={
        mayReview && record.kind === "retain_request" && record.writer_id && canCreateException
          ? onAllow
          : undefined
      }
    />
  );
}

interface ActionBarProps extends ActionButtonsProps {
  readonly visible: boolean;
  readonly pendingAction: PendingAction;
  readonly onCancel: () => void;
  // A hardware-key session confirms the action with a touch.
  readonly touch?: boolean;
}

export function ActionBar(props: ActionBarProps) {
  if (!props.visible) return null;
  const { pendingAction, onCancel, onRunAction } = props;
  return (
    <>
      <ActionButtons {...props} />
      {pendingAction !== null && (
        <ConfirmBar
          pendingAction={pendingAction}
          kind={props.kind}
          busy={props.busy}
          touch={props.touch ?? false}
          onConfirm={() => onRunAction(pendingAction)}
          onCancel={onCancel}
        />
      )}
    </>
  );
}

export interface ActionButtonsProps {
  readonly canReview: boolean;
  readonly canApprove: boolean;
  readonly canReject: boolean;
  readonly canReconcile: boolean;
  readonly canFinalize: boolean;
  readonly kind: QuarantineKind;
  readonly supportsApproval: boolean;
  readonly hasDecrypted: boolean;
  readonly authorized: boolean;
  readonly busy: boolean;
  // Narrow screens: Postpone shows its icon only, and the buttons fill the bar.
  readonly compact?: boolean;
  // The masked approval of a held write, left of Approve.
  readonly masked?: ReactNode;
  readonly onOpenAction: (action: OpenAction) => void;
  readonly onRunAction: (action: RunnableAction) => void;
}

// Postpone, Reject, Approve: always in the same place, Approve on the right.
export function ActionButtons({
  canReview,
  canApprove,
  canReject,
  canReconcile,
  canFinalize,
  kind,
  supportsApproval,
  hasDecrypted,
  authorized,
  busy,
  compact = false,
  masked = null,
  onOpenAction,
  onRunAction,
}: ActionButtonsProps) {
  const showApprove = (canReview && supportsApproval) || canApprove;
  const grow = compact ? "flex-1" : "";
  const hint = actionHint(showApprove, hasDecrypted, authorized);
  return (
    <div data-testid="actions" className={`flex flex-wrap items-center gap-2 ${compact ? "w-full" : "ml-auto justify-end"}`}>
      {canReview && (
        <Button
          tone="secondary"
          icon={Clock}
          onClick={() => onRunAction("postpone")}
          disabled={busy || !authorized}
          data-testid="postpone"
          aria-label="Postpone"
          title={reviewTokenTitle(authorized)}
        >
          {!compact && "Postpone"}
        </Button>
      )}
      {(canReview || canReject) && (
        <Button
          tone="danger"
          icon={X}
          onClick={() => onOpenAction("reject")}
          disabled={busy || !authorized}
          data-testid="reject-open"
          title={reviewTokenTitle(authorized)}
          className={grow}
        >
          {rejectLabel(canFinalize, kind)}
        </Button>
      )}
      {masked}
      {showApprove && (
        <Button
          tone="approve"
          icon={hasDecrypted ? Check : Lock}
          onClick={() => onOpenAction("approve")}
          disabled={!hasDecrypted || busy || !authorized}
          data-testid="approve-open"
          title={approveTitle(hasDecrypted, authorized)}
          className={grow}
        >
          {approveLabel(canFinalize, kind)}
        </Button>
      )}
      {canReconcile && (
        <>
          <Button
            tone="secondary"
            onClick={() => onOpenAction("confirmed_not_applied")}
            disabled={busy || !authorized}
            data-testid="reconcile-not-applied-open"
            title={reviewTokenTitle(authorized)}
            className={grow}
          >
            Confirm not applied
          </Button>
          <Button
            tone="approve"
            onClick={() => onOpenAction("confirmed_applied")}
            disabled={busy || !authorized}
            data-testid="reconcile-applied-open"
            title={reviewTokenTitle(authorized)}
            className={grow}
          >
            Confirm applied
          </Button>
        </>
      )}
      {hint && (
        <p data-testid="action-hint" className={`basis-full text-xs text-muted ${compact ? "text-center" : "text-right"}`}>
          {hint}
        </p>
      )}
    </div>
  );
}

interface ConfirmBarProps {
  readonly pendingAction: OpenAction;
  readonly kind: QuarantineKind;
  readonly busy: boolean;
  readonly touch?: boolean;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

const CONFIRM_TONE: Record<OpenAction, ButtonTone> = {
  approve: "approve",
  reject: "solidDanger",
  confirmed_applied: "approve",
  confirmed_not_applied: "primary",
};

const CONFIRM_TITLE: Record<OpenAction, string> = {
  approve: "Confirm approval",
  reject: "Confirm",
  confirmed_applied: "Reconcile",
  confirmed_not_applied: "Reconcile",
};

// The confirmation of one action, in a dialog.
export function ConfirmBar({ pendingAction, kind, busy, touch = false, onConfirm, onCancel }: ConfirmBarProps) {
  return (
    <Dialog
      title={CONFIRM_TITLE[pendingAction]}
      testId="confirm-bar"
      onClose={() => {
        if (!busy) onCancel();
      }}
      footer={
        <>
          <Button tone="secondary" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button tone={CONFIRM_TONE[pendingAction]} icon={touch ? KeyRound : undefined} onClick={onConfirm} disabled={busy} data-testid="confirm-action">
            {confirmLabel(busy, pendingAction)}
          </Button>
        </>
      }
    >
      <p>{confirmPrompt(pendingAction, kind)}</p>
      {touch && <p className="text-muted">Your security key asks for a touch to confirm.</p>}
    </Dialog>
  );
}

interface DecryptControlsProps {
  readonly detail: QuarantineItemResponse;
  readonly method: DecryptMethod;
  // Hides the pasted key: the review agent is the only path.
  readonly hardwareKeyMode?: boolean;
  readonly agentCredential: string;
  readonly setAgentCredential: (value: string) => void;
  readonly keyPem: string;
  readonly setKeyPem: (value: string) => void;
  readonly keyLoaded: boolean;
  readonly busy: boolean;
  readonly decrypting?: boolean;
  readonly authorized: boolean;
  readonly onImport: () => void;
  readonly onDecrypt: () => void;
  readonly onReplaceKey: () => void;
  // Why a security key cannot open this item; shown in place of the usual hint.
  readonly securityKeyHint?: string | null;
  readonly onSecurityKey?: () => void;
}

function envelopeHint(method: DecryptMethod, keyLoaded: boolean, hardwareKeyMode: boolean): string {
  if (method === "local") {
    return hardwareKeyMode ? "The security key is unlocked for this tab." : "The decryption key is imported in this tab (non-extractable).";
  }
  if (method === "key") return "Touch an enrolled security key to decrypt it, or use the trusted local review agent.";
  if (method === "either") {
    return "Paste the quarantine decryption key, or use the trusted local review agent for a hardware-backed key. A pasted key never leaves this browser tab.";
  }
  if (keyLoaded) return "The imported key is not a recipient of this item. Use the trusted local review agent, or replace the key.";
  return "It opens with the trusted local review agent. No private key enters the browser.";
}

const FIELD_CLASS = "w-full rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand";

// The decrypt card: locked, decrypting, then the content replaces it. The
// console selects the method; only the review agent asks for a credential.
export function DecryptControls({
  detail, method, hardwareKeyMode = false, agentCredential, setAgentCredential,
  keyPem, setKeyPem, keyLoaded, busy, decrypting = false, authorized, onImport, onDecrypt, onReplaceKey,
  securityKeyHint = null, onSecurityKey,
}: DecryptControlsProps) {
  // Every method except an imported key keeps the review agent as an alternative.
  const agent = method !== "local";
  const canReplace = keyLoaded && !hardwareKeyMode && detail.encrypted.encryption.provider === undefined;
  return (
    <Section title="Content" icon={MessageSquare} testId="decrypt-card" aside={<span className="text-xs text-muted">{formatBytes(JSON.stringify(detail.encrypted).length)} encrypted</span>}>
      <div className="flex flex-col items-center gap-2 py-2 text-center">
        <span className="flex size-10 items-center justify-center rounded-full bg-brand/12 text-brand-fg">
          {decrypting ? <LockOpen aria-hidden="true" className="size-5 animate-pulse" /> : <Lock aria-hidden="true" className="size-5" />}
        </span>
        <p className="font-medium">{decrypting ? "Decrypting..." : "Content is encrypted"}</p>
        <p className="max-w-md text-muted">
          {securityKeyHint === null ? envelopeHint(method, keyLoaded, hardwareKeyMode) : (
            <span data-testid="security-key-hint">{securityKeyHint}</span>
          )}
        </p>
      </div>
      {method === "key" && (
        <Button tone="primary" icon={KeyRound} onClick={onSecurityKey} disabled={busy} data-testid="decrypt-security-key" className="self-center">
          Decrypt with security key
        </Button>
      )}
      {method === "local" && (
        <div className="flex flex-wrap justify-center gap-2">
          <Button tone="primary" icon={LockOpen} onClick={onDecrypt} disabled={decrypting} data-testid="decrypt">
            Decrypt
          </Button>
          <Button tone="ghost" onClick={onReplaceKey} data-testid="replace-key">
            Replace key
          </Button>
        </div>
      )}
      {method === "either" && (
        <div className="flex flex-col gap-2">
          <label className="flex flex-col gap-1 text-xs text-muted">
            <span>Quarantine decryption key (PKCS8 PEM)</span>
            <textarea
              value={keyPem}
              onChange={(e) => setKeyPem(e.target.value)}
              rows={4}
              spellCheck={false}
              data-testid="key-input"
              placeholder="Paste the PEM key here"
              className={`${FIELD_CLASS} mono text-xs`}
            />
          </label>
          <Button tone="primary" icon={KeyRound} onClick={onImport} disabled={!keyPem.trim()} data-testid="import-key" className="self-start">
            Import key
          </Button>
          <p className="flex items-center gap-2 pt-1 text-xs text-muted">
            <span className="h-px flex-1 bg-line" />
            <span>or</span>
            <span className="h-px flex-1 bg-line" />
          </p>
        </div>
      )}
      {agent && (
        <form
          className="flex flex-col gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            onDecrypt();
          }}
        >
          <label className="flex flex-col gap-1 text-xs text-muted">
            <span>Review agent credential</span>
            <input
              type="password"
              value={agentCredential}
              onChange={(e) => setAgentCredential(e.target.value)}
              autoComplete="off"
              data-testid="agent-credential"
              placeholder="Local review agent credential"
              className={`${FIELD_CLASS} mono`}
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <Button
              type="submit"
              tone={method === "agent" ? "primary" : "secondary"}
              icon={LockOpen}
              disabled={agentCredential.length < 32 || busy || decrypting || !authorized}
              data-testid="decrypt-agent"
            >
              Decrypt with review agent
            </Button>
            {canReplace && (
              <Button tone="ghost" onClick={onReplaceKey} data-testid="replace-key">
                Replace key
              </Button>
            )}
          </div>
        </form>
      )}
    </Section>
  );
}
