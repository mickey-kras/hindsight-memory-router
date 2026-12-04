import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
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
import { formatBytes } from "../lib/format";
import { HardwareKeyError } from "../lib/hardwareKey";
import { unlockDecryptKey, type DecryptKeys } from "../lib/prfDecrypt";
import { summarize, summaryLine } from "../lib/itemSummary";
import { describeError, type ErrorText } from "../lib/reviewText";
import { Banner } from "./Banner";
import { TokenPrompt } from "./TokenPrompt";
import { DecryptedView } from "./DecryptedView";
import { blockedContentId } from "../lib/payloadView";
import { CurrentRules, ItemDetails, StatusLine, TechnicalDetails, WhyHeld } from "./ItemFacts";
import {
  actionHint,
  approveLabel,
  approveTitle,
  kindExplanation,
  confirmButtonClass,
  confirmLabel,
  confirmPrompt,
  decryptItemWithKeyId,
  decryptMethod,
  executeAction,
  needsReviewAgent,
  itemSecurityKeys,
  rejectLabel,
  securityKeyHint,
  reviewTokenTitle,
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
  // Other loaded items with the same kind, reason, and writer, and a way to select them all.
  readonly sameGroup?: { readonly others: number; readonly onSelect: () => void };
  // Opens another item by ID: the blocked content that a security event reports.
  readonly onOpenItem?: (quarantineId: string) => void;
}

type DecryptPath = "local key" | "review agent" | "security key";

export interface ImportedKey {
  readonly key: CryptoKey;
  // Recipient key id of the imported key; selects its wrap in version 2 envelopes.
  readonly keyId: string;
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
  sameGroup,
  onOpenItem,
}: Props) {
  const [detail, setDetail] = useState<QuarantineItemResponse | null>(null);
  const [loadError, setLoadError] = useState<ErrorText | null>(null);
  const [keyPem, setKeyPem] = useState("");
  const keyRef = useRef<CryptoKey | null>(localKey?.key ?? null);
  const keyIdRef = useRef<string | undefined>(localKey?.keyId);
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
  const [confirmation, setConfirmation] = useState<{
    action: OpenAction;
    record: QuarantineItemSummary;
  } | null>(null);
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
  const linkedId = record.kind === "security_event" && decrypted ? blockedContentId(decrypted.payload) : null;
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
    decryptKeyIdRef.current = undefined;
    setDecryptError(null);
    setConfirmation(null);
    setLoadError(null);
    setAgentCredential("");
    setBusy(false);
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
    setKeyLoaded(false);
    setDecryptError(null);
    onKeyImported?.(null);
  }, [onKeyImported]);

  const decryptContext = useCallback(
    () => ({
      hardwareKeyMode,
      keyLoaded: keyRef.current !== null,
      ...(keyIdRef.current === undefined ? {} : { localKeyId: keyIdRef.current }),
      securityKeys: securityKeys?.keys ?? [],
    }),
    [hardwareKeyMode, securityKeys],
  );

  const decrypt = useCallback(async () => {
    if (!detail) return;
    const agentPath = decryptMethod(detail, decryptContext()) !== "local";
    const generation = selectionGeneration.current;
    setDecryptError(null);
    try {
      const opened = await decryptItemWithKeyId(detail, {
        useAgent: agentPath,
        agentCredential,
        tokens,
        localKey: keyRef.current,
        localKeyId: keyIdRef.current,
      });
      if (opened && generation === selectionGeneration.current) {
        decryptKeyIdRef.current = opened.keyId;
        setDecrypted(opened.decrypted);
        const keyPath = hardwareKeyMode ? "security key" : "local key";
        setDecryptedWith(needsReviewAgent(detail, agentPath) ? "review agent" : keyPath);
      }
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      setDecrypted(null);
      setDecryptError({ text: error instanceof DecryptError ? error.message : "decryption failed" });
    }
  }, [detail, decryptContext, hardwareKeyMode, agentCredential, tokens]);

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
    await decrypt();
  }, [detail, securityKeys, onKeyImported, decrypt]);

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
    decrypt().catch(() => undefined);
  }, [decrypt]);

  const handleRunAction = useCallback(
    (action: RunnableAction) => {
      runAction(action).catch(() => undefined);
    },
    [runAction],
  );

  const pendingAction =
    confirmation?.record.quarantine_id === record.quarantine_id &&
    confirmation.record.sha256 === record.sha256 &&
    confirmation.record.updated_at === record.updated_at &&
    confirmation.record.status === record.status
      ? confirmation.action
      : null;
  const canFinalize = record.status === "review_side_effect_completed";
  const canApprove = canFinalize && record.kind === "retain_request";
  const canReject = canFinalize && record.kind === "recalled_memory";
  const canReview = record.status === "pending" || record.status === "postponed";
  const supportsApproval = ["retain_request", "recalled_memory", "blocked_content"].includes(record.kind);
  const explanation = kindExplanation(record.kind);
  const canReconcile = record.status === "review_side_effect_started";
  const authorized = hasScope(tokens, "review");

  return (
    <section
      data-testid="item-detail"
      className="flex flex-col gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
    >
      <div className="flex items-start justify-between gap-2">
        <h2 data-testid="item-summary" className="min-w-0 break-words text-sm font-medium text-zinc-100">
          {summaryLine(summarize(record, decrypted))}
        </h2>
        <button
          onClick={onClose}
          aria-label="close detail"
          className="shrink-0 rounded-lg border border-zinc-700 px-2 py-1 text-xs text-zinc-400 hover:bg-zinc-800"
        >
          close
        </button>
      </div>
      <StatusLine record={record} />
      <WhyHeld record={record} decrypted={decrypted} />
      {sameGroup && sameGroup.others > 0 && (
        <p data-testid="same-group" className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
          {sameGroup.others} other loaded {sameGroup.others === 1 ? "item has" : "items have"} the same kind, reason, and writer.
          <button
            onClick={sameGroup.onSelect}
            data-testid="same-group-select"
            className="rounded-md border border-zinc-700 px-2 py-0.5 text-zinc-300 hover:bg-zinc-800"
          >
            Select all {sameGroup.others + 1} for bulk review
          </button>
        </p>
      )}
      {onOpenItem && linkedId && (
        <p data-testid="blocked-content-link" className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
          <span>A separate item holds the content that the router blocked.</span>
          <button
            onClick={() => onOpenItem(linkedId)}
            data-testid="blocked-content-open"
            className="rounded-md border border-zinc-700 px-2 py-0.5 text-zinc-300 hover:bg-zinc-800"
          >
            Open the blocked content
          </button>
        </p>
      )}

      {!authorized && onAddReviewToken && (
        <TokenPrompt scope="review" onSubmit={onAddReviewToken} />
      )}

      {loadError && <Banner kind="error" text={loadError.text} title={loadError.code} />}
      {detail && !decrypted && (
        <DecryptControls
          detail={detail}
          method={decryptMethod(detail, { ...decryptContext(), keyLoaded })}
          securityKeyHint={securityKeyHint(detail, { ...decryptContext(), keyLoaded })}
          onSecurityKey={() => {
            setBusy(true);
            decryptWithSecurityKey()
              .catch(() => undefined)
              .finally(() => {
                if (mounted.current) setBusy(false);
              });
          }}
          hardwareKeyMode={hardwareKeyMode}
          agentCredential={agentCredential}
          setAgentCredential={setAgentCredential}
          keyPem={keyPem}
          setKeyPem={setKeyPem}
          keyLoaded={keyLoaded}
          busy={busy}
          authorized={authorized}
          onImport={handleImport}
          onDecrypt={handleDecrypt}
          onReplaceKey={replaceKey}
        />
      )}

      {decryptError && (
        <Banner kind="error" text={decryptError.text} title={decryptError.code} onDismiss={() => setDecryptError(null)} />
      )}

      <CurrentRules
        record={record}
        decrypted={decrypted}
        findings={rescanFindings}
        busy={scanning || busy}
        onScan={
          decrypted && canReview && authorized && record.kind !== "security_event"
            ? () => {
                rescan().catch(() => undefined);
              }
            : undefined
        }
      />

      {decrypted && (
        <DecryptedView decryptedWith={decryptedWith} record={record} decrypted={decrypted} />
      )}

      <ItemDetails record={record} decrypted={decrypted} />
      <TechnicalDetails record={record} decrypted={decrypted} />

      <p data-testid="kind-explanation" className="text-xs text-zinc-400">{explanation}</p>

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

      <ActionBar
        visible={canReview || canReconcile || canFinalize}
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
        pendingAction={pendingAction}
        onOpenAction={(action) => setConfirmation({ action, record })}
        onCancel={() => setConfirmation(null)}
        onRunAction={handleRunAction}
      />
    </section>
  );
}

interface ActionBarProps extends ActionButtonsProps {
  readonly visible: boolean;
  readonly pendingAction: PendingAction;
  readonly onCancel: () => void;
}

export function ActionBar(props: ActionBarProps) {
  if (!props.visible) return null;
  const { pendingAction, onCancel, onOpenAction, onRunAction } = props;
  return (
    <div className="sticky bottom-0 -mx-4 -mb-4 border-t border-zinc-800 bg-zinc-900/95 px-4 py-3 backdrop-blur">
      {pendingAction === null ? (
        <ActionButtons
          canReview={props.canReview}
          canApprove={props.canApprove}
          canReject={props.canReject}
          canReconcile={props.canReconcile}
          canFinalize={props.canFinalize}
          kind={props.kind}
          supportsApproval={props.supportsApproval}
          hasDecrypted={props.hasDecrypted}
          authorized={props.authorized}
          busy={props.busy}
          onOpenAction={onOpenAction}
          onRunAction={onRunAction}
        />
      ) : (
        <ConfirmBar
          pendingAction={pendingAction}
          kind={props.kind}
          busy={props.busy}
          onConfirm={() => onRunAction(pendingAction)}
          onCancel={onCancel}
        />
      )}
    </div>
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
  readonly onOpenAction: (action: OpenAction) => void;
  readonly onRunAction: (action: RunnableAction) => void;
}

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
  onOpenAction,
  onRunAction,
}: ActionButtonsProps) {
  const showApprove = (canReview && supportsApproval) || canApprove;
  const hint = actionHint(showApprove, hasDecrypted, authorized);
  return (
    <div className="flex flex-wrap items-center gap-2">
      {(canReview || canApprove || canReject) && (
        <>
          {showApprove && (
            <button
              onClick={() => onOpenAction("approve")}
              disabled={!hasDecrypted || busy || !authorized}
              data-testid="approve-open"
              title={approveTitle(hasDecrypted, authorized)}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
            >
              {approveLabel(canFinalize, kind)}
            </button>
          )}
          {(canReview || canReject) && (
            <button
              onClick={() => onOpenAction("reject")}
              disabled={busy || !authorized}
              data-testid="reject-open"
              className="rounded-lg bg-red-600/80 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-40"
            >
              {rejectLabel(canFinalize, kind)}
            </button>
          )}
          {canReview && (
            <button
              onClick={() => onRunAction("postpone")}
              disabled={busy || !authorized}
              data-testid="postpone"
              className="rounded-lg border border-zinc-600 px-4 py-2 text-sm font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
            >
              Postpone
            </button>
          )}
        </>
      )}
      {canReconcile && (
        <>
          <button
            onClick={() => onOpenAction("confirmed_applied")}
            disabled={busy || !authorized}
            data-testid="reconcile-applied-open"
            title={reviewTokenTitle(authorized)}
            className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
          >
            Confirm applied
          </button>
          <button
            onClick={() => onOpenAction("confirmed_not_applied")}
            disabled={busy || !authorized}
            data-testid="reconcile-not-applied-open"
            title={reviewTokenTitle(authorized)}
            className="rounded-lg border border-zinc-600 px-4 py-2 text-sm font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
          >
            Confirm not applied
          </button>
        </>
      )}
      {hint && (
        <span data-testid="action-hint" className="text-xs text-amber-300">
          {hint}
        </span>
      )}
    </div>
  );
}

interface ConfirmBarProps {
  readonly pendingAction: OpenAction;
  readonly kind: QuarantineKind;
  readonly busy: boolean;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

export function ConfirmBar({ pendingAction, kind, busy, onConfirm, onCancel }: ConfirmBarProps) {
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="confirm-bar">
      <span className="text-sm text-zinc-300">
        {confirmPrompt(pendingAction, kind)}
      </span>
      <button
        onClick={onConfirm}
        disabled={busy}
        data-testid="confirm-action"
        className={`rounded-lg px-4 py-2 text-sm font-medium text-white ${confirmButtonClass(pendingAction)} disabled:opacity-40`}
      >
        {confirmLabel(busy, pendingAction)}
      </button>
      <button
        onClick={onCancel}
        disabled={busy}
        className="rounded-lg border border-zinc-600 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800"
      >
        Cancel
      </button>
    </div>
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
    return hardwareKeyMode ? " Security key unlocked for this tab." : " Decryption key imported (non-extractable).";
  }
  if (method === "key") return " Touch an enrolled security key to decrypt, or use the trusted local review agent.";
  if (method === "either") {
    return " Use the trusted local review agent for a hardware-backed key, or paste the quarantine decryption key. A pasted key never leaves this browser tab.";
  }
  if (keyLoaded) return " The imported key is not a recipient of this item. Use the trusted local review agent or replace the key.";
  return " Use the trusted local review agent; no token private key enters the browser.";
}

export function DecryptControls({
  detail, method, hardwareKeyMode = false, agentCredential, setAgentCredential,
  keyPem, setKeyPem, keyLoaded, busy, authorized, onImport, onDecrypt, onReplaceKey,
  securityKeyHint = null, onSecurityKey,
}: DecryptControlsProps) {
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3">
      <div className="text-xs text-zinc-400">
        Encrypted envelope loaded ({formatBytes(JSON.stringify(detail.encrypted).length)}).
        {securityKeyHint === null ? envelopeHint(method, keyLoaded, hardwareKeyMode) : ""}
        {securityKeyHint !== null && (
          <span data-testid="security-key-hint" className="text-amber-300"> {securityKeyHint}</span>
        )}
      </div>
      {method === "key" && (
        <button
          onClick={onSecurityKey}
          disabled={busy}
          data-testid="decrypt-security-key"
          className="self-start rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          Decrypt with security key
        </button>
      )}
      {method !== "local" && (
        <>
          <input
            type="password"
            value={agentCredential}
            onChange={(e) => setAgentCredential(e.target.value)}
            autoComplete="off"
            data-testid="agent-credential"
            placeholder="Local review agent credential"
            className="mono rounded-lg border border-zinc-700 bg-zinc-900 p-2 text-xs outline-none focus:border-sky-500"
          />
          <button
            onClick={onDecrypt}
            disabled={agentCredential.length < 32 || busy || !authorized}
            data-testid="decrypt-agent"
            className="self-start rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            Decrypt with local agent
          </button>
          {keyLoaded && !hardwareKeyMode && detail.encrypted.encryption.provider === undefined && (
            <button
              onClick={onReplaceKey}
              data-testid="replace-key"
              className="self-start rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
            >
              Replace key
            </button>
          )}
        </>
      )}
      {method === "either" && (
        <>
          <textarea
            value={keyPem}
            onChange={(e) => setKeyPem(e.target.value)}
            rows={4}
            spellCheck={false}
            data-testid="key-input"
            placeholder="Paste PKCS8 PEM here"
            className="mono rounded-lg border border-zinc-700 bg-zinc-900 p-2 text-xs outline-none focus:border-sky-500"
          />
          <button
            onClick={onImport}
            disabled={!keyPem.trim()}
            data-testid="import-key"
            className="self-start rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
          >
            Import key
          </button>
        </>
      )}
      {method === "local" && (
        <div className="flex gap-2">
          <button
            onClick={onDecrypt}
            data-testid="decrypt"
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
          >
            Decrypt item
          </button>
          <button
            onClick={onReplaceKey}
            data-testid="replace-key"
            className="rounded-lg border border-zinc-600 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800"
          >
            Replace key
          </button>
        </div>
      )}
    </div>
  );
}
