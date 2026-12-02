import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, fetchItem, hasScope, sessionExpired, type AdminSession } from "../lib/api";
import { HardwareKeyError } from "../lib/hardwareKey";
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
} from "../lib/types";
import {
  BUCKET_LABEL,
  bucketOf,
  formatBytes,
  formatTime,
  KIND_LABEL,
  REASON_LABEL,
  REASON_STYLE,
  STATUS_LABEL,
  STATUS_STYLE,
  timeAgo,
  writerLabel,
} from "../lib/format";
import { Banner } from "./Banner";
import { CopyId } from "./QueueView";
import { TokenPrompt } from "./TokenPrompt";
import {
  actionHint,
  approveLabel,
  approveTitle,
  kindExplanation,
  confirmButtonClass,
  confirmLabel,
  confirmPrompt,
  decryptItemWithKeyId,
  executeAction,
  extractJoinedText,
  extractOrderedPayload,
  needsReviewAgent,
  rejectLabel,
  reviewTokenTitle,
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
  readonly onKeyImported?: (imported: ImportedKey) => void;
  readonly onAddReviewToken?: (token: string) => void;
}

type DecryptPath = "local key" | "review agent";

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
  onAddReviewToken,
}: Props) {
  const [detail, setDetail] = useState<QuarantineItemResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [keyPem, setKeyPem] = useState("");
  const keyRef = useRef<CryptoKey | null>(localKey?.key ?? null);
  const keyIdRef = useRef<string | undefined>(localKey?.keyId);
  const [keyLoaded, setKeyLoaded] = useState(localKey !== null);
  const [decryptedWith, setDecryptedWith] = useState<DecryptPath | null>(null);
  const [useAgent, setUseAgent] = useState(false);
  const [agentCredential, setAgentCredential] = useState("");
  const [decrypted, setDecrypted] = useState<DecryptedQuarantineObject | null>(null);
  // Recipient key id that opened a version 2 envelope; a hardware-key approval reports it.
  const decryptKeyIdRef = useRef<string | undefined>(undefined);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<{
    action: OpenAction;
    record: QuarantineItemSummary;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const selectionGeneration = useRef(0);
  const record = detail?.record ?? item;

  const loadDetail = useCallback(async (generation: number) => {
    try {
      const response = await fetchItem(tokens, item.quarantine_id);
      if (generation === selectionGeneration.current) setDetail(response);
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      if (sessionExpired(tokens, error)) onUnauthorized();
      setLoadError(error instanceof ApiError ? `${error.code}: ${error.message}` : "load failed");
    }
  }, [item.quarantine_id, tokens, onUnauthorized]);

  // Invalidate old crypto completions and clear plaintext before selection can paint.
  useLayoutEffect(() => {
    const generation = ++selectionGeneration.current;
    setDetail(null);
    setDecrypted(null);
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

  const importKey = useCallback(async () => {
    setDecryptError(null);
    try {
      const key = await importDecryptionKeyPem(keyPem);
      const keyId = await recipientKeyIdFromPem(keyPem);
      keyIdRef.current = keyId;
      keyRef.current = key;
      setKeyLoaded(true);
      onKeyImported?.({ key, keyId });
      setKeyPem(""); // drop the PEM text immediately; the CryptoKey is non-extractable
    } catch (error) {
      setDecryptError(error instanceof DecryptError ? error.message : "key import failed");
    }
  }, [keyPem, onKeyImported]);

  const decrypt = useCallback(async () => {
    if (!detail) return;
    const generation = selectionGeneration.current;
    setDecryptError(null);
    try {
      const opened = await decryptItemWithKeyId(detail, {
        useAgent,
        agentCredential,
        tokens,
        localKey: keyRef.current,
        localKeyId: keyIdRef.current,
      });
      if (opened && generation === selectionGeneration.current) {
        decryptKeyIdRef.current = opened.keyId;
        setDecrypted(opened.decrypted);
        setDecryptedWith(needsReviewAgent(detail, useAgent) ? "review agent" : "local key");
      }
    } catch (error) {
      if (generation !== selectionGeneration.current) return;
      setDecrypted(null);
      setDecryptError(error instanceof DecryptError ? error.message : "decryption failed");
    }
  }, [detail, useAgent, agentCredential, tokens]);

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
        setDecryptError(
          error instanceof ApiError || error instanceof HardwareKeyError
            ? `${error.code}: ${error.message}`
            : "action failed",
        );
        if (
          error instanceof ApiError &&
          (error.code === "quarantine_review_changed" || error.code === "quarantine_hash_mismatch")
        ) {
          generation = ++selectionGeneration.current;
          setDetail(null);
          setDecrypted(null);
          setLoadError(null);
          await loadDetail(generation);
        }
        if (generation === selectionGeneration.current) setBusy(false);
      }
    },
    [decrypted, record, tokens, onAction, onUnauthorized, loadDetail],
  );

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
  const reviewOnly = record.kind === "blocked_content";
  const supportsApproval = ["retain_request", "recalled_memory", "blocked_content"].includes(record.kind);
  const explanation = kindExplanation(record.kind);
  const joinedText = extractJoinedText(decrypted);
  const orderedPayload = extractOrderedPayload(decrypted);
  const canReconcile = record.status === "review_side_effect_started";
  const needsAgent = detail ? needsReviewAgent(detail, useAgent) : useAgent;
  const authorized = hasScope(tokens, "review");

  return (
    <section
      data-testid="item-detail"
      className="flex flex-col gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
    >
      <ItemMetadata record={record} onClose={onClose} />

      {record.audit_summary && (
        <p data-testid="audit-summary" className="break-words text-sm text-zinc-300">
          {record.audit_summary}
        </p>
      )}
      {explanation && <Banner kind="info" text={explanation} />}
      {!authorized && onAddReviewToken && (
        <TokenPrompt scope="review" onSubmit={onAddReviewToken} />
      )}

      {loadError && <Banner kind="error" text={loadError} />}
      {detail && !decrypted && (
        <DecryptControls
          detail={detail}
          needsAgent={needsAgent}
          useAgent={useAgent}
          setUseAgent={setUseAgent}
          agentCredential={agentCredential}
          setAgentCredential={setAgentCredential}
          keyPem={keyPem}
          setKeyPem={setKeyPem}
          keyLoaded={keyLoaded}
          busy={busy}
          authorized={authorized}
          onImport={handleImport}
          onDecrypt={handleDecrypt}
        />
      )}

      {decryptError && <Banner kind="error" text={decryptError} onDismiss={() => setDecryptError(null)} />}

      {decrypted && (
        <DecryptedView
          decryptedWith={decryptedWith}
          reviewOnly={reviewOnly}
          orderedPayload={orderedPayload}
          joinedText={joinedText}
          decrypted={decrypted}
        />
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

interface DecryptedViewProps {
  readonly decryptedWith?: DecryptPath | null;
  readonly reviewOnly: boolean;
  readonly orderedPayload: string | null;
  readonly joinedText: string | null;
  readonly decrypted: DecryptedQuarantineObject;
}

export function DecryptedView({ decryptedWith = null, reviewOnly, orderedPayload, joinedText, decrypted }: DecryptedViewProps) {
  return (
    <div className="rounded-lg border border-emerald-500/30 bg-zinc-950 p-3">
      <div className="mb-2 text-xs font-medium text-emerald-300" data-testid="decrypted-with">
        {decryptedWith ? `Decrypted with ${decryptedWith}` : "Decrypted locally"} - digest verified against the stored envelope
      </div>
      {reviewOnly && orderedPayload !== null && (
        <div className="mb-3">
          <h3 className="mb-1 text-xs font-medium text-emerald-300">Original field order under review</h3>
          <pre data-testid="ordered-payload" className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words text-xs text-zinc-200">
            {orderedPayload}
          </pre>
        </div>
      )}
      {reviewOnly && joinedText !== null && (
        <div className="mb-3">
          <h3 className="mb-1 text-xs font-medium text-zinc-300">Joined text under review</h3>
          <pre data-testid="joined-text" className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words text-xs text-zinc-200">
            {joinedText}
          </pre>
        </div>
      )}
      <pre
        data-testid="payload"
        className="mono max-h-80 overflow-auto whitespace-pre-wrap break-words text-xs text-zinc-200"
      >
        {JSON.stringify(decrypted, null, 2)}
      </pre>
    </div>
  );
}

interface DecryptControlsProps {
  readonly detail: QuarantineItemResponse;
  readonly needsAgent: boolean;
  readonly useAgent: boolean;
  readonly setUseAgent: (value: boolean) => void;
  readonly agentCredential: string;
  readonly setAgentCredential: (value: string) => void;
  readonly keyPem: string;
  readonly setKeyPem: (value: string) => void;
  readonly keyLoaded: boolean;
  readonly busy: boolean;
  readonly authorized: boolean;
  readonly onImport: () => void;
  readonly onDecrypt: () => void;
}

function envelopeHint(needsAgent: boolean, keyLoaded: boolean): string {
  if (needsAgent) return " Use the trusted local review agent; no token private key enters the browser.";
  if (keyLoaded) return " Decryption key imported (non-extractable).";
  return " Paste the quarantine decryption key. It never leaves this browser tab.";
}

export function DecryptControls({
  detail, needsAgent, useAgent, setUseAgent, agentCredential, setAgentCredential,
  keyPem, setKeyPem, keyLoaded, busy, authorized, onImport, onDecrypt,
}: DecryptControlsProps) {
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-zinc-800 bg-zinc-950 p-3">
      <div className="text-xs text-zinc-400">
        Encrypted envelope loaded ({formatBytes(JSON.stringify(detail.encrypted).length)}).
        {envelopeHint(needsAgent, keyLoaded)}
      </div>
      {detail.encrypted.encryption.provider === undefined && (
        <label className="flex items-center gap-2 text-xs text-zinc-300">
          <input
            type="checkbox"
            checked={useAgent}
            onChange={(e) => setUseAgent(e.target.checked)}
            data-testid="use-agent"
          />
          {"Use a hardware-backed key via local review agent"}
        </label>
      )}
      {needsAgent && (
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
        </>
      )}
      {!needsAgent && !keyLoaded && (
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
      {!needsAgent && keyLoaded && (
        <button
          onClick={onDecrypt}
          data-testid="decrypt"
          className="self-start rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
        >
          Decrypt item
        </button>
      )}
    </div>
  );
}

export function ItemMetadata({ record, onClose }: {
  readonly record: QuarantineItemSummary;
  readonly onClose: () => void;
}) {
  const meta: Array<[string, string]> = [
    ["Kind", KIND_LABEL[record.kind]],
    ["SHA-256", record.sha256],
    ["Postponed", String(record.postpone_count)],
    ["Requarantined", String(record.requarantine_count)],
    ["Writer", writerLabel(record)],
  ];
  const times: Array<[string, string]> = [
    ["Created", record.created_at],
    ["Updated", record.updated_at],
  ];
  if (record.expires_at) times.push(["Expires", record.expires_at]);
  if (record.source) meta.push(["Source", record.source]);
  if (record.source_bank) meta.push(["Source bank", record.source_bank]);
  if (record.source_memory_id) meta.push(["Source memory", record.source_memory_id]);
  if (record.encrypted_bytes !== undefined)
    meta.push(["Encrypted size", formatBytes(record.encrypted_bytes)]);

  return (
    <>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm text-zinc-200" data-testid="detail-id">
            <CopyId id={record.quarantine_id} />
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            <span
              className={`rounded-md border px-1.5 py-0.5 text-[11px] ${REASON_STYLE[record.reason]}`}
              title={record.reason}
            >
              {REASON_LABEL[record.reason]}
            </span>
            <span className={`rounded-md border px-1.5 py-0.5 text-[11px] ${STATUS_STYLE[record.status]}`}>
              {STATUS_LABEL[record.status]}
            </span>
            <span className="rounded-md border border-zinc-700 px-1.5 py-0.5 text-[11px] text-zinc-400">
              {BUCKET_LABEL[bucketOf(record)]}
            </span>
          </div>
        </div>
        <button
          onClick={onClose}
          aria-label="close detail"
          className="shrink-0 rounded-lg border border-zinc-700 px-2 py-1 text-xs text-zinc-400 hover:bg-zinc-800"
        >
          close
        </button>
      </div>

      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {times.map(([label, iso]) => (
          <span key={label} className="whitespace-nowrap">
            <span className="text-zinc-500">{label} </span>
            <time dateTime={iso} title={formatTime(iso)} className="text-zinc-300">
              {timeAgo(iso)}
            </time>
          </span>
        ))}
      </div>

      <dl className="grid grid-cols-1 gap-y-1.5 text-xs">
        {meta.map(([label, value]) => (
          <div key={label} className="flex gap-2">
            <dt className="w-28 shrink-0 text-zinc-500">{label}</dt>
            <dd className="mono min-w-0 break-all text-zinc-300">{value}</dd>
          </div>
        ))}
      </dl>
    </>
  );
}
