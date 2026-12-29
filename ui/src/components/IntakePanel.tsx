import { useCallback, useEffect, useRef, useState } from "react";
import { Check, FileText, Inbox, KeyRound, RefreshCw, Replace, ShieldAlert, Trash2, X } from "lucide-react";
import {
  fetchIntakeDocument,
  hasScope,
  listIntakeContributors,
  listIntakeDocuments,
  reviewIntakeDocument,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import {
  allowedIntakeActions,
  canReplaceMatch,
  destination,
  filterLabel,
  INTAKE_ACTION_LABEL,
  INTAKE_FILTERS,
  INTAKE_STATUS_LABEL,
  INTAKE_STATUS_TONE,
  intakeMatches,
  intakeNotConfigured,
  languageText,
  matchText,
  needsConfirm,
  retainText,
  retainTone,
  type IntakeFilter,
} from "../lib/intake";
import { formatBytes, formatTime, plural, sentence } from "../lib/format";
import { isHardwareSession } from "../lib/hardwareKey";
import { describeError, type ErrorText } from "../lib/reviewText";
import type { IntakeActionName, IntakeDocument, IntakeDocumentDetail, IntakeFinding, IntakeMatch } from "../lib/types";
import { Banner } from "./Banner";
import { PullSourcesSection } from "./IntakeSources";
import { UploadSection } from "./IntakeUpload";
import { Button, Chip, Dialog, Section, Select } from "./ui";

// The Documents page: the upload form, and the documents of each source with their review.
// All document text and titles are untrusted: React renders them as plain text only.

interface Props {
  readonly session: AdminSession;
  readonly onUnauthorized: () => void;
  // An action was confirmed; the confirmation renewed a hardware-key session.
  readonly onChanged?: () => void;
}

const TEXT_BLOCK = "max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page px-3 py-2 font-mono text-xs";

function StatusChip({ document }: Readonly<{ document: IntakeDocument }>) {
  const progress = retainText(document.retain);
  return (
    <>
      <Chip tone={INTAKE_STATUS_TONE[document.status]}>{INTAKE_STATUS_LABEL[document.status]}</Chip>
      {/* Published: Hindsight accepted the batches. This chip shows when it finished them. */}
      {document.retain && progress !== null && (
        <Chip tone={retainTone(document.retain)} testId={`intake-retain-${document.document_id}`}>
          {progress}
        </Chip>
      )}
    </>
  );
}

function BlockingChip({ document }: Readonly<{ document: IntakeDocument }>) {
  if (!document.blocking) return null;
  return (
    <Chip tone="danger" icon={ShieldAlert} testId={`intake-blocking-${document.document_id}`} title="The scan found a blocking finding">
      Blocking findings
    </Chip>
  );
}

interface ListProps {
  readonly documents: readonly IntakeDocument[];
  readonly selectedId: string | null;
  readonly onSelect: (documentId: string) => void;
  // Null without the review authority.
  readonly review: {
    readonly busy: boolean;
    readonly onApprove: (document: IntakeDocument) => void;
    readonly onReject: (document: IntakeDocument) => void;
  } | null;
}

// The list decides on a document only when the scan found nothing in it. A finding
// needs the detail, where the operator reads it.
function quickReview(document: IntakeDocument): boolean {
  return document.status === "pending_review" && !document.blocking && document.findings.length === 0;
}

function DocumentList({ documents, selectedId, onSelect, review }: ListProps) {
  return (
    <ul data-testid="intake-list" aria-label="Intake documents" className="-mx-4 -my-3 flex flex-col divide-y divide-line">
      {documents.map((document) => {
        const selected = document.document_id === selectedId;
        return (
          <li key={document.document_id} data-testid={`intake-row-${document.document_id}`} className={selected ? "bg-brand/12" : ""}>
            <button
              type="button"
              aria-current={selected ? "true" : undefined}
              aria-label={`Open ${document.title}`}
              onClick={() => onSelect(document.document_id)}
              className="flex w-full flex-col gap-1 px-4 py-3 text-left transition hover:bg-raised"
            >
              <span className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 flex-1 truncate font-medium">{document.title}</span>
                <StatusChip document={document} />
                <BlockingChip document={document} />
              </span>
              <span className="text-xs text-muted">
                <span title={document.source_id}>{destination(document.source_id).name}</span> · {document.format} · contributor{" "}
                <span className="font-mono">{document.contributor.slice(0, 12)}</span> · received {formatTime(document.received_at)}
              </span>
            </button>
            {review && quickReview(document) && (
              <span className="flex flex-wrap gap-2 px-4 pb-3">
                <Button tone="approve" size="sm" icon={Check} disabled={review.busy} data-testid={`intake-quick-approve-${document.document_id}`} onClick={() => review.onApprove(document)}>
                  Approve
                </Button>
                <Button tone="danger" size="sm" icon={X} disabled={review.busy} data-testid={`intake-quick-reject-${document.document_id}`} onClick={() => review.onReject(document)}>
                  Reject
                </Button>
                <Button size="sm" onClick={() => onSelect(document.document_id)}>
                  Read first
                </Button>
              </span>
            )}
          </li>
        );
      })}
      {documents.length === 0 && <li className="px-4 py-3 text-muted">Nothing here.</li>}
    </ul>
  );
}

interface DocumentsProps extends Omit<ListProps, "documents"> {
  readonly filter: IntakeFilter;
  readonly onFilter: (filter: IntakeFilter) => void;
  // Null while the list loads.
  readonly documents: readonly IntakeDocument[] | null;
  readonly onReload: () => void;
}

function DocumentsSection({ filter, onFilter, documents, onReload, ...list }: DocumentsProps) {
  const controls = (
    <>
      <label className="flex items-center gap-2 text-xs text-muted">
        <span className="sr-only">Status</span>
        <Select
          value={filter}
          onChange={(event) => onFilter(event.target.value as IntakeFilter)}
          aria-label="Status"
          data-testid="intake-status-filter"
        >
          {INTAKE_FILTERS.map((entry) => (
            <option key={entry} value={entry}>
              {sentence(filterLabel(entry))}
            </option>
          ))}
        </Select>
      </label>
      <Button
        tone="secondary"
        size="sm"
        icon={RefreshCw}
        aria-label="Reload documents"
        title="Reload documents"
        data-testid="intake-reload"
        onClick={onReload}
      />
    </>
  );
  return (
    <Section title={filter === "pending_review" ? "Waiting for your approval" : "Documents"} icon={Inbox} aside={controls}>
      {documents === null ? (
        <p className="text-muted">Loading...</p>
      ) : (
        <>
          <p data-testid="intake-count" className="text-xs text-muted">
            {plural(documents.length, "document")}, {filterLabel(filter)}
          </p>
          <DocumentList documents={documents} {...list} />
        </>
      )}
    </Section>
  );
}

function Fact({ label, value, mono = false }: Readonly<{ label: string; value: string; mono?: boolean }>) {
  return (
    <div className="flex flex-col">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`break-all ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>
  );
}

function DocumentFacts({ document }: Readonly<{ document: IntakeDocument }>) {
  return (
    <dl data-testid="intake-facts" className="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
      <Fact label="Source" value={document.source_id} />
      <Fact label="Format" value={`${document.format}, ${formatBytes(document.size)}`} />
      <Fact label="Received" value={formatTime(document.received_at)} />
      <Fact label="Updated" value={formatTime(document.updated_at)} />
      <Fact label="Chunks" value={document.chunks === null ? "not converted" : String(document.chunks)} />
      {languageText(document) !== null && <Fact label="Language" value={languageText(document) ?? ""} />}
      {(document.hidden_characters_removed ?? 0) > 0 && (
        <Fact label="Hidden characters removed" value={String(document.hidden_characters_removed)} />
      )}
      <Fact label="Contributor key" value={document.contributor} mono />
      <Fact label="Document ID" value={document.document_id} mono />
      <Fact label="File SHA-256" value={document.file_sha256} mono />
      {document.edition_of && <Fact label="Edition of" value={document.edition_of} mono />}
      {document.supersedes && <Fact label="Supersedes" value={document.supersedes} mono />}
    </dl>
  );
}

function findingPlace(finding: IntakeFinding): string {
  if (finding.translation) {
    return finding.chunk === null ? "translation" : `translation, chunk ${finding.chunk}`;
  }
  return finding.chunk === null ? "title or whole file" : `chunk ${finding.chunk}`;
}

function FindingList({ findings }: Readonly<{ findings: readonly IntakeFinding[] }>) {
  if (findings.length === 0) return <p data-testid="intake-findings" className="text-muted">The scan found nothing.</p>;
  return (
    <ul data-testid="intake-findings" aria-label="Scan findings" className="flex flex-col gap-1.5">
      {findings.map((finding, index) => (
        // Findings have no ID; the router returns them in a fixed order.
        <li key={`${index}-${finding.rule}`} data-testid="intake-finding" className="flex flex-wrap items-center gap-2">
          {finding.match && (
            <span data-testid="intake-match" className="basis-full break-words">
              {matchText(finding.match)} <span className="font-medium">{finding.match.title}</span>{" "}
              <span className="text-xs text-muted">
                ({INTAKE_STATUS_LABEL[finding.match.status]}, <code className="break-all">{finding.match.document_id}</code>)
              </span>
            </span>
          )}
          <span className="font-medium">{finding.rule}</span>
          <span className="text-muted">({finding.category})</span>
          {finding.detector && <span className="text-xs text-muted">detector {finding.detector}</span>}
          <span className="text-xs text-muted">{findingPlace(finding)}</span>
          {finding.blocking ? <Chip tone="danger">blocking</Chip> : <Chip>not blocking</Chip>}
        </li>
      ))}
    </ul>
  );
}

function TextPreview({ detail }: Readonly<{ detail: IntakeDocumentDetail }>) {
  if (detail.preview_error !== undefined) {
    return <Banner kind="warn" text={`No preview: ${detail.preview_error}`} />;
  }
  if (detail.preview === undefined) {
    return <p className="text-muted">The router keeps no text of a {INTAKE_STATUS_LABEL[detail.status]} document.</p>;
  }
  return (
    <div className="flex flex-col gap-3">
      <figure className="flex flex-col gap-1">
        <figcaption className="text-xs text-muted">Start of the text</figcaption>
        <pre data-testid="intake-preview" className={TEXT_BLOCK}>
          {detail.preview}
        </pre>
      </figure>
      {detail.excerpts?.map((excerpt) => (
        <figure key={excerpt.chunk} data-testid={`intake-excerpt-${excerpt.chunk}`} className="flex flex-col gap-1">
          <figcaption className="text-xs text-muted">Chunk {excerpt.chunk} (has a finding)</figcaption>
          <pre className={TEXT_BLOCK}>{excerpt.text}</pre>
        </figure>
      ))}
      {detail.translation_preview !== undefined && (
        <figure className="flex flex-col gap-1">
          <figcaption className="text-xs text-muted">Start of the translation (the bank gets this text)</figcaption>
          <pre data-testid="intake-translation" className={TEXT_BLOCK}>
            {detail.translation_preview}
          </pre>
        </figure>
      )}
      {detail.translation_excerpts?.map((excerpt) => (
        <figure
          key={excerpt.chunk}
          data-testid={`intake-translation-excerpt-${excerpt.chunk}`}
          className="flex flex-col gap-1"
        >
          <figcaption className="text-xs text-muted">Translation, chunk {excerpt.chunk} (has a finding)</figcaption>
          <pre className={TEXT_BLOCK}>{excerpt.text}</pre>
        </figure>
      ))}
    </div>
  );
}

const ACTION_ICON = { approve: Check, reject: X, remove: Trash2 } as const;
const ACTION_TONE = { approve: "approve", reject: "danger", remove: "danger" } as const;
const CONFIRM_TEXT: Record<Exclude<IntakeActionName, "approve">, string> = {
  reject: "Reject this document? The router deletes the stored file. The contributor must upload it again.",
  remove: "Remove this document? The router deletes the stored file and, if it is published, its memories in the source bank.",
};

interface ActionsProps {
  readonly document: IntakeDocument;
  readonly busy: boolean;
  readonly canReview: boolean;
  readonly hardwareKeyMode: boolean;
  // `replaces` goes with approve: the matched document that this one replaces.
  readonly onAction: (action: IntakeActionName, replaces?: string) => void;
}

function DocumentActions({ document, busy, canReview, hardwareKeyMode, onAction }: ActionsProps) {
  const [confirming, setConfirming] = useState<IntakeActionName | null>(null);
  // The matched document of a replacement that waits for its confirmation.
  const [replacing, setReplacing] = useState<IntakeMatch | null>(null);
  const actions = allowedIntakeActions(document.status);
  const matches = canReplaceMatch(document) ? intakeMatches(document.findings) : [];
  if (actions.length === 0) return <p className="text-xs text-muted">No action applies to a {INTAKE_STATUS_LABEL[document.status]} document.</p>;
  const run = (action: IntakeActionName) => {
    setConfirming(null);
    onAction(action);
  };
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-2">
        {actions.map((action) => (
          <Button
            key={action}
            tone={ACTION_TONE[action]}
            icon={hardwareKeyMode ? KeyRound : ACTION_ICON[action]}
            disabled={busy || !canReview || confirming !== null || replacing !== null}
            title={canReview ? "" : "review token required"}
            data-testid={`intake-${action}`}
            onClick={() => (needsConfirm(action) ? setConfirming(action) : run(action))}
          >
            {busy ? "Working..." : INTAKE_ACTION_LABEL[action]}
          </Button>
        ))}
      </div>
      {confirming !== null && confirming !== "approve" && (
        <fieldset data-testid="intake-confirm" className="flex flex-col gap-2 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2">
          <legend className="sr-only">Confirm {confirming}</legend>
          <p>{CONFIRM_TEXT[confirming]}</p>
          <span className="flex gap-2">
            <Button tone="solidDanger" size="sm" data-testid="intake-confirm-action" onClick={() => run(confirming)}>
              {INTAKE_ACTION_LABEL[confirming]}
            </Button>
            <Button size="sm" data-testid="intake-confirm-cancel" onClick={() => setConfirming(null)}>
              Cancel
            </Button>
          </span>
        </fieldset>
      )}
      {matches.length > 0 && (
        <div data-testid="intake-replace" className="flex flex-col gap-1.5 rounded-lg border border-line px-3 py-2">
          <p className="text-xs text-muted">
            The bank has this text. Reject this document as a duplicate, approve it as a separate document, or publish it
            in place of the other document:
          </p>
          {matches.map((match) => (
            <Button
              key={match.document_id}
              size="sm"
              icon={hardwareKeyMode ? KeyRound : Replace}
              className="self-start whitespace-normal text-left"
              disabled={busy || !canReview || confirming !== null || replacing !== null}
              data-testid={`intake-replace-${match.document_id}`}
              onClick={() => setReplacing(match)}
            >
              Approve and replace: {match.title}
            </Button>
          ))}
        </div>
      )}
      {replacing !== null && (
        <fieldset data-testid="intake-replace-confirm" className="flex flex-col gap-2 rounded-lg border border-danger/40 bg-danger/10 px-3 py-2">
          <legend className="sr-only">Confirm replacement</legend>
          <p>
            Publish this document in place of <span className="font-medium">{replacing.title}</span>? After the publication, the
            router removes the memories of the other document from the bank.
          </p>
          <span className="flex gap-2">
            <Button
              tone="solidDanger"
              size="sm"
              data-testid="intake-replace-action"
              onClick={() => {
                const target = replacing.document_id;
                setReplacing(null);
                onAction("approve", target);
              }}
            >
              Approve and replace
            </Button>
            <Button size="sm" data-testid="intake-replace-cancel" onClick={() => setReplacing(null)}>
              Cancel
            </Button>
          </span>
        </fieldset>
      )}
      {hardwareKeyMode && <p className="text-xs text-muted">Each action asks for a security key touch.</p>}
    </div>
  );
}

interface DetailProps extends Omit<ActionsProps, "document"> {
  readonly detail: IntakeDocumentDetail;
  readonly onClose: () => void;
}

function DocumentDetail({ detail, onClose, ...actions }: DetailProps) {
  return (
    <Section
      title="Document"
      icon={FileText}
      testId="intake-detail"
      aside={<Button tone="ghost" size="sm" icon={X} aria-label="close document" onClick={onClose} />}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h4 data-testid="intake-title" className="min-w-0 flex-1 break-words text-base font-semibold">
          {detail.title}
        </h4>
        <StatusChip document={detail} />
        <BlockingChip document={detail} />
      </div>
      <DocumentFacts document={detail} />
      {detail.error && (
        <p data-testid="intake-error" className="rounded-lg border border-warn/40 bg-warn/10 px-3 py-2">
          Conversion failed: {detail.error}
        </p>
      )}
      <h5 className="text-xs font-semibold uppercase tracking-wider text-muted">Findings</h5>
      <FindingList findings={detail.findings} />
      <h5 className="text-xs font-semibold uppercase tracking-wider text-muted">Text</h5>
      <TextPreview detail={detail} />
      <DocumentActions key={`${detail.document_id}-${detail.status}`} document={detail} {...actions} />
    </Section>
  );
}

// After an upload the list reloads for about one minute.
const UPLOAD_RELOAD_MS = 5000;
const UPLOAD_RELOADS = 12;

// Lists intake documents by status, shows one with its findings and text, and
// approves, rejects, or removes it. With the mode on, a touch confirms each action.
export function IntakePanel({ session, onUnauthorized, onChanged }: Props) {
  const [filter, setFilter] = useState<IntakeFilter>("pending_review");
  const [documents, setDocuments] = useState<IntakeDocument[] | null>(null);
  const [missing, setMissing] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IntakeDocumentDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ErrorText | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  // A new value loads the list again with the same filter.
  const [listVersion, setListVersion] = useState(0);
  // Only the latest detail request may apply its result.
  const detailRequest = useRef(0);

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describeError(err, fallback));
    },
    [session, onUnauthorized],
  );

  // Only the latest list request applies its result: a newer filter or reload ends the older one.
  useEffect(() => {
    let current = true;
    listIntakeDocuments(session, filter === "all" ? undefined : filter).then(
      (result) => {
        if (current) setDocuments(result.items);
      },
      (err: unknown) => {
        if (!current) return;
        if (intakeNotConfigured(err)) setMissing(true);
        else fail(err, "could not list intake documents");
      },
    );
    return () => {
      current = false;
    };
  }, [session, filter, listVersion, fail]);

  const reloadList = () => setListVersion((version) => version + 1);
  const [uploadSources, setUploadSources] = useState<readonly string[]>([]);
  // The document that waits for the confirmation of a reject in the list.
  const [rejecting, setRejecting] = useState<IntakeDocument | null>(null);
  // How often the list still reloads after an upload, until the conversion ends.
  const [reloadsLeft, setReloadsLeft] = useState(0);

  useEffect(() => {
    let current = true;
    listIntakeContributors(session).then(
      (result) => {
        if (current) setUploadSources(result.upload_sources ?? []);
      },
      (err: unknown) => {
        if (current && !intakeNotConfigured(err)) fail(err, "could not list the upload sources");
      },
    );
    return () => {
      current = false;
    };
  }, [session, fail]);

  // The router converts an upload before the review, so the list follows it for a short time.
  useEffect(() => {
    if (reloadsLeft === 0) return;
    const timer = setTimeout(() => {
      setReloadsLeft((left) => left - 1);
      setListVersion((version) => version + 1);
    }, UPLOAD_RELOAD_MS);
    return () => clearTimeout(timer);
  }, [reloadsLeft]);

  // The same filter loads nothing again, so it keeps the list.
  const changeFilter = (next: IntakeFilter) => {
    if (next === filter) return;
    setDocuments(null);
    setFilter(next);
  };

  const clearMessages = useCallback(() => {
    setError(null);
    setNotice(null);
  }, []);

  const loadDetail = useCallback(
    async (documentId: string) => {
      const current = ++detailRequest.current;
      try {
        const result = await fetchIntakeDocument(session, documentId);
        if (current === detailRequest.current) setDetail(result);
      } catch (err) {
        if (current !== detailRequest.current) return;
        setSelectedId(null);
        setDetail(null);
        fail(err, "could not open the document");
      }
    },
    [session, fail],
  );

  const select = (documentId: string) => {
    setSelectedId(documentId);
    setDetail(null);
    setError(null);
    loadDetail(documentId).catch(() => undefined);
  };

  const close = () => {
    detailRequest.current += 1;
    setSelectedId(null);
    setDetail(null);
  };

  const act = async (document: IntakeDocument, action: IntakeActionName, replaces?: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const target = [session, document.document_id, action, document.file_sha256] as const;
      const result = await (replaces === undefined ? reviewIntakeDocument(...target) : reviewIntakeDocument(...target, replaces));
      setNotice(`${document.title}: ${INTAKE_STATUS_LABEL[result.status]}`);
      onChanged?.();
    } catch (err) {
      fail(err, `could not ${action} the document`);
      if (sessionExpired(session, err)) return;
    } finally {
      setBusy(false);
    }
    // After a success or a refusal (409), show the state that the router has now.
    reloadList();
    if (document.document_id === selectedId) await loadDetail(document.document_id);
  };

  if (missing) {
    return (
      <p data-testid="intake-not-configured" className="text-sm text-muted">
        Knowledge intake is not configured on this router.
      </p>
    );
  }

  const pullSources = (
    <PullSourcesSection
      session={session}
      onStart={clearMessages}
      onError={fail}
      onNotice={setNotice}
      onShowHeld={() => changeFilter("pending_review")}
    />
  );

  return (
    <div data-testid="intake" className="flex flex-col gap-4">
      {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <UploadSection
        session={session}
        sources={uploadSources}
        onStart={clearMessages}
        onError={fail}
        onUploaded={() => {
          setNotice("Uploaded. Each file appears below after the router has checked it.");
          changeFilter("pending_review");
          reloadList();
          setReloadsLeft(UPLOAD_RELOADS);
        }}
        onChanged={onChanged}
      />
      <div className={`flex flex-col gap-4 ${selectedId === null ? "" : "lg:grid lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] lg:items-start"}`}>
        <DocumentsSection
          filter={filter}
          onFilter={changeFilter}
          documents={documents}
          selectedId={selectedId}
          onSelect={select}
          onReload={reloadList}
          review={
            hasScope(session, "review")
              ? {
                  busy,
                  onApprove: (document) => {
                    act(document, "approve").catch(() => undefined);
                  },
                  onReject: setRejecting,
                }
              : null
          }
        />
        {selectedId !== null && detail === null && <p className="text-sm text-muted">Opening the document...</p>}
        {detail && (
          <DocumentDetail
            detail={detail}
            busy={busy}
            canReview={hasScope(session, "review")}
            hardwareKeyMode={isHardwareSession(session)}
            onClose={close}
            onAction={(action, replaces) => {
              act(detail, action, replaces).catch(() => undefined);
            }}
          />
        )}
      </div>
      {pullSources}
      {rejecting && (
        <Dialog
          title="Reject this document?"
          testId="intake-reject-dialog"
          onClose={() => setRejecting(null)}
          footer={
            <>
              <Button onClick={() => setRejecting(null)}>Cancel</Button>
              <Button
                tone="solidDanger"
                icon={isHardwareSession(session) ? KeyRound : X}
                data-testid="intake-reject-confirm"
                onClick={() => {
                  setRejecting(null);
                  act(rejecting, "reject").catch(() => undefined);
                }}
              >
                Reject
              </Button>
            </>
          }
        >
          <p className="break-words font-medium">{rejecting.title}</p>
          <p className="text-muted">The router deletes the stored file. To add it later, upload it again.</p>
        </Dialog>
      )}
    </div>
  );
}
