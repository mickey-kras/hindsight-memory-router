import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Check, KeyRound, Plus, Search, Trash2 } from "lucide-react";
import {
  bulkIntakeDocuments,
  editIntakeDocument,
  fetchIntakeDocument,
  hasScope,
  listIntakeContributors,
  listIntakeDocuments,
  MAX_BULK_ITEMS,
  reviewIntakeDocument,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import {
  approvable,
  bookState,
  intakeNotConfigured,
  LIBRARY_TABS,
  matchesSearch,
  shelfChips,
  shelfKey,
  shelfKeyName,
  shelfName,
  shelvesOf,
  type LibraryTab,
  type Shelves,
} from "../lib/intake";
import { plural } from "../lib/format";
import { isHardwareSession } from "../lib/hardwareKey";
import { describeError, type ErrorText } from "../lib/reviewText";
import type { IntakeBulkAction, IntakeDocument, IntakeDocumentDetail, IntakeDocumentList, IntakeEdit, IntakeMatch } from "../lib/types";
import { Banner } from "./Banner";
import { Book } from "./IntakeBook";
import { DocumentPanel } from "./IntakeDetail";
import { PullSourcesSection } from "./IntakeSources";
import { UploadDialog } from "./IntakeUpload";
import { Button, Dialog, Select } from "./ui";

// The Documents page: the books and notes as covers, one open document at the side, and
// one action on a set. All document text and titles are untrusted: React renders them as
// plain text only.

interface Props {
  readonly session: AdminSession;
  // Changes with each refresh of the console. The documents then load again also.
  readonly refreshedAt?: number | null;
  readonly onUnauthorized: () => void;
  // An action was confirmed; the confirmation renewed a hardware-key session.
  readonly onChanged?: () => void;
}

// While the router works on a document, or removes one, the list loads again.
const WORKING_RELOAD_MS = 5_000;
const REMOVING_RELOAD_MS = 30_000;
const ALL_SHELVES = "";
const NO_SHELVES: Shelves = {};

interface Request {
  readonly action: IntakeBulkAction;
  readonly documents: readonly IntakeDocument[];
  readonly replaces?: IntakeMatch;
}

const VERB = {
  approve: { label: "Approve", done: "Approved" },
  remove: { label: "Remove", done: "Removed" },
} as const;

function touches(count: number): string {
  if (count === 1) return "One security key touch confirms this.";
  const sets = Math.ceil(count / MAX_BULK_ITEMS);
  return sets === 1 ? `One security key touch confirms all ${count}.` : `This needs ${sets} security key touches, one for each ${MAX_BULK_ITEMS} documents.`;
}

interface ConfirmProps {
  readonly request: Request;
  readonly hardwareKeyMode: boolean;
  readonly onCancel: () => void;
  readonly onConfirm: () => void;
}

function ConfirmDialog({ request, hardwareKeyMode, onCancel, onConfirm }: ConfirmProps) {
  const { action, documents, replaces } = request;
  const { label } = VERB[action];
  const findings = action === "approve" ? documents.reduce((sum, document) => sum + document.findings.length, 0) : 0;
  return (
    <Dialog
      title={documents.length === 1 ? `${label} this document?` : `${label} ${documents.length} documents?`}
      testId="intake-confirm"
      onClose={onCancel}
      footer={
        <>
          <Button data-testid="intake-confirm-cancel" onClick={onCancel}>
            Cancel
          </Button>
          <Button
            tone={action === "remove" ? "solidDanger" : "primary"}
            icon={hardwareKeyMode ? KeyRound : { approve: Check, remove: Trash2 }[action]}
            data-testid="intake-confirm-action"
            onClick={onConfirm}
          >
            {label}
          </Button>
        </>
      }
    >
      <ul className="flex max-h-48 flex-col gap-1 overflow-y-auto font-medium">
        {documents.map((document) => (
          <li key={document.document_id} className="wrap-anywhere">
            {document.title}
          </li>
        ))}
      </ul>
      <p className="text-muted">
        {action === "remove"
          ? "This deletes the file and everything saved from it. You cannot undo it."
          : "The text goes to memory, where the agents with access can use it."}
      </p>
      {findings > 0 && <p className="text-warn-fg">The safety check has {plural(findings, "finding")} in this document.</p>}
      {replaces && (
        <p>
          It replaces <span className="font-medium wrap-anywhere">{replaces.title}</span>. The router removes the memories of that document.
        </p>
      )}
      {hardwareKeyMode && <p className="text-xs text-muted">{touches(documents.length)}</p>}
    </Dialog>
  );
}

interface BulkProps {
  readonly selected: readonly IntakeDocument[];
  readonly shelves: Shelves;
  readonly busy: boolean;
  readonly onRequest: (request: Request) => void;
  readonly onMove: (documents: readonly IntakeDocument[], shelf: string | null) => void;
  readonly onClear: () => void;
}

function SelectionBar({ selected, shelves, busy, onRequest, onMove, onClear }: BulkProps) {
  const ready = selected.filter(approvable);
  // A shelf belongs to a source, so only the shelves that each selected source has can apply.
  const movable = selected.filter((document) => shelvesOf(shelves, document.source_id).length > 0);
  const names = [...new Set(movable.flatMap((document) => shelvesOf(shelves, document.source_id)))].filter((name) =>
    movable.every((document) => shelvesOf(shelves, document.source_id).includes(name)),
  );
  return (
    <section
      aria-label="Selected documents"
      data-testid="intake-bulk"
      className="fixed bottom-20 left-1/2 z-20 flex w-max max-w-[calc(100vw-1.5rem)] -translate-x-1/2 flex-wrap items-center gap-2 rounded-xl border border-brand-fg bg-raised px-3.5 py-2.5 text-sm shadow-2xl lg:bottom-5"
    >
      <span className="font-semibold">{selected.length} selected</span>
      {ready.length > 0 && (
        <Button tone="primary" disabled={busy} data-testid="intake-bulk-approve" onClick={() => onRequest({ action: "approve", documents: ready })}>
          Approve {ready.length}
        </Button>
      )}
      {names.length > 0 && (
        <Select
          value=""
          aria-label="Move to shelf"
          disabled={busy}
          data-testid="intake-bulk-move"
          onChange={(event) => onMove(movable, event.target.value === "none:" ? null : event.target.value)}
        >
          <option value="" disabled>
            Move to shelf
          </option>
          {names.map((name) => (
            <option key={name} value={name}>
              {shelfName(name)}
            </option>
          ))}
          <option value="none:">No shelf</option>
        </Select>
      )}
      <Button tone="danger" disabled={busy} data-testid="intake-bulk-remove" onClick={() => onRequest({ action: "remove", documents: selected })}>
        Remove
      </Button>
      <Button tone="ghost" disabled={busy} data-testid="intake-bulk-clear" onClick={onClear}>
        Clear
      </Button>
    </section>
  );
}

interface FilterProps {
  readonly documents: readonly IntakeDocument[];
  readonly shelves: Shelves;
  readonly tab: LibraryTab;
  readonly shelf: string;
  readonly onTab: (tab: LibraryTab) => void;
  readonly onShelf: (shelf: string) => void;
}

function Filters({ documents, shelves, tab, shelf, onTab, onShelf }: FilterProps) {
  const chips = shelfChips(documents, shelves);
  return (
    <>
      <nav aria-label="Document status" className="flex flex-wrap gap-x-0.5 border-b border-line text-sm">
        {LIBRARY_TABS.map(({ value, label }) => {
          const count = value === "all" ? 0 : documents.filter((document) => bookState(document) === value).length;
          return (
            <button
              key={value}
              type="button"
              aria-pressed={tab === value}
              data-testid={`intake-tab-${value}`}
              onClick={() => onTab(value)}
              className={`border-b-2 px-3 py-2 ${tab === value ? "border-brand text-fg" : "border-transparent text-muted hover:text-fg"}`}
            >
              {label}
              {count > 0 && ` ${count}`}
            </button>
          );
        })}
      </nav>
      {chips.length > 1 && (
        <fieldset data-testid="intake-shelves" className="flex flex-wrap gap-2 text-[13px]">
          <legend className="sr-only">Shelf</legend>
          {[ALL_SHELVES, ...chips].map((key) => (
            <button
              key={key}
              type="button"
              aria-pressed={shelf === key}
              onClick={() => onShelf(key)}
              className={`rounded-full border px-3 py-1 ${shelf === key ? "border-brand-fg bg-tag text-fg" : "border-line bg-raised text-muted hover:text-fg"}`}
            >
              {key === ALL_SHELVES ? "All shelves" : shelfKeyName(key)}
            </button>
          ))}
        </fieldset>
      )}
    </>
  );
}

// The list of the router, which loads again while the router works.
function useDocuments(session: AdminSession, refreshedAt: number | null, onError: (err: unknown, fallback: string) => void) {
  const [list, setList] = useState<IntakeDocumentList | null>(null);
  const [missing, setMissing] = useState(false);
  // A new value loads the list again. Only the latest request applies its result.
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion((before) => before + 1), []);

  useEffect(() => {
    let current = true;
    listIntakeDocuments(session).then(
      (result) => {
        if (current) setList(result);
      },
      (err: unknown) => {
        if (!current) return;
        if (intakeNotConfigured(err)) setMissing(true);
        else onError(err, "could not list the documents");
      },
    );
    return () => {
      current = false;
    };
  }, [session, version, refreshedAt, onError]);

  useEffect(() => {
    if (list === null) return;
    const working = list.items.some((document) => bookState(document) === "working");
    if (!working && !list.removing) return;
    const timer = setTimeout(reload, working ? WORKING_RELOAD_MS : REMOVING_RELOAD_MS);
    return () => clearTimeout(timer);
  }, [list, reload]);

  return { list, missing, reload };
}

// One open document. Its data loads again when the state in the list changes.
function useDetail(session: AdminSession, listed: IntakeDocument | null, onError: (err: unknown, fallback: string) => void) {
  const [detail, setDetail] = useState<IntakeDocumentDetail | null>(null);
  const documentId = listed?.document_id ?? null;
  const state = listed === null ? "" : [listed.status, listed.file_sha256, listed.title, listed.author, listed.shelf, listed.findings.length].join("\u0000");

  useEffect(() => {
    if (documentId === null) return;
    let current = true;
    fetchIntakeDocument(session, documentId).then(
      (result) => {
        if (current) setDetail(result);
      },
      (err: unknown) => {
        if (current) onError(err, "could not open the document");
      },
    );
    return () => {
      current = false;
    };
  }, [session, documentId, state, onError]);

  // The list has the newer progress.
  return listed !== null && detail?.document_id === documentId ? { ...detail, retain: listed.retain ?? null } : null;
}

function failureText(failed: ReadonlyArray<{ title: string; message: string }>): string {
  return failed.map(({ title, message }) => `${title}: ${message}`).join(" ");
}

export function IntakePanel({ session, refreshedAt = null, onUnauthorized, onChanged }: Props) {
  const [tab, setTab] = useState<LibraryTab>("review");
  const [shelf, setShelf] = useState(ALL_SHELVES);
  const [search, setSearch] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const [selection, setSelection] = useState<ReadonlySet<string>>(new Set());
  const [request, setRequest] = useState<Request | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ErrorText | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [uploadSources, setUploadSources] = useState<readonly string[]>([]);
  const canReview = hasScope(session, "review");
  const hardwareKeyMode = isHardwareSession(session);
  const unauthorized = useRef(onUnauthorized);
  useEffect(() => {
    unauthorized.current = onUnauthorized;
  });

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) unauthorized.current();
      setError(describeError(err, fallback));
    },
    [session],
  );
  const clearMessages = useCallback(() => {
    setError(null);
    setNotice(null);
  }, []);

  const { list, missing, reload } = useDocuments(session, refreshedAt, fail);
  const documents = useMemo(() => list?.items ?? [], [list]);
  const shelves = list?.shelves ?? NO_SHELVES;
  const listed = documents.find((document) => document.document_id === openId) ?? null;
  const detail = useDetail(session, listed, fail);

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

  const shown = documents.filter(
    (document) =>
      (tab === "all" || bookState(document) === tab) &&
      (shelf === ALL_SHELVES || shelfKey(document, shelves) === shelf) &&
      matchesSearch(document, search),
  );
  // Only documents on the screen are part of the selection, so an action has no hidden target.
  const selected = shown.filter((document) => selection.has(document.document_id));
  const allSelected = shown.length > 0 && selected.length === shown.length;

  const select = (documentId: string, on: boolean) => {
    const next = new Set(selection);
    if (on) next.add(documentId);
    else next.delete(documentId);
    setSelection(next);
  };
  const changeTab = (next: LibraryTab) => {
    setTab(next);
    setOpenId(null);
    setSelection(new Set());
  };

  // Applies the request, and returns the documents that the router refused.
  const apply = async ({ action, documents: targets, replaces }: Request) => {
    const [only] = targets;
    if (targets.length === 1 && only) {
      await reviewIntakeDocument(session, only.document_id, action, only.file_sha256, replaces?.document_id);
      return [];
    }
    const failed: { title: string; message: string }[] = [];
    const applyFrom = async (start: number): Promise<void> => {
      const batch = targets.slice(start, start + MAX_BULK_ITEMS);
      if (batch.length === 0) return;
      const items = batch.map((document) => ({ document_id: document.document_id, expected_sha256: document.file_sha256 }));
      const { results } = await bulkIntakeDocuments(session, action, items);
      for (const result of results) {
        if (result.ok) continue;
        const title = batch.find((document) => document.document_id === result.document_id)?.title ?? result.document_id;
        failed.push({ title, message: result.message ?? "not done" });
      }
      await applyFrom(start + MAX_BULK_ITEMS);
    };
    await applyFrom(0);
    return failed;
  };

  const run = async (work: () => Promise<void>, fallback: string) => {
    setBusy(true);
    clearMessages();
    try {
      await work();
    } catch (err) {
      fail(err, fallback);
    } finally {
      setBusy(false);
      // After a refusal also, show the state that the router has now.
      reload();
    }
  };

  const confirm = (confirmed: Request) => {
    setRequest(null);
    const { done, label } = VERB[confirmed.action];
    void run(async () => {
      const failed = await apply(confirmed);
      const count = confirmed.documents.length - failed.length;
      if (count > 0) setNotice(`${done} ${count === 1 ? (confirmed.documents[0]?.title ?? "") : plural(count, "document")}.`);
      if (failed.length > 0) setError({ text: failureText(failed) });
      setSelection(new Set());
      if (confirmed.action === "remove") setOpenId(null);
      onChanged?.();
    }, `could not ${label.toLowerCase()} the documents`);
  };

  const edit = (targets: readonly IntakeDocument[], changes: IntakeEdit) => {
    void run(async () => {
      // One at a time: the first refusal stops the others.
      await targets.reduce<Promise<unknown>>(
        (before, document) => before.then(() => editIntakeDocument(session, document.document_id, changes)),
        Promise.resolve(),
      );
      const place = changes.shelf === undefined ? "Saved" : `Moved to ${shelfName(changes.shelf)}`;
      setNotice(targets.length === 1 ? `${place}.` : `${place}: ${plural(targets.length, "document")}.`);
      setSelection(new Set());
    }, "could not save the change");
  };

  if (missing) {
    return (
      <p data-testid="intake-not-configured" className="text-sm text-muted">
        Knowledge intake is not configured on this router.
      </p>
    );
  }

  const removing = list?.removing ?? 0;
  return (
    <div data-testid="intake" className="flex flex-col gap-4 pb-24">
      {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative min-w-0 flex-1 basis-52">
          <span className="sr-only">Search title or author</span>
          <Search aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted" />
          <input
            type="search"
            value={search}
            placeholder="Search title or author"
            data-testid="intake-search"
            onChange={(event) => setSearch(event.target.value)}
            className="w-full rounded-lg border border-line bg-page py-2 pl-9 pr-3 text-sm outline-none focus:border-brand"
          />
        </label>
        {canReview && uploadSources.length > 0 && (
          <Button tone="primary" icon={Plus} data-testid="intake-add" onClick={() => setAdding(true)}>
            Add documents
          </Button>
        )}
      </div>
      <Filters documents={documents} shelves={shelves} tab={tab} shelf={shelf} onTab={changeTab} onShelf={setShelf} />
      {removing > 0 && (
        <p data-testid="intake-removing" className="text-xs text-muted">
          Removing {plural(removing, "document")} from memory in the background.
        </p>
      )}
      {list !== null && list.total > documents.length && (
        <p className="text-xs text-warn-fg">
          The list shows the newest {documents.length} of {list.total} documents.
        </p>
      )}
      <div className={listed ? "lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(340px,440px)] lg:items-start lg:gap-5" : ""}>
        {/* A phone shows either the covers or the open document. */}
        <div className={`flex-col gap-3 ${listed ? "hidden lg:flex" : "flex"}`}>
          {canReview && shown.length > 0 && (
            <Button
              tone="ghost"
              size="sm"
              className="self-start"
              data-testid="intake-select-all"
              onClick={() => setSelection(allSelected ? new Set() : new Set(shown.map((document) => document.document_id)))}
            >
              {allSelected ? "Clear selection" : `Select all ${shown.length}`}
            </Button>
          )}
          {list === null ? (
            <p className="text-sm text-muted">Loading...</p>
          ) : (
            <ul data-testid="intake-list" aria-label="Documents" className="grid grid-cols-2 gap-x-4 gap-y-5 text-sm sm:grid-cols-[repeat(auto-fill,minmax(148px,1fr))]">
              {shown.map((document) => (
                <Book
                  key={document.document_id}
                  document={document}
                  open={document.document_id === openId}
                  selected={selection.has(document.document_id)}
                  onSelect={canReview ? (on) => select(document.document_id, on) : null}
                  onOpen={() => setOpenId(document.document_id)}
                />
              ))}
              {shown.length === 0 && <li className="col-span-full text-muted">Nothing here.</li>}
            </ul>
          )}
        </div>
        {listed && !detail && <p className="text-sm text-muted">Opening the document...</p>}
        {listed && detail && (
          <DocumentPanel
            // A pull source can change the file of a document. Its pages then load again.
            key={`${detail.document_id}:${detail.file_sha256}`}
            session={session}
            detail={detail}
            busy={busy}
            canReview={canReview}
            shelves={shelvesOf(shelves, detail.source_id)}
            onClose={() => setOpenId(null)}
            onApprove={(replaces) => setRequest({ action: "approve", documents: [detail], ...(replaces ? { replaces } : {}) })}
            onRemove={() => setRequest({ action: "remove", documents: [detail] })}
            onEdit={(changes) => edit([detail], changes)}
          />
        )}
      </div>
      <PullSourcesSection session={session} onStart={clearMessages} onError={fail} onNotice={setNotice} onShowHeld={() => changeTab("review")} />
      {selected.length > 0 && (
        <SelectionBar
          selected={selected}
          shelves={shelves}
          busy={busy}
          onRequest={setRequest}
          onMove={(targets, next) => edit(targets, { shelf: next })}
          onClear={() => setSelection(new Set())}
        />
      )}
      {request && <ConfirmDialog request={request} hardwareKeyMode={hardwareKeyMode} onCancel={() => setRequest(null)} onConfirm={() => confirm(request)} />}
      {adding && (
        <UploadDialog
          session={session}
          sources={uploadSources}
          shelves={shelves}
          onClose={() => setAdding(false)}
          onStart={clearMessages}
          onError={fail}
          onUploaded={() => {
            setTab("working");
            reload();
          }}
          onChanged={onChanged}
        />
      )}
    </div>
  );
}
