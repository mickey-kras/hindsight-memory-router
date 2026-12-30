import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, KeyRound, Replace, Trash2, X } from "lucide-react";
import { fetchIntakePage, type AdminSession } from "../lib/api";
import {
  bookState,
  canRename,
  canReplaceMatch,
  destination,
  INTAKE_STATUS_LABEL,
  intakeMatches,
  languageText,
  matchText,
  savedPercent,
  shelfName,
} from "../lib/intake";
import { formatBytes, formatTime, plural } from "../lib/format";
import { isHardwareSession } from "../lib/hardwareKey";
import { describeError } from "../lib/reviewText";
import type { IntakeDocumentDetail, IntakeEdit, IntakeFinding, IntakeMatch } from "../lib/types";
import { Banner } from "./Banner";
import { Cover, ProgressBar } from "./IntakeBook";
import { Button, CARD, Select } from "./ui";

// The side panel of the Documents page: one document with its pages. The text of a
// document, its title and its headings are untrusted: React renders them as plain text only.

const NOTE = "rounded-lg bg-raised px-3 py-2";
const TEXT_BLOCK = "max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page px-3 py-2 font-mono text-xs";
const FIELD = "min-w-0 rounded-lg border border-line bg-page px-3 py-1.5 text-sm outline-none focus:border-brand";

function Fold({ title, testId, children }: Readonly<{ title: string; testId: string; children: ReactNode }>) {
  return (
    <details data-testid={testId} className="border-t border-line pt-2.5">
      <summary className="cursor-pointer text-muted hover:text-fg">{title}</summary>
      <div className="mt-2 flex flex-col gap-3">{children}</div>
    </details>
  );
}

interface ReaderProps {
  readonly session: AdminSession;
  readonly detail: IntakeDocumentDetail;
  readonly page: number;
  readonly onPage: (page: number) => void;
}

// Shows the start of the text at once, and gets a page when the operator turns to it.
function Reader({ session, detail, page, onPage }: ReaderProps) {
  const pages = detail.pages ?? 0;
  const [loaded, setLoaded] = useState<ReadonlyMap<number, string>>(new Map());
  const [error, setError] = useState<string | null>(null);
  const asked = useRef(new Set<number>());
  const sheet = useRef<HTMLElement>(null);
  const { document_id: documentId } = detail;

  useEffect(() => {
    let current = true;
    const load = async () => {
      setError(null);
      // The next page also, so that the operator does not wait for it.
      for (const number of [page, page + 1]) {
        if (number > pages || asked.current.has(number)) continue;
        asked.current.add(number);
        try {
          const { text } = await fetchIntakePage(session, documentId, number);
          setLoaded((before) => new Map(before).set(number, text));
        } catch (err) {
          asked.current.delete(number);
          if (current && number === page) setError(describeError(err, "could not load the page").text);
          return;
        }
      }
    };
    void load();
    return () => {
      current = false;
    };
  }, [session, documentId, page, pages]);

  useEffect(() => {
    if (sheet.current) sheet.current.scrollTop = 0;
  }, [page]);

  const text = loaded.get(page) ?? (page === 1 ? detail.preview : undefined);
  let shown = text ?? "Loading...";
  if (text?.trim() === "") shown = "This page has no text.";
  return (
    <div className="flex flex-col gap-2">
      {error !== null && text === undefined ? (
        <Banner kind="error" text={error} />
      ) : (
        // The page can scroll, so the keyboard must reach it.
        <section
          ref={sheet}
          tabIndex={0} // NOSONAR: a scroll area without a control needs tabIndex for the keyboard.
          aria-label={`Page ${page}`}
          data-testid="intake-page"
          className="h-80 overflow-auto whitespace-pre-wrap rounded-lg bg-[#f6f3ea] px-5 py-4 font-serif text-[15px] leading-relaxed text-[#23211c] wrap-anywhere"
        >
          {shown}
        </section>
      )}
      <div className="flex items-center gap-2 text-xs">
        <Button size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          Previous
        </Button>
        <span data-testid="intake-page-number" className="flex-1 text-center text-muted">
          Page {page} of {pages}
        </span>
        <Button size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          Next
        </Button>
      </div>
    </div>
  );
}

function findingPlace(finding: IntakeFinding): string {
  if (finding.translation) return "in the translation";
  if (finding.page !== undefined) return `page ${finding.page}`;
  return finding.chunk === null ? "title or whole file" : `part ${finding.chunk + 1}`;
}

function SafetyCheck({ detail, onPage }: Readonly<{ detail: IntakeDocumentDetail; onPage: (page: number) => void }>) {
  const { findings } = detail;
  const hidden = detail.hidden_characters_removed ?? 0;
  return (
    <Fold title={`Safety check: ${findings.length === 0 ? "nothing found" : plural(findings.length, "finding")}`} testId="intake-safety">
      {findings.length === 0 ? (
        <p data-testid="intake-findings" className="text-muted">The scan found nothing.</p>
      ) : (
        <ul data-testid="intake-findings" aria-label="Scan findings" className="flex flex-col gap-2">
          {findings.map((finding, index) => {
            const { page } = finding;
            return (
              // Findings have no ID; the router returns them in a fixed order.
              <li key={`${index}-${finding.rule}`} data-testid="intake-finding" className="flex flex-wrap items-center gap-x-2 gap-y-1">
                {finding.match ? (
                  <span data-testid="intake-match" className="break-words">
                    Has {matchText(finding.match)} <span className="font-medium">{finding.match.title}</span>
                  </span>
                ) : (
                  <span className="font-medium">{finding.rule}</span>
                )}
                <span className="text-xs text-muted">
                  {finding.category}, {findingPlace(finding)}
                  {finding.blocking ? ", held for you" : ""}
                </span>
                {page !== undefined && (
                  <Button tone="ghost" size="sm" onClick={() => onPage(page)}>
                    Show page {page}
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {hidden > 0 && <p className="text-xs text-muted">Removed {plural(hidden, "hidden character")}.</p>}
      {detail.excerpts?.map((excerpt) => (
        <pre key={excerpt.chunk} data-testid={`intake-excerpt-${excerpt.chunk}`} className={TEXT_BLOCK}>
          {excerpt.text}
        </pre>
      ))}
    </Fold>
  );
}

function Translation({ detail }: Readonly<{ detail: IntakeDocumentDetail }>) {
  if (detail.translation_preview === undefined) return null;
  return (
    <Fold title="Translation that goes to memory" testId="intake-translation-fold">
      <pre data-testid="intake-translation" className={TEXT_BLOCK}>
        {detail.translation_preview}
      </pre>
      {detail.translation_excerpts?.map((excerpt) => (
        <pre key={excerpt.chunk} data-testid={`intake-translation-excerpt-${excerpt.chunk}`} className={TEXT_BLOCK}>
          {excerpt.text}
        </pre>
      ))}
    </Fold>
  );
}

function TechnicalDetails({ detail }: Readonly<{ detail: IntakeDocumentDetail }>) {
  const facts: ReadonlyArray<readonly [string, string | null | undefined]> = [
    ["Memory bank", detail.bank ?? "source removed"],
    ["Source", detail.source_id],
    ["Status", INTAKE_STATUS_LABEL[detail.status]],
    ["Added", formatTime(detail.received_at)],
    ["Updated", formatTime(detail.updated_at)],
    ["File", `${detail.format}, ${formatBytes(detail.size)}`],
    ["Parts", detail.chunks === null ? null : String(detail.chunks)],
    ["Language", languageText(detail)],
    ["Sent by", detail.contributor],
    ["Document ID", detail.document_id],
    ["File SHA-256", detail.file_sha256],
    ["Edition of", detail.edition_of],
    ["Replaces", detail.supersedes],
  ];
  return (
    <Fold title="Technical details" testId="intake-technical">
      <dl data-testid="intake-facts" className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
        {facts.map(([label, value]) =>
          value ? (
            <div key={label} className="contents">
              <dt className="text-muted">{label}</dt>
              <dd className="break-all">{value}</dd>
            </div>
          ) : null,
        )}
      </dl>
    </Fold>
  );
}

interface ActionProps {
  readonly detail: IntakeDocumentDetail;
  readonly busy: boolean;
  readonly shelves: readonly string[];
  readonly hardwareKeyMode: boolean;
  readonly onApprove: (replaces?: IntakeMatch) => void;
  readonly onRemove: () => void;
  readonly onEdit: (changes: IntakeEdit) => void;
}

const REMOVE_LABEL = { review: "Reject", working: "Stop and remove", ready: "Remove", problem: "Remove", other: "Remove" } as const;

function Actions({ detail, busy, shelves, hardwareKeyMode, onApprove, onRemove, onEdit }: ActionProps) {
  const state = bookState(detail);
  const matches = canReplaceMatch(detail) ? intakeMatches(detail.findings) : [];
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        {state === "review" && (
          <Button tone="primary" icon={hardwareKeyMode ? KeyRound : Check} disabled={busy} data-testid="intake-approve" onClick={() => onApprove()}>
            Approve
          </Button>
        )}
        <Button tone="danger" icon={hardwareKeyMode ? KeyRound : Trash2} disabled={busy} data-testid="intake-remove" onClick={onRemove}>
          {REMOVE_LABEL[state]}
        </Button>
        {shelves.length > 0 && state !== "other" && (
          <label className="ml-auto">
            <span className="sr-only">Shelf</span>
            <Select value={detail.shelf ?? ""} disabled={busy} data-testid="intake-shelf" onChange={(event) => onEdit({ shelf: event.target.value || null })}>
              {shelves.map((name) => (
                <option key={name} value={name}>
                  {shelfName(name)}
                </option>
              ))}
              <option value="">No shelf</option>
            </Select>
          </label>
        )}
      </div>
      {matches.map((match) => (
        <Button
          key={match.document_id}
          size="sm"
          icon={hardwareKeyMode ? KeyRound : Replace}
          className="self-start whitespace-normal text-left"
          disabled={busy}
          data-testid={`intake-replace-${match.document_id}`}
          onClick={() => onApprove(match)}
        >
          Approve and replace: {match.title}
        </Button>
      ))}
    </div>
  );
}

function EditForm({ detail, busy, onEdit }: Pick<ActionProps, "detail" | "busy" | "onEdit">) {
  const [title, setTitle] = useState(detail.title);
  const [author, setAuthor] = useState(detail.author ?? "");
  const unchanged = title.trim() === detail.title && author.trim() === (detail.author ?? "");
  return (
    <Fold title="Edit title and author" testId="intake-edit">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          onEdit({ title: title.trim(), author: author.trim() || null });
        }}
      >
        <input aria-label="Title" value={title} maxLength={300} className={`${FIELD} flex-1 basis-40`} onChange={(event) => setTitle(event.target.value)} />
        <input aria-label="Author" placeholder="Author" value={author} maxLength={200} className={`${FIELD} flex-1 basis-32`} onChange={(event) => setAuthor(event.target.value)} />
        <Button type="submit" disabled={busy || unchanged || title.trim() === ""} data-testid="intake-edit-save">
          Save
        </Button>
      </form>
    </Fold>
  );
}

function Notes({ detail, onPage }: Readonly<{ detail: IntakeDocumentDetail; onPage: (page: number) => void }>) {
  const state = bookState(detail);
  const percent = savedPercent(detail);
  const page = detail.findings.find((finding) => finding.page !== undefined)?.page;
  return (
    <>
      {state === "review" && detail.findings.length > 0 && (
        <div data-testid="intake-attention" className={`${NOTE} flex flex-wrap items-center gap-2 text-warn-fg`}>
          <span>The safety check has {plural(detail.findings.length, "finding")}. Read before you approve.</span>
          {page !== undefined && (
            <Button size="sm" onClick={() => onPage(page)}>
              Show page {page}
            </Button>
          )}
        </div>
      )}
      {detail.error && (
        <p data-testid="intake-error" className={`${NOTE} text-danger-fg`}>
          The router could not read this file: {detail.error}
        </p>
      )}
      {state === "problem" && !detail.error && (
        <p className={`${NOTE} text-danger-fg`}>Memory did not accept some parts. Remove the document and add it again.</p>
      )}
      {state === "working" && (
        <div data-testid="intake-progress" className={NOTE}>
          {percent === null ? "The router works on this document." : `Saving to memory, ${percent}% done.`} You can stop it at any time.
          {percent !== null && <ProgressBar percent={percent} />}
        </div>
      )}
    </>
  );
}

interface Props extends Omit<ActionProps, "hardwareKeyMode"> {
  readonly session: AdminSession;
  readonly canReview: boolean;
  readonly onClose: () => void;
}

export function DocumentPanel({ session, detail, canReview, onClose, ...actions }: Props) {
  const [page, setPage] = useState(1);
  const pages = detail.pages ?? 0;
  const contents = detail.contents ?? [];
  return (
    <aside data-testid="intake-detail" aria-label="Document" className={`${CARD} flex min-w-0 flex-col gap-3.5 p-4 text-sm lg:sticky lg:top-4 lg:max-h-[calc(100dvh-2rem)] lg:overflow-y-auto`}>
      <div className="grid grid-cols-[84px_minmax(0,1fr)_auto] items-start gap-3.5">
        <Cover document={detail} small />
        <div className="min-w-0">
          <h3 data-testid="intake-title" className="text-lg font-semibold leading-snug wrap-anywhere">
            {detail.title}
          </h3>
          <p className="text-muted wrap-anywhere">{detail.author ?? "Unknown author"}</p>
          <p className="text-xs text-muted">
            {detail.format.toUpperCase()}
            {pages > 0 && `, ${plural(pages, "page")}`}, {destination(detail.source_id).name}
          </p>
        </div>
        <Button tone="ghost" size="sm" icon={X} aria-label="Close document" onClick={onClose} />
      </div>
      <Notes detail={detail} onPage={setPage} />
      {canReview && <Actions detail={detail} hardwareKeyMode={isHardwareSession(session)} {...actions} />}
      {detail.preview_error !== undefined && !detail.error && <Banner kind="warn" text={`No preview: ${detail.preview_error}`} />}
      {pages > 0 && detail.preview !== undefined && <Reader session={session} detail={detail} page={page} onPage={setPage} />}
      {contents.length > 0 && (
        <Fold title="Contents" testId="intake-contents">
          <ul className="flex max-h-60 flex-col overflow-y-auto">
            {contents.map((heading, index) => (
              <li key={`${index}-${heading.page}`}>
                <button type="button" className="flex w-full gap-3 rounded-md px-2 py-1 text-left hover:bg-raised" onClick={() => setPage(heading.page)}>
                  <span className="min-w-0 flex-1 wrap-anywhere">{heading.title}</span>
                  <span className="text-xs text-muted">{heading.page}</span>
                </button>
              </li>
            ))}
          </ul>
        </Fold>
      )}
      {canReview && canRename(detail) && <EditForm key={`${detail.title}\u0000${detail.author ?? ""}`} detail={detail} busy={actions.busy} onEdit={actions.onEdit} />}
      <SafetyCheck detail={detail} onPage={setPage} />
      <Translation detail={detail} />
      <TechnicalDetails detail={detail} />
    </aside>
  );
}
