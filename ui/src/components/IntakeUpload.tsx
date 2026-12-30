import { useRef, useState, type DragEvent } from "react";
import { File as FileIcon, FolderOpen, Plus, Upload, X } from "lucide-react";
import { editIntakeDocument, sessionExpired, uploadIntakeFile, type AdminSession } from "../lib/api";
import { ApiError } from "../lib/http";
import { destination, INTAKE_UPLOAD_ACCEPT, shelfName, shelvesOf, uploadable, type Shelves } from "../lib/intake";
import { formatBytes, plural } from "../lib/format";
import type { IntakeUploadFields } from "../lib/types";
import { Button, Dialog, Select } from "./ui";

// The upload dialog of the Documents page (#1177): the operator sends files to an upload source.
// The router seals each file and then handles it as a contributor upload.
// A file name and a title are untrusted: React renders them as plain text only.

interface Props {
  readonly session: AdminSession;
  readonly sources: readonly string[];
  readonly shelves: Shelves;
  readonly onClose: () => void;
  readonly onStart: () => void;
  readonly onError: (err: unknown, fallback: string) => void;
  // One file or more was accepted: the page loads the documents again.
  readonly onUploaded: () => void;
  readonly onChanged?: () => void;
}

interface Outcome {
  readonly name: string;
  readonly ok: boolean;
  readonly text: string;
}

const FIELD = "rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand";

// What the operator reads for each answer of the router, as in the contributor tool.
const REFUSALS: Record<string, string> = {
  intake_duplicate: "duplicate: the source already has this file",
  intake_removal_in_progress: "the router still removes this file. Try again in 20 minutes",
  intake_upload_too_large: "too large for this source",
  intake_format_rejected: "wrong format: the source does not accept this file type",
};

function refusal(err: unknown): string {
  if (!(err instanceof ApiError)) return "not sent";
  return REFUSALS[err.code] ?? err.message;
}

function fileKey(file: File): string {
  return `${file.name}\u0000${file.size}\u0000${file.lastModified}`;
}

// Adds the files that the list does not have yet.
function mergeFiles(current: readonly File[], added: readonly File[]): File[] {
  const byKey = new Map([...current, ...added].map((file) => [fileKey(file), file]));
  return [...byKey.values()];
}

interface DestinationsProps {
  readonly sources: readonly string[];
  readonly value: string;
  readonly disabled: boolean;
  readonly onChange: (source: string) => void;
}

function Destinations({ sources, value, disabled, onChange }: DestinationsProps) {
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 font-medium">Where should it go?</legend>
      <div className="grid gap-2 sm:grid-cols-2">
        {sources.map((id) => {
          const { name, hint } = destination(id);
          return (
            <label
              key={id}
              title={id}
              className={`flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5 transition has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-brand ${
                value === id ? "border-brand bg-brand/12" : "border-line hover:bg-raised"
              }`}
            >
              <input
                type="radio"
                name="intake-upload-source"
                value={id}
                checked={value === id}
                disabled={disabled}
                data-testid={`intake-upload-source-${id}`}
                onChange={() => onChange(id)}
                className="mt-0.5 size-4 shrink-0"
              />
              <span className="flex min-w-0 flex-col">
                <span className="break-words font-medium">{name}</span>
                {hint !== null && <span className="text-xs text-muted">{hint}</span>}
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

interface FileListProps {
  readonly files: readonly File[];
  readonly disabled: boolean;
  readonly onRemove: (file: File) => void;
}

function FileList({ files, disabled, onRemove }: FileListProps) {
  return (
    <ul aria-label="Selected files" data-testid="intake-upload-list" className="flex flex-col divide-y divide-line rounded-lg border border-line">
      {files.map((file) => (
        <li key={fileKey(file)} className="flex items-center gap-3 px-3 py-2">
          <FileIcon aria-hidden="true" className="size-4 shrink-0 text-muted" />
          <span className="min-w-0 flex-1 break-all">{file.name}</span>
          <span className="whitespace-nowrap text-xs text-muted">{formatBytes(file.size)}</span>
          <Button tone="ghost" size="sm" icon={X} aria-label={`Remove ${file.name}`} disabled={disabled} onClick={() => onRemove(file)} />
        </li>
      ))}
    </ul>
  );
}

const EMPTY_DETAILS = { title: "", author: "", isbn: "" };
type Details = typeof EMPTY_DETAILS;

// A title and metadata describe one document, so the form shows them for one file only.
function DetailFields({ value, disabled, onChange }: Readonly<{ value: Details; disabled: boolean; onChange: (next: Details) => void }>) {
  const field = (key: keyof Details, label: string, placeholder?: string) => (
    <label className="flex flex-col gap-1">
      <span>{label}</span>
      <input
        value={value[key]}
        maxLength={500}
        disabled={disabled}
        placeholder={placeholder}
        data-testid={`intake-upload-${key}`}
        className={FIELD}
        onChange={(event) => onChange({ ...value, [key]: event.target.value })}
      />
    </label>
  );
  return (
    <details data-testid="intake-upload-details">
      <summary className="cursor-pointer text-muted hover:text-fg">Add a title or author (optional)</summary>
      <div className="mt-2 grid gap-3 sm:grid-cols-3">
        {field("title", "Title", "The file name")}
        {field("author", "Author")}
        {field("isbn", "ISBN")}
      </div>
    </details>
  );
}

function uploadFields(files: readonly File[], details: Details): IntakeUploadFields {
  if (files.length !== 1) return {};
  const metadata: Record<string, string> = {};
  if (details.author.trim()) metadata.author = details.author.trim();
  if (details.isbn.trim()) metadata.isbn = details.isbn.trim();
  return { ...(details.title.trim() ? { title: details.title.trim() } : {}), metadata };
}

export function UploadDialog({ session, sources, shelves, onClose, onStart, onError, onUploaded, onChanged }: Props) {
  const [source, setSource] = useState("");
  // Empty: the model of the router selects the shelf.
  const [shelf, setShelf] = useState("");
  const [files, setFiles] = useState<readonly File[]>([]);
  const [details, setDetails] = useState<Details>(EMPTY_DETAILS);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<readonly Outcome[]>([]);
  const picker = useRef<HTMLInputElement>(null);

  // With one source there is nothing to choose.
  const target = sources.length === 1 ? (sources[0] ?? "") : source;
  const choices = shelvesOf(shelves, target);

  const addFiles = (added: readonly File[]) => {
    const accepted = added.filter(uploadable);
    setProblem(accepted.length < added.length ? "Only EPUB, PDF, TXT and MD files can be uploaded." : null);
    if (accepted.length === 0) return;
    setOutcomes([]);
    setFiles(mergeFiles(files, accepted));
  };

  const clear = () => {
    setFiles([]);
    setDetails(EMPTY_DETAILS);
    setProblem(null);
  };

  // A failure here does not undo the upload: the operator can move the document on the page.
  const place = async (documentId: string): Promise<string> => {
    if (!choices.includes(shelf)) return "uploaded";
    try {
      await editIntakeDocument(session, documentId, { shelf });
      return "uploaded";
    } catch {
      return "uploaded, but not put on the shelf";
    }
  };

  const send = async () => {
    setBusy(true);
    setOutcomes([]);
    onStart();
    const done: Outcome[] = [];
    let accepted = 0;
    // The files that the router did not get stay in the list for another try.
    let left: readonly File[] = [];
    // One file at a time: a hardware-key session confirms each file with the key.
    for (const [index, file] of files.entries()) {
      try {
        const { document_id } = await uploadIntakeFile(session, target, file, uploadFields(files, details));
        accepted += 1;
        done.push({ name: file.name, ok: true, text: await place(document_id) });
      } catch (err) {
        done.push({ name: file.name, ok: false, text: refusal(err) });
        // An ended session or a cancelled security key stops the other files also.
        if (sessionExpired(session, err) || !(err instanceof ApiError)) {
          onError(err, "could not upload the file");
          left = files.slice(index);
          break;
        }
      }
      setOutcomes([...done]);
    }
    setOutcomes(done);
    setBusy(false);
    setFiles(left);
    if (left.length === 0) setDetails(EMPTY_DETAILS);
    if (accepted > 0) {
      onUploaded();
      onChanged?.();
    }
  };

  const drop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    if (!busy) addFiles(Array.from(event.dataTransfer.files));
  };

  return (
    <Dialog
      title="Add documents"
      testId="intake-upload"
      onClose={() => {
        if (!busy) onClose();
      }}
      footer={
        <Button disabled={busy} data-testid="intake-upload-close" onClick={onClose}>
          Close
        </Button>
      }
    >
      <form
        className="flex flex-col gap-4 py-1"
        data-testid="intake-upload-form"
        onDragOver={(event) => {
          event.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={drop}
        onSubmit={(event) => {
          event.preventDefault();
          if (busy || files.length === 0) return;
          if (target === "") {
            setProblem("Choose where the files should go first.");
            return;
          }
          setProblem(null);
          void send();
        }}
      >
        {sources.length > 1 && (
          <Destinations
            sources={sources}
            value={source}
            disabled={busy}
            onChange={(next) => {
              setSource(next);
              setProblem(null);
            }}
          />
        )}
        {choices.length > 0 && (
          <label className="flex flex-wrap items-center gap-3">
            <span className="font-medium">Shelf</span>
            <Select value={shelf} disabled={busy} data-testid="intake-upload-shelf" onChange={(event) => setShelf(event.target.value)}>
              <option value="">Choose for me</option>
              {choices.map((name) => (
                <option key={name} value={name}>
                  {shelfName(name)}
                </option>
              ))}
            </Select>
          </label>
        )}
        <input
          ref={picker}
          type="file"
          multiple
          hidden
          accept={INTAKE_UPLOAD_ACCEPT}
          aria-label="Files"
          data-testid="intake-upload-files"
          onChange={(event) => {
            addFiles(Array.from(event.target.files ?? []));
            // The same file can be selected again after it was removed.
            event.target.value = "";
          }}
        />
        {files.length === 0 ? (
          <div
            data-testid="intake-upload-drop"
            className={`flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-7 text-center ${dragging ? "border-brand bg-brand/12" : "border-muted/50"}`}
          >
            <Button tone="primary" icon={FolderOpen} data-testid="intake-upload-select" onClick={() => picker.current?.click()}>
              Select files
            </Button>
            <p className="text-xs text-muted">or drop them here. EPUB, PDF, TXT or MD.</p>
            <p className="text-xs text-muted">The title and author come from the file. You can change them later.</p>
          </div>
        ) : (
          <>
            <FileList files={files} disabled={busy} onRemove={(file) => setFiles(files.filter((entry) => entry !== file))} />
            {files.length === 1 && <DetailFields value={details} disabled={busy} onChange={setDetails} />}
            <div className="flex flex-wrap items-center gap-2">
              <Button icon={Plus} disabled={busy} data-testid="intake-upload-add" onClick={() => picker.current?.click()}>
                Add more files
              </Button>
              <Button tone="ghost" disabled={busy} data-testid="intake-upload-clear" onClick={clear}>
                Clear
              </Button>
              <Button type="submit" tone="primary" icon={Upload} disabled={busy} data-testid="intake-upload-send" className="ml-auto">
                {busy ? "Uploading…" : `Upload ${plural(files.length, "file")}`}
              </Button>
            </div>
          </>
        )}
        <p role="alert" data-testid="intake-upload-problem" className="text-danger-fg empty:hidden">
          {problem}
        </p>
      </form>
      {outcomes.length > 0 && (
        <ul aria-label="Upload results" className="flex flex-col gap-1 text-sm" data-testid="intake-upload-results">
          {outcomes.map((outcome, index) => (
            <li key={`${index}-${outcome.name}`} className={outcome.ok ? "text-ok-fg" : "text-danger-fg"}>
              <span className="break-all font-medium">{outcome.name}</span>: {outcome.text}
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  );
}
