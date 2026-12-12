import { useRef, useState } from "react";
import { Upload } from "lucide-react";
import { hasScope, sessionExpired, uploadIntakeFile, type AdminSession } from "../lib/api";
import { ApiError } from "../lib/http";
import { INTAKE_UPLOAD_ACCEPT } from "../lib/intake";
import { plural } from "../lib/format";
import type { IntakeUploadFields } from "../lib/types";
import { Button, Section } from "./ui";

// The Upload action of the Intake page (#1177): the operator sends files to an upload source.
// The router seals each file and then handles it as a contributor upload.
// A file name and a title are untrusted: React renders them as plain text only.

interface Props {
  readonly session: AdminSession;
  // The upload sources of the router. Without one, the section renders nothing.
  readonly sources: readonly string[];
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
  intake_upload_too_large: "too large for this source",
  intake_format_rejected: "wrong format: the source does not accept this file type",
};

function refusal(err: unknown): string {
  if (!(err instanceof ApiError)) return "not sent";
  return REFUSALS[err.code] ?? err.message;
}

export function UploadSection({ session, sources, onStart, onError, onUploaded, onChanged }: Props) {
  const [open, setOpen] = useState(false);
  const [source, setSource] = useState("");
  const [files, setFiles] = useState<readonly File[]>([]);
  const [title, setTitle] = useState("");
  const [author, setAuthor] = useState("");
  const [isbn, setIsbn] = useState("");
  const [busy, setBusy] = useState(false);
  const [outcomes, setOutcomes] = useState<readonly Outcome[]>([]);
  const picker = useRef<HTMLInputElement>(null);

  if (sources.length === 0) return null;
  const canReview = hasScope(session, "review");
  // With one source there is nothing to choose.
  const target = sources.length === 1 ? (sources[0] ?? "") : source;
  // A title and metadata describe one document, so they apply to one file.
  const single = files.length === 1;
  const ready = target !== "" && files.length > 0 && !busy;

  const fields = (): IntakeUploadFields => {
    if (!single) return {};
    const metadata: Record<string, string> = {};
    if (author.trim()) metadata.author = author.trim();
    if (isbn.trim()) metadata.isbn = isbn.trim();
    return { ...(title.trim() ? { title: title.trim() } : {}), metadata };
  };

  const send = async () => {
    setBusy(true);
    setOutcomes([]);
    onStart();
    const done: Outcome[] = [];
    let accepted = 0;
    // One file at a time: a hardware-key session confirms each file with the key.
    for (const file of files) {
      try {
        await uploadIntakeFile(session, target, file, fields());
        accepted += 1;
        done.push({ name: file.name, ok: true, text: "accepted" });
      } catch (err) {
        done.push({ name: file.name, ok: false, text: refusal(err) });
        // An ended session or a cancelled security key stops the other files also.
        if (sessionExpired(session, err) || !(err instanceof ApiError)) {
          onError(err, "could not upload the file");
          setOutcomes([...done]);
          break;
        }
      }
      setOutcomes([...done]);
    }
    setBusy(false);
    setFiles([]);
    setTitle("");
    setAuthor("");
    setIsbn("");
    if (picker.current) picker.current.value = "";
    if (accepted > 0) {
      onUploaded();
      onChanged?.();
    }
  };

  return (
    <Section title="Upload" icon={Upload} testId="intake-upload">
      {!open && (
        <Button
          size="sm"
          icon={Upload}
          disabled={!canReview}
          title={canReview ? "" : "review token required"}
          data-testid="intake-upload-open"
          onClick={() => setOpen(true)}
        >
          Upload documents
        </Button>
      )}
      {open && (
        <form
          className="flex flex-col gap-3 text-sm"
          data-testid="intake-upload-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (ready) void send();
          }}
        >
          {sources.length > 1 && (
            <label className="flex flex-col gap-1">
              <span>Source</span>
              <select
                value={source}
                disabled={busy}
                data-testid="intake-upload-source"
                className={FIELD}
                onChange={(event) => setSource(event.target.value)}
              >
                <option value="">Select a source</option>
                {sources.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="flex flex-col gap-1">
            <span>Files</span>
            <input
              ref={picker}
              type="file"
              multiple
              accept={INTAKE_UPLOAD_ACCEPT}
              disabled={busy}
              data-testid="intake-upload-files"
              onChange={(event) => setFiles(Array.from(event.target.files ?? []))}
            />
          </label>
          {single && (
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="flex flex-col gap-1">
                <span>Title (optional)</span>
                <input
                  value={title}
                  maxLength={500}
                  disabled={busy}
                  placeholder="The file name"
                  data-testid="intake-upload-title"
                  className={FIELD}
                  onChange={(event) => setTitle(event.target.value)}
                />
              </label>
              <label className="flex flex-col gap-1">
                <span>Author (optional)</span>
                <input
                  value={author}
                  disabled={busy}
                  data-testid="intake-upload-author"
                  className={FIELD}
                  onChange={(event) => setAuthor(event.target.value)}
                />
              </label>
              <label className="flex flex-col gap-1">
                <span>ISBN (optional)</span>
                <input
                  value={isbn}
                  disabled={busy}
                  data-testid="intake-upload-isbn"
                  className={FIELD}
                  onChange={(event) => setIsbn(event.target.value)}
                />
              </label>
            </div>
          )}
          {files.length > 1 && (
            <p className="text-xs text-muted">
              {plural(files.length, "file")}: each file gets its file name as the title.
            </p>
          )}
          <div className="flex gap-2">
            <Button type="submit" size="sm" tone="primary" disabled={!ready} data-testid="intake-upload-send">
              {busy ? "Uploading…" : "Upload"}
            </Button>
            <Button size="sm" disabled={busy} data-testid="intake-upload-close" onClick={() => setOpen(false)}>
              Close
            </Button>
          </div>
        </form>
      )}
      {outcomes.length > 0 && (
        <ul aria-label="Upload results" className="flex flex-col gap-1 pt-3 text-sm" data-testid="intake-upload-results">
          {outcomes.map((outcome, index) => (
            <li key={`${index}-${outcome.name}`} className={outcome.ok ? "" : "text-danger"}>
              <span className="break-all font-medium">{outcome.name}</span>: {outcome.text}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
