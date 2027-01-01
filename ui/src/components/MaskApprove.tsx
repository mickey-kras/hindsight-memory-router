import { useEffect, useRef, useState } from "react";
import { EyeOff, KeyRound } from "lucide-react";
import { approveMaskedItem, previewMask, sessionExpired, type AdminSession } from "../lib/api";
import { HardwareKeyError, isHardwareSession } from "../lib/hardwareKey";
import { describeError } from "../lib/reviewText";
import type { DecryptedQuarantineObject, MaskPreviewResponse, QuarantineItemSummary } from "../lib/types";
import { Banner } from "./Banner";
import { Button, Dialog } from "./ui";

interface Props {
  readonly tokens: AdminSession;
  readonly record: QuarantineItemSummary;
  readonly decrypted: DecryptedQuarantineObject;
  // Recipient key id that decrypted the item; a hardware-key approval reports it.
  readonly keyId?: string | undefined;
  readonly disabled: boolean;
  readonly compact?: boolean;
  readonly onAction: (message: string) => void;
  readonly onUnauthorized: () => void;
}

const MASKABLE_REASONS: ReadonlySet<string> = new Set(["suspicious_content", "scan_incomplete"]);

// Only a write that waits for a review because of its content can be masked.
export function canMask(record: QuarantineItemSummary): boolean {
  return (
    record.kind === "retain_request" &&
    MASKABLE_REASONS.has(record.reason) &&
    (record.status === "pending" || record.status === "postponed")
  );
}

export function maskTotal(preview: MaskPreviewResponse): number {
  return Object.values(preview.counts).reduce((sum, count) => sum + count, 0);
}

function errorText(error: unknown, fallback: string): string {
  return error instanceof HardwareKeyError ? error.message : describeError(error, fallback).text;
}

// Shows what a masked approval replaces, then stores exactly that text on a confirmation.
export function MaskApprove({ tokens, record, decrypted, keyId, disabled, compact = false, onAction, onUnauthorized }: Props) {
  const [preview, setPreview] = useState<MaskPreviewResponse | null>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // A response for an item that is no longer open is dropped.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = (work: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError(null);
    work()
      .catch((cause: unknown) => {
        if (!mounted.current) return;
        if (sessionExpired(tokens, cause)) onUnauthorized();
        setError(errorText(cause, fallback));
      })
      .finally(() => {
        if (mounted.current) setBusy(false);
      });
  };

  const show = () => {
    setPreview(null);
    setOpen(true);
    run(async () => {
      const response = await previewMask(tokens, record.quarantine_id, decrypted);
      if (mounted.current) setPreview(response);
    }, "preview failed");
  };

  const approve = (confirmed: MaskPreviewResponse) => {
    run(async () => {
      await approveMaskedItem(tokens, record.quarantine_id, decrypted, {
        expectedSha256: record.sha256,
        maskedSha256: confirmed.masked_sha256,
        ...(keyId === undefined ? {} : { keyId }),
      });
      if (mounted.current) onAction(`approved ${record.quarantine_id} with ${maskTotal(confirmed)} masked`);
    }, "masked approval failed");
  };

  const ready = preview !== null && preview.would_pass && maskTotal(preview) > 0;
  return (
    <>
      <Button tone="secondary" icon={EyeOff} onClick={show} disabled={disabled || busy} data-testid="mask-open" className={compact ? "flex-1" : ""}>
        Mask and approve
      </Button>
      {open && (
        <Dialog
          title="Mask and approve"
          testId="mask-dialog"
          onClose={() => {
            if (!busy) setOpen(false);
          }}
          footer={
            <>
              <Button tone="secondary" onClick={() => setOpen(false)} disabled={busy}>
                Cancel
              </Button>
              {ready && (
                <Button
                  tone="approve"
                  icon={isHardwareSession(tokens) ? KeyRound : undefined}
                  onClick={() => approve(preview)}
                  disabled={busy}
                  data-testid="mask-confirm"
                >
                  {busy ? "working..." : "Store masked version"}
                </Button>
              )}
            </>
          }
        >
          {error && <Banner kind="error" text={error} />}
          {preview === null ? busy && <p className="text-muted">Looking for secret values...</p> : <MaskPreview preview={preview} />}
          {ready && isHardwareSession(tokens) && <p className="text-muted">Your security key asks for a touch to confirm.</p>}
        </Dialog>
      )}
    </>
  );
}

const LABEL_CLASS = "mono rounded bg-brand/12 px-1 text-brand-fg";

export function MaskPreview({ preview }: { readonly preview: MaskPreviewResponse }) {
  const total = maskTotal(preview);
  if (total === 0) {
    return (
      <p data-testid="mask-none">
        There is no secret value to mask in this item. It is held for a phrase or for a scan limit: approve it as it is, or reject it.
      </p>
    );
  }
  return (
    <>
      <p>
        These values are replaced before the text is stored:{" "}
        <strong data-testid="mask-counts">
          {Object.entries(preview.counts)
            .map(([label, count]) => `${count} × ${label}`)
            .join(", ")}
        </strong>
        .
      </p>
      <ul data-testid="mask-list" className="flex flex-col gap-2">
        {preview.replacements.map((entry, index) => (
          <li key={`${entry.path}:${index}`} className="break-words rounded-lg border border-line bg-page px-3 py-2">
            <span className="mono text-xs text-muted">
              {entry.before}
              <mark className={LABEL_CLASS}>[masked: {entry.label}]</mark>
              {entry.after}
            </span>
          </li>
        ))}
      </ul>
      {total > preview.replacements.length && (
        <p className="text-muted">The list shows the first {preview.replacements.length} of {total}.</p>
      )}
      {preview.would_pass ? (
        <p className="text-muted">
          The masked text passes the scan. The original is deleted after the write. If a real key or token was exposed, replace it at its provider too.
        </p>
      ) : (
        <Banner
          kind="info"
          title="Still held"
          text={`Masking does not solve everything. Still found: ${remaining(preview)}. Approve the item as it is, or reject it.`}
        />
      )}
    </>
  );
}

function remaining(preview: MaskPreviewResponse): string {
  return [...new Set(preview.remaining_findings.map((finding) => finding.rule))].join(", ");
}
