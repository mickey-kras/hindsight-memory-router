import { useEffect, useState } from "react";
import { KeyRound, RotateCw, Trash2 } from "lucide-react";
import { changeIntakeContributor, hasScope, listIntakeContributors, sessionExpired, type AdminSession } from "../lib/api";
import {
  CONTRIBUTOR_STATE_LABEL,
  CONTRIBUTOR_STATE_TONE,
  contributorActions,
  contributorNeedsAttention,
  intakeNotConfigured,
} from "../lib/intake";
import { formatTime, plural, timeAgo } from "../lib/format";
import type { IntakeContributor, IntakeContributorAction } from "../lib/types";
import { Button, Chip, Section } from "./ui";

// The contributor keys of the Intake page (#1175): the expiry of each key, a
// warning for a key that expires soon, and the Renew and Revoke actions.
// A key ID and a display name are untrusted: React renders them as plain text only.

interface Props {
  readonly session: AdminSession;
  // An action starts: the page clears its earlier messages.
  readonly onStart: () => void;
  readonly onError: (err: unknown, fallback: string) => void;
  readonly onNotice: (text: string) => void;
  // An action was confirmed; the confirmation renewed a hardware-key session.
  readonly onChanged?: () => void;
}

const ACTION_LABEL: Record<IntakeContributorAction, string> = { renew: "Renew", revoke: "Revoke" };
const ACTION_ICON = { renew: RotateCw, revoke: Trash2 } as const;
const DONE: Record<IntakeContributorAction, string> = { renew: "renewed", revoke: "revoked" };

function When({ iso }: Readonly<{ iso: string }>) {
  return (
    <time dateTime={iso} title={formatTime(iso)}>
      {timeAgo(iso)}
    </time>
  );
}

function expiryText(contributor: IntakeContributor) {
  if (contributor.state === "revoked" && contributor.revoked_at !== null) {
    return (
      <>
        revoked <When iso={contributor.revoked_at} />
      </>
    );
  }
  if (contributor.expires_at === null) return "no expiry";
  return (
    <>
      {contributor.state === "expired" ? "expired" : "expires"} <When iso={contributor.expires_at} />
    </>
  );
}

interface RowProps {
  readonly contributor: IntakeContributor;
  readonly busy: boolean;
  readonly canReview: boolean;
  readonly onAct: (contributor: IntakeContributor, action: IntakeContributorAction) => void;
}

function ContributorRow({ contributor, busy, canReview, onAct }: RowProps) {
  const id = contributor.key_id;
  // A revoked key does not come back, so the row asks first.
  const [confirming, setConfirming] = useState(false);
  return (
    <li data-testid={`intake-contributor-${id}`} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0">
      <span className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 flex-1 truncate font-medium">
          {contributor.display_name ?? id}
          {contributor.display_name !== null && <span className="ml-2 font-mono text-xs text-muted">{id}</span>}
        </span>
        <Chip tone={CONTRIBUTOR_STATE_TONE[contributor.state]} testId={`intake-contributor-state-${id}`}>
          {CONTRIBUTOR_STATE_LABEL[contributor.state]}
        </Chip>
        {contributor.origin === "file" && <Chip title="A key of the source file. Change it in the file.">source file</Chip>}
        {contributorActions(contributor).map((action) => (
          <Button
            key={action}
            size="sm"
            tone={action === "revoke" ? "danger" : "secondary"}
            icon={ACTION_ICON[action]}
            disabled={busy || !canReview || confirming}
            title={canReview ? "" : "review token required"}
            aria-label={`${ACTION_LABEL[action]}: ${id}`}
            data-testid={`intake-contributor-${action}-${id}`}
            onClick={() => (action === "revoke" ? setConfirming(true) : onAct(contributor, action))}
          >
            {ACTION_LABEL[action]}
          </Button>
        ))}
      </span>
      <span className="text-xs text-muted">
        {contributor.sources.join(", ")} · <span data-testid={`intake-contributor-expiry-${id}`}>{expiryText(contributor)}</span> ·{" "}
        {plural(contributor.uploads, "upload")}
        {contributor.last_upload_at !== null && (
          <>
            , last <When iso={contributor.last_upload_at} />
          </>
        )}
      </span>
      {confirming && (
        <fieldset className="flex flex-wrap items-center gap-2 rounded-lg border border-danger/50 px-3 py-2 text-xs">
          <legend className="sr-only">Confirm revoke</legend>
          <p>The key stops at once and cannot come back. Its documents stay in the list.</p>
          <Button
            tone="solidDanger"
            size="sm"
            data-testid={`intake-contributor-confirm-${id}`}
            onClick={() => {
              setConfirming(false);
              onAct(contributor, "revoke");
            }}
          >
            Revoke
          </Button>
          <Button size="sm" data-testid={`intake-contributor-cancel-${id}`} onClick={() => setConfirming(false)}>
            Cancel
          </Button>
        </fieldset>
      )}
    </li>
  );
}

// Renders nothing while it loads, and when the router has no contributor.
export function ContributorsSection({ session, onStart, onError, onNotice, onChanged }: Props) {
  const [contributors, setContributors] = useState<IntakeContributor[] | null>(null);
  const [busy, setBusy] = useState(false);
  // A new value loads the contributors again.
  const [version, setVersion] = useState(0);

  // Only the latest request applies its result.
  useEffect(() => {
    let current = true;
    listIntakeContributors(session).then(
      (result) => {
        if (current) setContributors(result.items);
      },
      (err: unknown) => {
        if (!current) return;
        // A failed reload keeps the contributors it showed.
        setContributors((previous) => previous ?? []);
        if (!intakeNotConfigured(err)) onError(err, "could not list the contributors");
      },
    );
    return () => {
      current = false;
    };
  }, [session, version, onError]);

  const act = async (contributor: IntakeContributor, action: IntakeContributorAction) => {
    const id = contributor.key_id;
    setBusy(true);
    onStart();
    try {
      await changeIntakeContributor(session, id, action);
      onNotice(`${id}: ${DONE[action]}`);
      onChanged?.();
    } catch (err) {
      onError(err, `could not ${action} the key`);
      if (sessionExpired(session, err)) return;
    } finally {
      setBusy(false);
    }
    setVersion((value) => value + 1);
  };

  if (contributors === null || contributors.length === 0) return null;
  const canReview = hasScope(session, "review");
  const attention = contributors.filter(contributorNeedsAttention).length;
  return (
    <Section
      title="Contributors"
      icon={KeyRound}
      testId="intake-contributors"
      aside={
        attention > 0 && (
          <Chip tone="warn" testId="intake-contributors-warning">
            {plural(attention, "key")} expired or about to expire
          </Chip>
        )
      }
    >
      <ul aria-label="Contributors" className="flex flex-col divide-y divide-line">
        {contributors.map((contributor) => (
          <ContributorRow
            key={contributor.key_id}
            contributor={contributor}
            busy={busy}
            canReview={canReview}
            onAct={(target, action) => {
              act(target, action).catch(() => undefined);
            }}
          />
        ))}
      </ul>
    </Section>
  );
}
