import { useEffect, useState } from "react";
import { Copy, KeyRound, RotateCw, Trash2, UserPlus } from "lucide-react";
import {
  changeIntakeContributor,
  createIntakeInvite,
  hasScope,
  listIntakeContributors,
  sessionExpired,
  type AdminSession,
} from "../lib/api";
import {
  CONTRIBUTOR_STATE_LABEL,
  CONTRIBUTOR_STATE_TONE,
  contributorActions,
  contributorNeedsAttention,
  intakeNotConfigured,
} from "../lib/intake";
import { formatTime, plural, timeAgo } from "../lib/format";
import type { IntakeContributor, IntakeContributorAction, IntakeInvite } from "../lib/types";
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
  // The upload sources of the router, for the Upload section of the page.
  readonly onSources?: (sources: readonly string[]) => void;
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

interface InviteProps {
  readonly session: AdminSession;
  readonly sources: readonly string[];
  readonly canReview: boolean;
  readonly onStart: () => void;
  readonly onError: (err: unknown, fallback: string) => void;
  readonly onChanged?: () => void;
}

const FIELD = "rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand";

// The Invite action (#1176): one string that enrolls one contributor key.
// The page shows the string one time. It is a secret until the contributor uses it.
function InviteForm({ session, sources, canReview, onStart, onError, onChanged }: InviteProps) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  // With one source there is nothing to choose.
  const [chosen, setChosen] = useState<readonly string[]>(sources.length === 1 ? sources : []);
  const [busy, setBusy] = useState(false);
  const [invite, setInvite] = useState<IntakeInvite | null>(null);
  const [copied, setCopied] = useState(false);

  const create = async () => {
    setBusy(true);
    onStart();
    try {
      setInvite(await createIntakeInvite(session, name.trim(), chosen));
      setCopied(false);
      setName("");
      onChanged?.();
    } catch (err) {
      onError(err, "could not make the invite");
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    if (invite === null) return;
    try {
      await navigator.clipboard.writeText(invite.invite);
      setCopied(true);
    } catch {
      // Without clipboard access the operator selects the text.
      setCopied(false);
    }
  };

  const toggle = (source: string) =>
    setChosen((now) => (now.includes(source) ? now.filter((id) => id !== source) : [...now, source]));

  if (!open) {
    return (
      <div className="pt-3">
        <Button
          size="sm"
          icon={UserPlus}
          disabled={!canReview}
          title={canReview ? "" : "review token required"}
          data-testid="intake-invite-open"
          onClick={() => setOpen(true)}
        >
          Invite
        </Button>
      </div>
    );
  }
  if (invite !== null) {
    return (
      <div className="flex flex-col gap-2 pt-3 text-sm" data-testid="intake-invite-result">
        <p>
          Send this invite to the contributor in a private message. It works one time, until{" "}
          <time dateTime={invite.expires_at}>{formatTime(invite.expires_at)}</time>. The page does not show it again.
        </p>
        <textarea
          readOnly
          rows={4}
          value={invite.invite}
          aria-label="invite"
          data-testid="intake-invite-string"
          className={`${FIELD} break-all font-mono text-xs`}
          onFocus={(event) => event.target.select()}
        />
        <p className="text-xs text-muted">
          The contributor runs: <code>memory-router-intake join &lt;invite&gt;</code>
        </p>
        <div className="flex gap-2">
          <Button size="sm" icon={Copy} data-testid="intake-invite-copy" onClick={() => void copy()}>
            {copied ? "Copied" : "Copy"}
          </Button>
          <Button
            size="sm"
            data-testid="intake-invite-done"
            onClick={() => {
              setInvite(null);
              setOpen(false);
            }}
          >
            Done
          </Button>
        </div>
      </div>
    );
  }
  const ready = name.trim() !== "" && chosen.length > 0 && !busy;
  return (
    <form
      className="flex flex-col gap-3 pt-3 text-sm"
      data-testid="intake-invite-form"
      onSubmit={(event) => {
        event.preventDefault();
        if (ready) void create();
      }}
    >
      <label className="flex flex-col gap-1">
        <span>Display name</span>
        <input
          value={name}
          maxLength={100}
          autoComplete="off"
          disabled={busy}
          data-testid="intake-invite-name"
          className={FIELD}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <fieldset className="flex flex-wrap gap-3">
        <legend className="pb-1">Sources</legend>
        {sources.map((source) => (
          <label key={source} className="flex items-center gap-1.5">
            <input
              type="checkbox"
              disabled={busy}
              checked={chosen.includes(source)}
              data-testid={`intake-invite-source-${source}`}
              onChange={() => toggle(source)}
            />
            <span>{source}</span>
          </label>
        ))}
      </fieldset>
      <div className="flex gap-2">
        <Button type="submit" size="sm" tone="primary" disabled={!ready} data-testid="intake-invite-create">
          Create invite
        </Button>
        <Button size="sm" disabled={busy} data-testid="intake-invite-cancel" onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

// Renders nothing while it loads, and when the router has no contributor and no upload source.
export function ContributorsSection({ session, onStart, onError, onNotice, onChanged, onSources }: Props) {
  const [contributors, setContributors] = useState<IntakeContributor[] | null>(null);
  const [sources, setSources] = useState<readonly string[]>([]);
  const [busy, setBusy] = useState(false);
  // A new value loads the contributors again.
  const [version, setVersion] = useState(0);

  // Only the latest request applies its result.
  useEffect(() => {
    let current = true;
    listIntakeContributors(session).then(
      (result) => {
        if (!current) return;
        setContributors(result.items);
        setSources(result.upload_sources ?? []);
        onSources?.(result.upload_sources ?? []);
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
  }, [session, version, onError, onSources]);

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

  if (contributors === null || (contributors.length === 0 && sources.length === 0)) return null;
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
      {sources.length > 0 && (
        <InviteForm
          session={session}
          sources={sources}
          canReview={canReview}
          onStart={onStart}
          onError={onError}
          onChanged={onChanged}
        />
      )}
    </Section>
  );
}
