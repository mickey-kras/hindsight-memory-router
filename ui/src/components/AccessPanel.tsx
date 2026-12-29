import { useCallback, useState, type ReactNode } from "react";
import { ArrowLeft, Bot, ChevronRight, KeyRound, PlugZap, ShieldOff, Users, type LucideIcon } from "lucide-react";
import { sessionExpired, type AdminSession } from "../lib/api";
import type { DecryptKeys } from "../lib/prfDecrypt";
import { describeError, type ErrorText } from "../lib/reviewText";
import { AgentsPanel } from "./AgentsPanel";
import { Banner } from "./Banner";
import { ConnectorsPanel } from "./ConnectorsPanel";
import { ExceptionsPanel } from "./ExceptionsPanel";
import { ContributorsSection } from "./IntakeContributors";
import { SecurityKeysPanel } from "./SecurityKeysPanel";
import { Button, CARD } from "./ui";

// The Access page: who and what can use the router. A short menu opens one part at a time.

interface Props {
  readonly session: AdminSession;
  readonly onUnauthorized: () => void;
  // An action was confirmed; the confirmation renewed a hardware-key session.
  readonly onChanged: () => void;
  // Null when the console has no key management, for example in a host session.
  readonly keys: {
    readonly hardwareKeyMode: boolean;
    readonly decryptKeys: DecryptKeys | null;
    readonly onKeysChanged: () => void;
  } | null;
}

type Part = "keys" | "agents" | "connectors" | "exceptions" | "contributors";

interface PartInfo {
  readonly part: Part;
  readonly title: string;
  readonly text: string;
  readonly icon: LucideIcon;
}

const PARTS: readonly PartInfo[] = [
  { part: "keys", title: "Security keys", text: "Keys that sign in, approve and decrypt", icon: KeyRound },
  { part: "agents", title: "Agents", text: "Apps that are allowed to use memory", icon: Bot },
  { part: "connectors", title: "Connected apps", text: "Apps that signed in through a browser", icon: PlugZap },
  { part: "exceptions", title: "Allowed exceptions", text: "Findings that you marked as safe for one writer", icon: ShieldOff },
  { part: "contributors", title: "Contributors", text: "People who can send documents", icon: Users },
];

type ContributorsProps = Pick<Props, "session" | "onUnauthorized" | "onChanged">;

function Contributors({ session, onUnauthorized, onChanged }: ContributorsProps) {
  const [error, setError] = useState<ErrorText | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const start = useCallback(() => {
    setError(null);
    setNotice(null);
  }, []);
  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describeError(err, fallback));
    },
    [session, onUnauthorized],
  );
  return (
    <>
      {error && <Banner kind="error" text={error.text} title={error.code} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <ContributorsSection session={session} onStart={start} onError={fail} onNotice={setNotice} onChanged={onChanged} />
    </>
  );
}

export function AccessPanel({ session, onUnauthorized, onChanged, keys }: Props) {
  const [open, setOpen] = useState<Part | null>(null);
  const common = { session, onUnauthorized, onChanged };
  const parts = keys === null ? PARTS.filter(({ part }) => part === "contributors") : PARTS;

  const content = (part: Part): ReactNode => {
    if (part === "contributors") return <Contributors {...common} />;
    if (keys === null) return null;
    if (part === "agents") return <AgentsPanel {...common} />;
    if (part === "connectors") return <ConnectorsPanel {...common} />;
    if (part === "exceptions") return <ExceptionsPanel {...common} />;
    return (
      <SecurityKeysPanel
        session={session}
        hardwareKeyMode={keys.hardwareKeyMode}
        onUnauthorized={onUnauthorized}
        onChanged={keys.onKeysChanged}
        decryptKeys={keys.decryptKeys}
      />
    );
  };

  if (open !== null) {
    return (
      <div data-testid={`access-${open}`} className="flex flex-col gap-4">
        <Button tone="ghost" size="sm" icon={ArrowLeft} data-testid="access-back" onClick={() => setOpen(null)} className="self-start">
          All access
        </Button>
        <div className="peer flex flex-col gap-4">{content(open)}</div>
        {/* A part that the router does not use renders nothing. */}
        <p className="hidden text-sm text-muted peer-empty:block">Nothing to show. This router may not use this part.</p>
      </div>
    );
  }
  return (
    <ul data-testid="access" className={`${CARD} divide-y divide-line overflow-hidden`}>
      {parts.map(({ part, title, text, icon: Icon }) => (
        <li key={part}>
          <button
            type="button"
            data-testid={`access-open-${part}`}
            onClick={() => setOpen(part)}
            className="flex w-full items-center gap-4 px-4 py-3.5 text-left transition hover:bg-raised"
          >
            <Icon aria-hidden="true" className="size-5 shrink-0 text-muted" />
            <span className="flex min-w-0 flex-1 flex-col">
              <span className="font-medium">{title}</span>
              <span className="text-sm text-muted">{text}</span>
            </span>
            <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted" />
          </button>
        </li>
      ))}
    </ul>
  );
}
