import { useCallback, useEffect, useState } from "react";
import { KeyRound, LockOpen, Plus, Trash2 } from "lucide-react";
import { ApiError, hasScope, sessionExpired, type AdminSession } from "../lib/api";
import {
  enrollKey,
  HardwareKeyError,
  isHardwareSession,
  listKeys,
  removeKey,
  type EnrolledKey,
} from "../lib/hardwareKey";
import { enableDecryption, type DecryptKeys } from "../lib/prfDecrypt";
import { formatTime } from "../lib/format";
import { Banner } from "./Banner";
import { Button, Chip, Section } from "./ui";

// The router refuses to go below this many enrolled keys.
const MIN_KEYS = 2;

interface Props {
  readonly session: AdminSession;
  readonly hardwareKeyMode: boolean;
  readonly onUnauthorized: () => void;
  // A key was enrolled or removed; the confirmation renewed a hardware-key session.
  readonly onChanged?: () => void;
  // Decrypt keys of the security keys; null when the router has none to offer.
  readonly decryptKeys?: DecryptKeys | null;
}

function describe(err: unknown, fallback: string): string {
  return err instanceof ApiError || err instanceof HardwareKeyError ? `${err.code}: ${err.message}` : fallback;
}

// Lists, enrolls, and removes console security keys. With the mode off the
// review token enrolls (bootstrap); with the mode on an enrolled key confirms.
export function SecurityKeysPanel({ session, hardwareKeyMode, onUnauthorized, onChanged, decryptKeys = null }: Props) {
  const [keys, setKeys] = useState<EnrolledKey[] | null>(null);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canChange = hasScope(session, "review");

  const fail = useCallback(
    (err: unknown, fallback: string) => {
      if (sessionExpired(session, err)) onUnauthorized();
      setError(describe(err, fallback));
    },
    [session, onUnauthorized],
  );

  const load = useCallback(async () => {
    try {
      setKeys(await listKeys(session));
    } catch (err) {
      fail(err, "could not list security keys");
    }
  }, [session, fail]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load]);

  const run = async (work: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setNotice(await work());
      onChanged?.();
      await load();
    } catch (err) {
      fail(err, "security key change failed");
    } finally {
      setBusy(false);
    }
  };

  const enroll = () =>
    run(async () => {
      const enrolled = await enrollKey(session, label.trim());
      setLabel("");
      return `enrolled ${enrolled.label}`;
    });

  const remove = (key: EnrolledKey) =>
    run(async () => {
      await removeKey(session, key.credential);
      return `removed ${key.label}`;
    });

  const enableDecrypt = (key: EnrolledKey) =>
    run(async () => {
      if (!isHardwareSession(session) || !decryptKeys) throw new HardwareKeyError("hardware_key_failed", "sign in with a security key");
      await enableDecryption(session, decryptKeys.rpId, key.credential, decryptKeys.algorithm);
      return `${key.label} decrypts the items quarantined from now on`;
    });

  const atMinimum = (keys?.length ?? 0) <= MIN_KEYS;
  const canDecrypt = decryptKeys?.available === true;

  return (
    <div data-testid="security-keys" className="flex flex-col gap-4">
      <p className="text-sm text-muted">
        {hardwareKeyMode
          ? "Hardware-key mode is on. An enrolled key confirms each enrollment and removal."
          : "Hardware-key mode is off. Enroll at least two keys with the review token, then turn the mode on."}{" "}
        The router keeps at least {MIN_KEYS} keys.
      </p>
      {canDecrypt && (
        <p data-testid="decrypt-keys-note" className="text-sm text-muted">
          A key decrypts only the items quarantined after you enable decryption for it. The router cannot
          encrypt older items again. Use the same key for each prompt.
        </p>
      )}
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <Section title="Enrolled keys" icon={KeyRound}>
        <ul className="-mx-4 -my-3 flex flex-col divide-y divide-line">
          {keys?.map((key) => (
            <li key={key.credential} data-testid={`key-${key.credential}`} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <span className="flex min-w-0 flex-1 basis-48 flex-col">
                <span className="font-medium">{key.label}</span>
                <span className="font-mono text-xs text-muted">{key.credential.slice(0, 12)}</span>
              </span>
              <span className="text-xs text-muted">{key.last_used_at ? `Used ${formatTime(key.last_used_at)}` : "Not used yet"}</span>
              {canDecrypt &&
                (decryptKeys.keys.some((entry) => entry.credential === key.credential && entry.algorithm === decryptKeys.algorithm) ? (
                  <span data-testid={`decrypts-${key.credential}`}>
                    <Chip tone="ok" icon={LockOpen}>Decrypts new items</Chip>
                  </span>
                ) : (
                  <Button
                    tone="secondary"
                    size="sm"
                    icon={LockOpen}
                    disabled={busy}
                    data-testid={`enable-decrypt-${key.credential}`}
                    onClick={() => {
                      enableDecrypt(key).catch(() => undefined);
                    }}
                  >
                    Enable decryption
                  </Button>
                ))}
              <Button
                tone="danger"
                size="sm"
                icon={Trash2}
                disabled={busy || !canChange || atMinimum}
                title={atMinimum ? `at least ${MIN_KEYS} keys stay enrolled` : ""}
                data-testid={`remove-key-${key.credential}`}
                onClick={() => {
                  remove(key).catch(() => undefined);
                }}
              >
                Remove
              </Button>
            </li>
          ))}
          {keys?.length === 0 && <li className="px-4 py-3 text-muted">No security key is enrolled.</li>}
        </ul>
      </Section>
      {canChange && (
        <Section title="Enroll a key" icon={Plus}>
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              if (label.trim()) enroll().catch(() => undefined);
            }}
          >
            <input
              value={label}
              maxLength={64}
              disabled={busy}
              onChange={(event) => setLabel(event.target.value)}
              aria-label="security key label"
              data-testid="key-label"
              placeholder="Label, for example yubikey-desk"
              className="min-w-0 flex-1 rounded-lg border border-line bg-page px-3 py-2 text-sm outline-none focus:border-brand"
            />
            <Button type="submit" tone="primary" icon={KeyRound} disabled={busy || !label.trim()} data-testid="enroll-key">
              {busy ? "Waiting for the security key..." : "Enroll key"}
            </Button>
          </form>
        </Section>
      )}
    </div>
  );
}
