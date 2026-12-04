import { useCallback, useEffect, useState } from "react";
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
      await enableDecryption(session, decryptKeys.rpId, key.credential);
      return `${key.label} decrypts the items quarantined from now on`;
    });

  const atMinimum = (keys?.length ?? 0) <= MIN_KEYS;
  const canDecrypt = decryptKeys?.available === true;

  return (
    <section data-testid="security-keys" className="flex flex-col gap-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
      <h2 className="text-sm font-semibold text-zinc-200">Security keys</h2>
      <p className="text-xs text-zinc-400">
        {hardwareKeyMode
          ? "Hardware-key mode is on. An enrolled key confirms each enrollment and removal."
          : "Hardware-key mode is off. Enroll at least two keys with the review token, then turn the mode on."}{" "}
        The router keeps at least {MIN_KEYS} keys.
      </p>
      {canDecrypt && (
        <p data-testid="decrypt-keys-note" className="text-xs text-zinc-400">
          A key decrypts only the items quarantined after you enable decryption for it. The router cannot
          encrypt older items again. Use the same key for each prompt.
        </p>
      )}
      {error && <Banner kind="error" text={error} onDismiss={() => setError(null)} />}
      {notice && <Banner kind="ok" text={notice} onDismiss={() => setNotice(null)} />}
      <ul className="flex flex-col gap-2 text-sm">
        {keys?.map((key) => (
          <li
            key={key.credential}
            data-testid={`key-${key.credential}`}
            className="flex flex-wrap items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2"
          >
            <span className="font-medium text-zinc-200">{key.label}</span>
            <span className="font-mono text-[11px] text-zinc-500">{key.credential.slice(0, 12)}</span>
            <span className="text-xs text-zinc-500">
              {key.last_used_at ? `used ${formatTime(key.last_used_at)}` : "not used yet"}
            </span>
            {canDecrypt &&
              (decryptKeys.keys.some((entry) => entry.credential === key.credential) ? (
                <span data-testid={`decrypts-${key.credential}`} className="text-xs text-emerald-400">
                  decrypts new items
                </span>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  data-testid={`enable-decrypt-${key.credential}`}
                  onClick={() => {
                    enableDecrypt(key).catch(() => undefined);
                  }}
                  className="rounded-lg border border-sky-700 px-2 py-1 text-xs text-sky-300 hover:bg-zinc-800 disabled:opacity-40"
                >
                  Enable decryption
                </button>
              ))}
            <button
              type="button"
              disabled={busy || !canChange || atMinimum}
              title={atMinimum ? `at least ${MIN_KEYS} keys stay enrolled` : ""}
              data-testid={`remove-key-${key.credential}`}
              onClick={() => {
                remove(key).catch(() => undefined);
              }}
              className="ml-auto rounded-lg border border-zinc-700 px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-800 disabled:opacity-40"
            >
              Remove
            </button>
          </li>
        ))}
        {keys?.length === 0 && <li className="text-xs text-zinc-500">No security key is enrolled.</li>}
      </ul>
      {canChange && (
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
            placeholder="label, for example yubikey-desk"
            className="min-w-0 flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm outline-none focus:border-sky-500"
          />
          <button
            type="submit"
            disabled={busy || !label.trim()}
            data-testid="enroll-key"
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {busy ? "waiting for the security key..." : "Enroll key"}
          </button>
        </form>
      )}
    </section>
  );
}
