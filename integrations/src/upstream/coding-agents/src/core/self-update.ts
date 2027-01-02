/** Verified self-update of the staged runtime. Policy: DEVIATIONS.md, "Automatic updates". */
import { spawn as realSpawn, type SpawnOptions } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isNewer, selfUpdatable, stagedVersion, stateFile } from "./auto-update";
import type { Config } from "./config";
import { log } from "./log";

const PACKAGE = "@mickey-kras/hindsight-memory-router-coding-agents";
const RELEASE_URL =
  "https://github.com/mickey-kras/hindsight-memory-router/releases/latest/download/release.json";
const TARBALL_BASE = `https://registry.npmjs.org/${PACKAGE}/-/hindsight-memory-router-coding-agents-`;

export const SELF_UPDATE_INTERVAL_MS = 10 * 60 * 1000;
const LOCK_STALE_MS = 10 * 60 * 1000;
const MANIFEST_TIMEOUT_MS = 15_000;
const TARBALL_TIMEOUT_MS = 120_000;
const INSTALL_TIMEOUT_MS = 300_000;
const MANIFEST_MAX_BYTES = 256 * 1024;
const TARBALL_MAX_BYTES = 64 * 1024 * 1024;

const STABLE_VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const ENV_ALLOWED =
  /^(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA|TMPDIR|TEMP|TMP|SystemRoot|ComSpec|PATHEXT|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR)$/i;

export type SelfUpdateResult = "busy" | "current" | "failed" | "not-due" | "updated";

export interface PackageRelease {
  version: string;
  sha256: string;
}

export interface SelfUpdateOptions {
  runtimeDir?: string;
  pkgRoot?: string;
  spawn?: typeof realSpawn;
  fetch?: typeof fetch;
  install?: (directory: string, file: string) => Promise<void>;
  now?: number;
}

const stagedRuntimeDir = (): string => join(homedir(), ".hindsight", "coding-agents");
const ownPackageRoot = (): string => join(dirname(fileURLToPath(import.meta.url)), "..");
const lockPath = (runtime: string): string => join(runtime, ".self-update.lock");

/** The session's PATH can start with the `node_modules/.bin` of an untrusted checkout. */
export function trustedDirectories(
  platform: NodeJS.Platform = process.platform,
  systemRoot = process.env.SystemRoot ?? String.raw`C:\Windows`
): string[] {
  const node = dirname(process.execPath);
  return platform === "win32"
    ? [node, join(systemRoot, "System32"), systemRoot]
    : [
        node,
        "/opt/homebrew/bin",
        "/home/linuxbrew/.linuxbrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
      ];
}

/** Credentials and the PATH of the session must not reach the update. */
export function updateEnvironment(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...Object.fromEntries(Object.entries(env).filter(([key]) => ENV_ALLOWED.test(key))),
    PATH: trustedDirectories().join(delimiter),
  };
}

export function trustedNpx(
  directories: string[] = trustedDirectories(),
  name = process.platform === "win32" ? "npx.cmd" : "npx"
): string {
  const npx = directories.map((directory) => join(directory, name)).find((path) => existsSync(path));
  if (!npx) throw new Error("npx not found");
  return npx;
}

function isDue(runtime: string, now: number): boolean {
  try {
    const { lastCheck } = JSON.parse(readFileSync(stateFile(runtime), "utf8")) as {
      lastCheck?: unknown;
    };
    if (typeof lastCheck !== "number") return true;
    return now < lastCheck || now - lastCheck >= SELF_UPDATE_INTERVAL_MS;
  } catch {
    return true;
  }
}

function isStagedRuntime(pkgRoot: string, runtime: string): boolean {
  try {
    return realpathSync(pkgRoot) === realpathSync(runtime);
  } catch {
    return false;
  }
}

/** Session-start side: starts the detached worker and returns at once. Never throws. */
export function maybeSelfUpdate(
  cfg: Pick<Config, "autoUpdate">,
  options: SelfUpdateOptions = {}
): boolean {
  try {
    if (!cfg.autoUpdate || process.env.HINDSIGHT_DISABLE_HOOKS) return false;
    const runtime = options.runtimeDir ?? stagedRuntimeDir();
    if (!isStagedRuntime(options.pkgRoot ?? ownPackageRoot(), runtime)) return false;
    if (!selfUpdatable(runtime) || !isDue(runtime, options.now ?? Date.now())) return false;
    const worker = join(runtime, "dist", "self-update-worker.js");
    if (!existsSync(worker)) return false;
    const child = (options.spawn ?? realSpawn)(process.execPath, [worker], {
      cwd: runtime,
      detached: true,
      env: updateEnvironment(process.env),
      stdio: "ignore",
      windowsHide: true,
    });
    child.on("error", (error) => log.warn("self-update", "worker did not start", { error }));
    child.unref();
    return true;
  } catch {
    return false;
  }
}

function claimLock(path: string, now: number): boolean {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(path, String(process.pid), { flag: "wx", mode: 0o600 });
      return true;
    } catch {
      try {
        if (now - statSync(path).mtimeMs < LOCK_STALE_MS) return false;
        rmSync(path, { force: true });
      } catch {
        return false;
      }
    }
  }
  return false;
}

async function download(
  url: string,
  limit: number,
  timeoutMs: number,
  fetchImpl: typeof fetch
): Promise<Buffer> {
  const response = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok || !response.body) throw new Error("download failed");
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > limit) throw new Error("download too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function packageRelease(manifest: unknown): PackageRelease {
  const packages = (manifest as { packages?: unknown } | null)?.packages;
  const matches = Array.isArray(packages)
    ? packages.filter((entry: { name?: unknown } | null) => entry?.name === PACKAGE)
    : [];
  const { version, sha256 } = (matches[0] ?? {}) as Partial<Record<string, unknown>>;
  if (
    matches.length !== 1 ||
    typeof version !== "string" ||
    !STABLE_VERSION.test(version) ||
    typeof sha256 !== "string" ||
    !SHA256.test(sha256)
  ) {
    throw new Error("invalid release manifest");
  }
  return { version, sha256 };
}

/** `file` is a plain name inside `directory`: Windows runs npx through a shell. */
export function runPackagedUpdate(
  directory: string,
  file: string,
  spawnImpl: typeof realSpawn = realSpawn,
  npx: string = trustedNpx()
): Promise<void> {
  const args = ["-y", `--package=./${file}`, "--", "hindsight-coding-agents", "update"];
  const options: SpawnOptions = {
    cwd: directory,
    env: {
      ...updateEnvironment(process.env),
      npm_config_audit: "false",
      npm_config_fund: "false",
      npm_config_ignore_scripts: "true",
      npm_config_update_notifier: "false",
    },
    stdio: "ignore",
    timeout: INSTALL_TIMEOUT_MS,
    windowsHide: true,
  };
  return new Promise((resolve, reject) => {
    const child =
      process.platform === "win32"
        ? spawnImpl([`"${npx}"`, ...args].join(" "), { ...options, shell: true })
        : spawnImpl(npx, args, options);
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve() : reject(new Error("update failed"))));
  });
}

async function installRelease(release: PackageRelease, options: SelfUpdateOptions): Promise<void> {
  const tarball = await download(
    `${TARBALL_BASE}${release.version}.tgz`,
    TARBALL_MAX_BYTES,
    TARBALL_TIMEOUT_MS,
    options.fetch ?? fetch
  );
  if (createHash("sha256").update(tarball).digest("hex") !== release.sha256) {
    throw new Error("checksum mismatch");
  }
  const directory = mkdtempSync(join(tmpdir(), "hindsight-update-"));
  try {
    const file = `coding-agents-${release.version}-${release.sha256.slice(0, 16)}.tgz`;
    writeFileSync(join(directory, file), tarball, { flag: "wx", mode: 0o600 });
    await (options.install ?? runPackagedUpdate)(directory, file);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

/** Worker side. Every failure leaves the installed runtime in place. */
export async function runSelfUpdate(options: SelfUpdateOptions = {}): Promise<SelfUpdateResult> {
  const runtime = options.runtimeDir ?? stagedRuntimeDir();
  const now = options.now ?? Date.now();
  const current = stagedVersion(runtime);
  if (!current || !selfUpdatable(runtime)) return "failed";
  const lock = lockPath(runtime);
  if (!claimLock(lock, now)) return "busy";
  try {
    if (!isDue(runtime, now)) return "not-due";
    writeFileSync(stateFile(runtime), JSON.stringify({ lastCheck: now }));
    const manifest = await download(
      RELEASE_URL,
      MANIFEST_MAX_BYTES,
      MANIFEST_TIMEOUT_MS,
      options.fetch ?? fetch
    );
    const release = packageRelease(JSON.parse(manifest.toString("utf8")));
    if (!isNewer(release.version, current)) return "current";
    await installRelease(release, options);
    if (stagedVersion(runtime) !== release.version) throw new Error("runtime not replaced");
    log.info("self-update", "runtime updated; new sessions use it");
    return "updated";
  } catch (error) {
    log.warn("self-update", "update failed; the installed runtime stays in use", { error });
    return "failed";
  } finally {
    rmSync(lock, { force: true });
  }
}
