import type { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  maybeSelfUpdate,
  packageRelease,
  runPackagedUpdate,
  runSelfUpdate,
  SELF_UPDATE_INTERVAL_MS,
  trustedDirectories,
  trustedNpx,
  updateEnvironment,
} from "./self-update";

const NAME = "@mickey-kras/hindsight-memory-router-coding-agents";
const TARBALL = Buffer.from("package bytes");
const SHA = createHash("sha256").update(TARBALL).digest("hex");
const NOW = 2_000_000_000_000;
const dirs: string[] = [];

const temp = () => {
  const path = realpathSync(mkdtempSync(join(tmpdir(), "hs-self-update-")));
  dirs.push(path);
  return path;
};

beforeEach(() => {
  vi.stubEnv("HINDSIGHT_LOG_FILE", join(temp(), "plugin.log"));
  vi.stubEnv("HINDSIGHT_DISABLE_HOOKS", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
  for (const path of dirs.splice(0)) rmSync(path, { recursive: true, force: true });
});

function staged(version = "0.8.45", source = "/home/u/.npm/_npx/abc/node_modules/pkg") {
  const runtime = temp();
  mkdirSync(join(runtime, "dist"));
  writeFileSync(join(runtime, "dist/self-update-worker.js"), "");
  writeFileSync(join(runtime, "package.json"), JSON.stringify({ version }));
  writeFileSync(join(runtime, ".install-origin.json"), JSON.stringify({ source }));
  return runtime;
}

const manifest = (version = "0.8.46", sha256 = SHA) => ({
  packages: [
    { name: "other", version: "9.9.9", sha256: "0".repeat(64) },
    { name: NAME, version, sha256 },
  ],
});

const server = (release: unknown, tarball: Buffer = TARBALL) =>
  vi.fn<typeof fetch>(async (url) =>
    String(url).endsWith("release.json")
      ? Response.json(release)
      : new Response(new Uint8Array(tarball))
  );

const installs = (runtime: string, version = "0.8.46") =>
  vi.fn(async (directory: string, file: string) => {
    expect(readFileSync(join(directory, file))).toEqual(TARBALL);
    writeFileSync(join(runtime, "package.json"), JSON.stringify({ version }));
  });

describe("runSelfUpdate", () => {
  it("installs a newer release after its checksum matches", async () => {
    const runtime = staged();
    const fetch = server(manifest());
    const install = installs(runtime);
    expect(await runSelfUpdate({ runtimeDir: runtime, fetch, install, now: NOW })).toBe("updated");
    expect(fetch.mock.calls.map(([url]) => String(url))).toEqual([
      "https://github.com/mickey-kras/hindsight-memory-router/releases/latest/download/release.json",
      `https://registry.npmjs.org/${NAME}/-/hindsight-memory-router-coding-agents-0.8.46.tgz`,
    ]);
    expect(existsSync(install.mock.calls[0][0])).toBe(false);
    expect(readdirSync(runtime)).not.toContain(".self-update.lock");
  });

  it.each([
    ["a package with other bytes", server(manifest(), Buffer.from("tampered"))],
    ["an invalid manifest", server({ packages: [] })],
    ["a failed download", vi.fn<typeof fetch>(async () => new Response("", { status: 503 }))],
    ["a network failure", vi.fn<typeof fetch>(async () => Promise.reject(new Error("offline")))],
  ])("keeps the installed runtime after %s", async (_name, fetch) => {
    const runtime = staged();
    const install = installs(runtime);
    expect(await runSelfUpdate({ runtimeDir: runtime, fetch, install, now: NOW })).toBe("failed");
    expect(install).not.toHaveBeenCalled();
    expect(readdirSync(runtime)).not.toContain(".self-update.lock");
  });

  it("stops a download that is larger than the limit", async () => {
    const runtime = staged();
    const fetch = vi.fn<typeof globalThis.fetch>(
      async () => new Response(new Uint8Array(256 * 1024 + 1))
    );
    expect(await runSelfUpdate({ runtimeDir: runtime, fetch, now: NOW })).toBe("failed");
  });

  it("reports a failure when the installer did not replace the runtime", async () => {
    const runtime = staged();
    const install = vi.fn(async () => undefined);
    const fetch = server(manifest());
    expect(await runSelfUpdate({ runtimeDir: runtime, fetch, install, now: NOW })).toBe("failed");
  });

  it.each(["0.8.45", "0.8.44"])("does not download version %s over 0.8.45", async (version) => {
    const fetch = server(manifest(version));
    expect(await runSelfUpdate({ runtimeDir: staged(), fetch, now: NOW })).toBe("current");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("checks again only after the interval", async () => {
    const runtimeDir = staged();
    const fetch = server(manifest("0.8.45"));
    const run = (now: number) => runSelfUpdate({ runtimeDir, fetch, now });
    expect(await run(NOW)).toBe("current");
    expect(await run(NOW + SELF_UPDATE_INTERVAL_MS - 1)).toBe("not-due");
    expect(await run(NOW + SELF_UPDATE_INTERVAL_MS)).toBe("current");
    expect(await run(NOW - 1)).toBe("current");
  });

  it("lets one of several workers update and recovers an abandoned lock", async () => {
    const runtimeDir = staged();
    const fetch = server(manifest("0.8.45"));
    const results = await Promise.all(
      [1, 2, 3].map(() => runSelfUpdate({ runtimeDir, fetch, now: Date.now() }))
    );
    expect(results.sort((a, b) => a.localeCompare(b))).toEqual(["busy", "busy", "current"]);
    const lock = join(runtimeDir, ".self-update.lock");
    writeFileSync(lock, "1");
    utimesSync(lock, 1, 1);
    const later = Date.now() + SELF_UPDATE_INTERVAL_MS;
    expect(await runSelfUpdate({ runtimeDir, fetch, now: later })).toBe("current");
  });

  it("does not replace a runtime that npx did not install", async () => {
    const fetch = server(manifest());
    const runtimeDir = staged("0.8.45", "/src/checkout");
    expect(await runSelfUpdate({ runtimeDir, fetch, now: NOW })).toBe("failed");
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("packageRelease", () => {
  it.each([
    null,
    {},
    { packages: [manifest().packages[1], manifest().packages[1]] },
    manifest("0.8.46-rc.1"),
    manifest("1.2.3 && calc"),
    manifest("../../0.0.1"),
    manifest("0.8.46", "abc"),
  ])("rejects an unusable manifest %#", (value) => {
    expect(() => packageRelease(value)).toThrow("invalid release manifest");
  });
});

function spawnStub(code: number | null = 0) {
  const child = {
    on: vi.fn((event: string, listener: (value: unknown) => void) => {
      if (event === "close") queueMicrotask(() => listener(code));
      return child;
    }),
    unref: vi.fn(),
  };
  return vi.fn((..._args: unknown[]) => child);
}
const asSpawn = (stub: ReturnType<typeof spawnStub>) => stub as unknown as typeof spawn;

describe("maybeSelfUpdate", () => {
  const start = (runtime: string, stub = spawnStub(), autoUpdate = true, pkgRoot = runtime) => ({
    started: maybeSelfUpdate(
      { autoUpdate },
      { runtimeDir: runtime, pkgRoot, spawn: asSpawn(stub), now: NOW }
    ),
    stub,
  });

  it("starts a detached worker without the credentials of the session", () => {
    vi.stubEnv("MEMORY_ROUTER_CLAUDE_TOKEN", "value");
    const runtime = staged();
    const { started, stub } = start(runtime);
    expect(started).toBe(true);
    const [bin, args, options] = stub.mock.calls[0] as [string, string[], Record<string, unknown>];
    expect(bin).toBe(process.execPath);
    expect(args).toEqual([join(runtime, "dist/self-update-worker.js")]);
    expect(options).toMatchObject({ detached: true, stdio: "ignore", cwd: runtime });
    expect(options.env).not.toHaveProperty("MEMORY_ROUTER_CLAUDE_TOKEN");
    expect(options.env).toHaveProperty("PATH", trustedDirectories().join(delimiter));
  });

  it("does nothing when it is off, not due, not staged or not installed by npx", () => {
    expect(start(staged(), spawnStub(), false).started).toBe(false);
    expect(start(staged(), spawnStub(), true, temp()).started).toBe(false);
    expect(start(staged("0.8.45", "/usr/lib/node_modules/pkg")).started).toBe(false);
    const checked = staged();
    writeFileSync(join(checked, ".update-check.json"), JSON.stringify({ lastCheck: NOW - 1 }));
    expect(start(checked).started).toBe(false);
    const incomplete = staged();
    rmSync(join(incomplete, "dist/self-update-worker.js"));
    expect(start(incomplete).started).toBe(false);
    vi.stubEnv("HINDSIGHT_DISABLE_HOOKS", "1");
    expect(start(staged()).started).toBe(false);
  });

  it("never throws into the session start", () => {
    const broken = vi.fn(() => {
      throw new Error("spawn failed");
    });
    expect(start(staged(), broken as unknown as ReturnType<typeof spawnStub>).started).toBe(false);
  });
});

describe("runPackagedUpdate", () => {
  it("runs the packaged update with install scripts off", async () => {
    vi.stubEnv("NPM_TOKEN", "value");
    const stub = spawnStub();
    await runPackagedUpdate("/private/dir", "a.tgz", asSpawn(stub), "/trusted/npx");
    const options = stub.mock.calls[0].at(-1) as { cwd: string; env: NodeJS.ProcessEnv };
    expect([stub.mock.calls[0]].flat(2).join(" ")).toContain(
      "/trusted/npx -y --package=./a.tgz -- hindsight-coding-agents update"
    );
    expect(options.cwd).toBe("/private/dir");
    expect(options.env.npm_config_ignore_scripts).toBe("true");
    expect(options.env).not.toHaveProperty("NPM_TOKEN");
  });

  it("uses a shell on Windows, where npx is a command file", async () => {
    const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
    Object.defineProperty(process, "platform", { value: "win32" });
    try {
      const stub = spawnStub();
      const npx = "C:\\Program Files\\nodejs\\npx.cmd";
      await runPackagedUpdate("C:\\dir with space", "a.tgz", asSpawn(stub), npx);
      expect(stub.mock.calls[0][0]).toBe(
        `"${npx}" -y --package=./a.tgz -- hindsight-coding-agents update`
      );
      expect(stub.mock.calls[0]).toHaveLength(2);
      expect(stub.mock.calls[0][1]).toMatchObject({ shell: true, cwd: "C:\\dir with space" });
    } finally {
      Object.defineProperty(process, "platform", platform);
    }
  });

  it("fails when the packaged update fails", async () => {
    await expect(runPackagedUpdate("/d", "a.tgz", asSpawn(spawnStub(1)), "/trusted/npx")).rejects.toThrow();
  });
});

it("keeps only system, proxy and certificate variables", () => {
  expect(
    updateEnvironment({ Path: "q", https_proxy: "x", NODE_OPTIONS: "--require=x", SECRET: "s" })
  ).toEqual({ PATH: trustedDirectories().join(delimiter), https_proxy: "x" });
});

describe("executable lookup", () => {
  it("does not use the PATH of the session", async () => {
    const bin = join(temp(), "node_modules", ".bin");
    mkdirSync(bin, { recursive: true });
    for (const name of ["npx", "npx.cmd"]) writeFileSync(join(bin, name), "", { mode: 0o755 });
    vi.stubEnv("PATH", [bin, process.env.PATH].join(delimiter));
    expect(trustedDirectories()).not.toContain(bin);
    expect(updateEnvironment(process.env).PATH).not.toContain(bin);
    const npx = join(temp(), "npx");
    writeFileSync(npx, "");
    expect(trustedNpx([bin.replace(".bin", "missing"), join(npx, "..")], "npx")).toBe(npx);
  });

  it("stops when no trusted directory has npx", () => {
    expect(() => trustedNpx([temp()])).toThrow("npx not found");
  });

  it("uses the system directories of Windows", () => {
    const directories = trustedDirectories("win32", "W");
    expect(directories.slice(1)).toEqual([join("W", "System32"), "W"]);
  });
});
