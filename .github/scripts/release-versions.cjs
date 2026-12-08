// Version assignment for release candidates. Preparation gives the router image and the UI
// package the versions their inputs need; the follow-up PR moves main past them.
const { readFileSync, existsSync } = require("node:fs");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");

const releaseTag = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function requireValue(condition, message) {
  if (!condition) throw new (require("./release.cjs").ReleaseError)(message);
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function json(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

// Every input the Dockerfile copies. A router version keeps these bytes; changing any of
// them needs a new pyproject.toml version because image builds are not reproducible.
const routerInputs = [
  "Dockerfile", ".dockerignore", "build-requirements.txt", "requirements.txt", "pyproject.toml", "LICENSE",
  "THIRD_PARTY_NOTICES.md", "licenses", "memory_router", "writer_registry.example.json",
];

function routerVersion(pyproject) {
  const project = /^\[project\]\n(?:(?!\[)[^\n]*\n)*?version = "([^"]+)"$/m.exec(pyproject);
  requireValue(project && releaseTag.test(`v${project[1]}`), "Set a plain X.Y.Z [project] version in pyproject.toml");
  return project[1];
}

// pyproject.toml with its [project] version replaced.
function withRouterVersion(pyproject, version) {
  routerVersion(pyproject);
  requireValue(releaseTag.test(`v${version}`), "Invalid router version");
  return pyproject.replace(/^(\[project\]\n(?:(?!\[)[^\n]*\n)*?version = ")[^"]+(")$/m, `$1${version}$2`);
}


// Fingerprint of committed release inputs. `overrides` replaces file contents, so preparation can
// fingerprint the version it assigns before the candidate exists; `extra` adds non-file inputs.
function treeSource(inputs, overrides = {}, extra = "") {
  let tree = execFileSync("git", ["ls-tree", "-r", "--full-tree", "HEAD", "--", ...inputs], { encoding: "utf8" });
  requireValue(inputs.every((path) => tree.includes(`\t${path}`)), `Release inputs are missing: ${inputs.join(", ")}`);
  for (const [path, content] of Object.entries(overrides)) {
    const blob = execFileSync("git", ["hash-object", "--stdin"], { input: content, encoding: "utf8" }).trim();
    tree = tree.split("\n").map((line) => (line.endsWith(`\t${path}`) ? line.replace(/^(100644 blob )[0-9a-f]+/, `$1${blob}`) : line)).join("\n");
    requireValue(tree.includes(` ${blob}\t${path}\n`), `Cannot fingerprint ${path}`);
  }
  return `sha256:${createHash("sha256").update(tree + extra).digest("hex")}`;
}

function routerSource(pyproject) {
  return treeSource(routerInputs, pyproject === undefined ? {} : { "pyproject.toml": pyproject });
}

// Published versions of an npm package, keyed by version, from the abbreviated packument.
async function npmVersions(name, fetchImpl = fetch) {
  const response = await fetchImpl(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    signal: AbortSignal.timeout(30_000),
    redirect: "error",
    headers: { accept: "application/vnd.npm.install-v1+json" },
  });
  if (response.status === 404) return {};
  requireValue(response.ok, `npm metadata request failed for ${name}: HTTP ${response.status}`);
  const { versions } = await response.json();
  requireValue(versions && typeof versions === "object", `Invalid npm metadata for ${name}`);
  return versions;
}


function uiVersionFiles(version) {
  requireValue(releaseTag.test(`v${version}`), "Invalid UI package version");
  const pkg = readJson("ui/package.json");
  const lock = readJson("ui/package-lock.json");
  requireValue(lock.version === pkg.version && lock.packages?.[""]?.version === pkg.version, "ui/package-lock.json is out of sync with ui/package.json");
  pkg.version = version;
  lock.version = version;
  lock.packages[""].version = version;
  return [
    { path: "ui/package.json", mode: "100644", type: "blob", content: json(pkg) },
    { path: "ui/package-lock.json", mode: "100644", type: "blob", content: json(lock) },
  ];
}

// The UI package bytes come from ui/ and the Node and npm releases publish.yml packs it with.
function uiSource(version) {
  const toolchain = [...readFileSync(".github/workflows/publish.yml", "utf8").matchAll(/node-version: \S+|npm@\d+\.\d+\.\d+/g)];
  requireValue(toolchain.some(([pin]) => pin.startsWith("node-version")), "Cannot find the UI package toolchain in publish.yml");
  const files = Object.fromEntries(uiVersionFiles(version).map((file) => [file.path, file.content]));
  return treeSource(["ui"], files, toolchain.map(([pin]) => pin).join("\n"));
}

// The UI package version is assigned like the router's. A release whose UI inputs match (apart
// from the version) is reused under its version; otherwise the committed version is kept while
// npm has neither it nor anything newer, else the next free patch is used.
function uiArtifact(manifests, published) {
  const current = readJson("ui/package.json").version;
  requireValue(releaseTag.test(`v${current}`), "Invalid UI package version");
  for (const ui of manifests.map((manifest) => manifest?.ui).filter(Boolean)) {
    requireValue(releaseTag.test(`v${ui.version}`), "Invalid released UI package version");
    if (uiSource(ui.version) === ui.source) return { version: ui.version, source: ui.source };
  }
  const semver = require("semver");
  const highest = Object.keys(published).filter((version) => semver.valid(version) && !semver.prerelease(version))
    .reduce((max, version) => (semver.gt(version, max) ? version : max), "0.0.0");
  const version = semver.gt(current, highest) ? current : nextPatch(highest);
  return { version, source: uiSource(version) };
}

const registries = [
  { token: "https://ghcr.io/token?scope=repository:mickey-kras/hindsight-memory-router:pull",
    manifests: "https://ghcr.io/v2/mickey-kras/hindsight-memory-router/manifests/" },
  { token: "https://auth.docker.io/token?service=registry.docker.io&scope=repository:mickeykrasilnikov/hindsight-memory-router:pull",
    manifests: "https://registry-1.docker.io/v2/mickeykrasilnikov/hindsight-memory-router/manifests/" },
];

// Whether either registry holds a router version tag. A failed or cancelled candidate whose
// cleanup did not run can leave such a tag without a release; its version is not free.
async function registryTagged(version, fetchImpl = fetch) {
  requireValue(releaseTag.test(`v${version}`), "Invalid router version");
  for (const registry of registries) {
    const auth = await fetchImpl(registry.token, { signal: AbortSignal.timeout(30_000), redirect: "error" });
    requireValue(auth.ok, `Registry token request failed: HTTP ${auth.status}`);
    const { token } = await auth.json();
    requireValue(typeof token === "string" && token.length > 0, "Registry token is missing");
    const response = await fetchImpl(`${registry.manifests}${version}`, {
      method: "HEAD",
      signal: AbortSignal.timeout(30_000),
      redirect: "error",
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, " +
          "application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json",
      },
    });
    if (response.status === 200) return true;
    requireValue(response.status === 404, `Registry manifest request failed: HTTP ${response.status}`);
  }
  return false;
}

// npm versions are immutable: an integrations package version that npm holds with other bytes
// (for example after a cancelled candidate) must change through a main PR before release.
async function checkNpmPackages(packages, versions) {
  for (const pkg of packages) {
    const existing = (await versions(pkg.name))[pkg.version];
    const integrity = `sha512-${createHash("sha512").update(readFileSync(pkg.path)).digest("base64")}`;
    requireValue(!existing || existing.dist?.integrity === integrity,
      `npm already has ${pkg.name}@${pkg.version} with other bytes; bump that package version`);
  }
}

function nextPatch(version) {
  requireValue(releaseTag.test(`v${version}`), "Invalid released version");
  const [major, minor, patch] = version.split(".").map(Number);
  return `${major}.${minor}.${patch + 1}`;
}

// Pairs of changed lines between two versions of a file that differ only in place.
function changedLines(before, after) {
  const [from, to] = [before.split("\n"), after.split("\n")];
  requireValue(from.length === to.length, "Version sync must replace lines in place");
  return from.flatMap((line, index) => (line === to[index] ? [] : [[line, to[index]]]));
}

// The files the follow-up PR moves on main: release-version.json past the published version, and
// the router and UI versions the release assigned beyond main's. `read` reads main; the checkout is the candidate.
async function versionSync({ read, version, next }) {
  const semver = require("semver");
  const changes = [];
  const change = async (path, update) => {
    const before = await read(path);
    const content = update(before);
    changes.push({ path, content, lines: changedLines(before, content) });
  };
  const current = JSON.parse(await read("release-version.json")).version;
  requireValue(releaseTag.test(`v${current}`), "Invalid release-version.json on main");
  if (!semver.gt(current, version)) await change("release-version.json", () => json({ version: next }));
  const router = routerVersion(readFileSync("pyproject.toml", "utf8"));
  if (semver.gt(router, routerVersion(await read("pyproject.toml")))) {
    await change("pyproject.toml", (before) => withRouterVersion(before, router));
  }
  if (existsSync("ui/package.json")) {
    const ui = readJson("ui/package.json").version;
    if (semver.gt(ui, JSON.parse(await read("ui/package.json")).version)) {
      await change("ui/package.json", (before) => json({ ...JSON.parse(before), version: ui }));
      await change("ui/package-lock.json", (before) => {
        const lock = JSON.parse(before);
        lock.version = ui;
        lock.packages[""].version = ui;
        return json(lock);
      });
    }
  }
  return changes;
}

module.exports = {
  routerVersion,
  withRouterVersion,
  routerSource,
  uiSource,
  uiArtifact,
  uiVersionFiles,
  npmVersions,
  registryTagged,
  checkNpmPackages,
  nextPatch,
  versionSync,
};
