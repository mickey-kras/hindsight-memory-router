const { readFileSync, existsSync, copyFileSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");

class ReleaseError extends Error {}

const upstream = { owner: "vectorize-io", repo: "hindsight" };
const coreTag = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const releaseTag = coreTag;
const commitSha = /^[a-f0-9]{40}$/;
const imageDigest = /^sha256:[a-f0-9]{64}$/;

function requireValue(condition, message) {
  if (!condition) throw new ReleaseError(message);
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function json(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function checksum(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

async function optional(request) {
  try {
    return (await request()).data;
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

function validatePin(pin) {
  requireValue(pin && coreTag.test(`v${pin.version}`), "Invalid Hindsight version");
  requireValue(commitSha.test(pin.sha), "Invalid Hindsight commit");
  const prefix = `ghcr.io/vectorize-io/hindsight:${pin.version}@`;
  requireValue(
    typeof pin.image === "string" && pin.image.startsWith(prefix) && imageDigest.test(pin.image.slice(prefix.length)),
    "Hindsight image must match its version and digest",
  );
  return pin;
}

async function retry(request, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))) {
  for (let attempt = 0; ; attempt++) {
    try { return await request(); }
    catch (error) {
      if (attempt === 2 || (error.status && error.status < 500 && error.status !== 429)) throw error;
      await sleep(1000 * 2 ** attempt);
    }
  }
}

async function latestHindsight(
  github,
  inspect = (image) =>
    JSON.parse(
      execFileSync("docker", ["buildx", "imagetools", "inspect", image, "--format", "{{json .Manifest.Digest}}"], {
        encoding: "utf8",
      }),
    ),
) {
  const { data: release } = await retry(() => github.rest.repos.getLatestRelease(upstream));
  requireValue(
    !release.draft && !release.prerelease && coreTag.test(release.tag_name),
    "Latest upstream release is not a stable Hindsight server release",
  );
  let { data: ref } = await github.rest.git.getRef({ ...upstream, ref: `tags/${release.tag_name}` });
  for (let depth = 0; ref.object.type === "tag" && depth < 5; depth++) {
    ({ data: ref } = await github.rest.git.getTag({ ...upstream, tag_sha: ref.object.sha }));
  }
  requireValue(ref.object.type === "commit", "Hindsight tag does not resolve to a commit");
  const version = release.tag_name.slice(1);
  const image = `ghcr.io/vectorize-io/hindsight:${version}`;
  return validatePin({ version, sha: ref.object.sha, image: `${image}@${await retry(() => inspect(image))}` });
}

async function resolve({ github, context, core, inspect, target }) {
  const config = readJson("compat/hindsight.json");
  const ref = target ? releaseTarget(context, target).ref : context.ref;
  const branch = context.payload.pull_request?.base.ref || ref.replace("refs/heads/", "");
  let pin;
  if (branch.startsWith("release/")) {
    requireValue(config.channel === "release", "Release branch must use frozen Hindsight inputs");
    pin = validatePin(config);
  } else {
    requireValue(config.channel === "latest", "Main must track the latest stable Hindsight release");
    pin = await latestHindsight(github, inspect);
  }
  for (const key of ["version", "sha", "image"]) core.setOutput(key, pin[key]);
  return pin;
}

function checkRule(rule, target, include, types, appId) {
  requireValue(rule.enforcement === "active" && rule.target === target, `${rule.name}: wrong target or disabled`);
  requireValue(
    isDeepStrictEqual(rule.conditions?.ref_name, { exclude: [], include: [include] }),
    `${rule.name}: unexpected ref targets`,
  );
  const bypass = appId ? [{ actor_id: appId, actor_type: "Integration", bypass_mode: "always" }] : [];
  if (Object.hasOwn(rule, "bypass_actors")) {
    requireValue(isDeepStrictEqual(rule.bypass_actors, bypass), `${rule.name}: unexpected bypass actors`);
  } else {
    let review;
    try { review = JSON.parse(process.env.RELEASE_SETTINGS_REVIEW || "null"); }
    catch { throw new ReleaseError("Invalid RELEASE_SETTINGS_REVIEW"); }
    const reviewedAt = review?.rulesets?.[rule.id];
    requireValue(
      review?.app_id === Number(process.env.RELEASE_APP_ID) && review.immutable_releases === true &&
        typeof rule.updated_at === "string" && typeof reviewedAt === "string" &&
        Date.parse(reviewedAt) === Date.parse(rule.updated_at),
      `${rule.name}: bypass actors are redacted; record the current owner-reviewed settings in RELEASE_SETTINGS_REVIEW`,
    );
  }
  const actual = new Set(rule.rules.map((item) => item.type));
  requireValue(
    types.every((type) => actual.has(type)),
    `${rule.name}: missing protection`,
  );
  if (appId) requireValue(actual.size === 1, `${rule.name}: creation bypass must not bypass other protections`);
}

async function checkRules(github, repository, appId) {
  requireValue(Number.isSafeInteger(appId) && appId > 0, "Set RELEASE_APP_ID to the dedicated App ID");
  const rules = await github.paginate(github.rest.repos.getRepoRulesets, { ...repository, per_page: 100 });
  const naming = rules.find((rule) => rule.name === "Enforce work branch names");
  requireValue(naming, "Work branch naming protection is missing");
  const { data: names } = await github.rest.repos.getRepoRuleset({ ...repository, ruleset_id: naming.id });
  requireValue(
    names.enforcement === "active" && names.conditions?.ref_name?.exclude?.includes("refs/heads/release/*"),
    "Exclude release/* from work branch creation restrictions; protect it with the dedicated release rulesets",
  );
  const specifications = [
    ["Release branch creation", "branch", "refs/heads/release/*", ["creation"], appId],
    [
      "Protect release branches",
      "branch",
      "refs/heads/release/*",
      ["non_fast_forward", "pull_request", "required_status_checks"],
      null,
    ],
    ["Release branch deletion", "branch", "refs/heads/release/*", ["deletion"], appId],
    ["Release tag creation", "tag", "refs/tags/v*", ["creation"], appId],
    ["Protect release tags", "tag", "refs/tags/v*", ["update", "deletion", "non_fast_forward"], null],
  ];
  for (const [name, target, include, types, bypass] of specifications) {
    const found = rules.find((rule) => rule.name === name);
    requireValue(found, `Configure the ${name} ruleset before releasing`);
    const { data } = await github.rest.repos.getRepoRuleset({ ...repository, ruleset_id: found.id });
    checkRule(data, target, include, types, bypass);
    if (name === "Protect release branches") {
      const template = readJson(".github/rulesets/protect-release-branches.json");
      requireValue(
        template.rules.every((expected) => data.rules.some((actual) => isDeepStrictEqual(actual, expected))),
        "Release branch protections must retain the reviewed checks, reviews, and scanning rules",
      );
    }
    if (target === "branch" && !bypass) {
      const pr = data.rules.find((rule) => rule.type === "pull_request").parameters;
      requireValue(
        pr.required_review_thread_resolution && JSON.stringify(pr.allowed_merge_methods) === '["squash"]',
        "Release branches require resolved reviews and squash merges",
      );
      const checks = data.rules.find((rule) => rule.type === "required_status_checks").parameters;
      const required = ["quality / checks", "aislop / aislop status", "codeql / analyze"];
      required.push(repository.repo === "hindsight-memory-router" ? "guard / guard" : "guard");
      if (repository.repo === "hindsight-memory-router") required.push("quality / container");
      else required.push("branch-policy / branch name");
      requireValue(
        checks.strict_required_status_checks_policy &&
          checks.do_not_enforce_on_create &&
          required.every((name) =>
            checks.required_status_checks.some((check) => check.context === name && check.integration_id === 15368),
          ),
        "Release branches must require the existing GitHub Actions gates and allow initial creation",
      );
    }
  }
}

function releaseVersion(tags, branches) {
  const version = readJson("release-version.json").version;
  requireValue(releaseTag.test(`v${version}`), "Set a plain X.Y.Z in release-version.json");
  requireValue(
    !tags.some((tag) => tag.name === `v${version}`) && !branches.some((branch) => branch.name === `release/${version}`),
    "Version already reserved; resume that release or bump release-version.json through a main PR",
  );
  return version;
}

function integrationUpstreams() {
  const fields = Object.fromEntries(readFileSync("integrations/UPSTREAM_VERSION", "utf8").trim().split("\n").map((line) => line.split("=")));
  const coding = readJson("integrations/integrations/coding-agents/UPSTREAM.json");
  const pins = {
    openclaw: { version: fields.upstream_version, sha: fields.upstream_commit, path: fields.upstream_path },
    coding_agents: { version: coding.version, sha: coding.commit, path: coding.path },
  };
  for (const pin of Object.values(pins)) {
    requireValue(coreTag.test(`v${pin.version}`) && commitSha.test(pin.sha), "Invalid integration upstream provenance");
  }
  requireValue(fields.upstream_repo === "vectorize-io/hindsight" && coding.source === "https://github.com/vectorize-io/hindsight", "Unexpected integration upstream repository");
  return pins;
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

// Fingerprint of the image inputs. A given pyproject.toml replaces the committed one, so
// preparation can fingerprint the version it assigns before the candidate exists.
function routerSource(listTree = () => execFileSync("git", ["ls-tree", "-r", "--full-tree", "HEAD", "--", ...routerInputs], { encoding: "utf8" }), pyproject) {
  let tree = listTree();
  requireValue(routerInputs.every((path) => tree.includes(`\t${path}`)), "Router image inputs are missing");
  if (pyproject !== undefined) {
    const blob = execFileSync("git", ["hash-object", "--stdin"], { input: pyproject, encoding: "utf8" }).trim();
    tree = tree.replace(/^(100644 blob )[0-9a-f]+(\tpyproject\.toml)$/m, `$1${blob}$2`);
    requireValue(tree.includes(` ${blob}\tpyproject.toml\n`), "Cannot fingerprint pyproject.toml");
  }
  return `sha256:${createHash("sha256").update(tree).digest("hex")}`;
}

function digestLines(bytes) {
  return Object.fromEntries(bytes.toString("utf8").trim().split("\n").map((line) => line.split("=")));
}

async function reusedImages(github, repository, release) {
  requireValue(release.immutable, `${release.tag_name} is not immutable`);
  const assets = await github.paginate(github.rest.repos.listReleaseAssets, { ...repository, release_id: release.id, per_page: 100 });
  const asset = assets.find((item) => item.name === "image-digests.txt");
  requireValue(asset && imageDigest.test(asset.digest), `${release.tag_name} image digest asset is missing or unverifiable`);
  const { data } = await github.rest.repos.getReleaseAsset({ ...repository, asset_id: asset.id, headers: { accept: "application/octet-stream" } });
  const bytes = Buffer.from(data);
  requireValue(`sha256:${createHash("sha256").update(bytes).digest("hex")}` === asset.digest, `${release.tag_name} image digest asset checksum differs`);
  const images = digestLines(bytes);
  const reuse = { release: release.tag_name, image: images.ghcr, dockerhub_image: images.dockerhub };
  validateRouter(reuse);
  return reuse;
}

// The router version is assigned, never hand-maintained. An earlier release whose image inputs
// match (apart from the version line) is reused under its version. Otherwise the committed
// version is kept while no release shipped it or anything newer; else the next free patch is used.
async function routerArtifact(github, repository, read, excludeTag) {
  const pyproject = await read("pyproject.toml");
  const current = routerVersion(pyproject);
  const sourceAt = (version) => routerSource(undefined, withRouterVersion(pyproject, version));
  const releases = await github.paginate(github.rest.repos.listReleases, { ...repository, per_page: 100 });
  const taken = [];
  for (const release of releases) {
    if (release.draft || release.prerelease || !releaseTag.test(release.tag_name) || release.tag_name === excludeTag) continue;
    const { data: tag } = await github.rest.git.getRef({ ...repository, ref: `tags/${release.tag_name}` });
    requireValue(tag.object.type === "commit" && commitSha.test(tag.object.sha), `Invalid release commit: ${release.tag_name}`);
    const file = await optional(() => github.rest.repos.getContent({ ...repository, path: "release.json", ref: tag.object.sha }));
    const manifest = file ? JSON.parse(Buffer.from(file.content, "base64").toString("utf8")) : null;
    if (manifest?.schema !== 3) {
      // Before schema 3 the release tag was the router version.
      taken.push(release.tag_name.slice(1));
      continue;
    }
    requireValue(releaseTag.test(`v${manifest.router?.version}`), `${release.tag_name} has an invalid router version`);
    taken.push(manifest.router.version);
    if (sourceAt(manifest.router.version) !== manifest.router.source) continue;
    return { version: manifest.router.version, source: manifest.router.source, reuse: await reusedImages(github, repository, release) };
  }
  const semver = require("semver");
  const highest = taken.reduce((max, version) => (semver.gt(version, max) ? version : max), "0.0.0");
  const version = semver.gt(current, highest) ? current : nextPatch(highest);
  return { version, source: sourceAt(version) };
}

function validateRouter(pin) {
  const prefix = "ghcr.io/mickey-kras/hindsight-memory-router@";
  const dockerhub = "docker.io/mickeykrasilnikov/hindsight-memory-router@";
  requireValue(typeof pin.image === "string" && pin.image.startsWith(prefix) && imageDigest.test(pin.image.slice(prefix.length)), "Router must use a released GHCR digest");
  requireValue(pin.dockerhub_image === `${dockerhub}${pin.image.slice(prefix.length)}`, "Router registry digests differ");
}

async function checkPackageReuse(github, repository, packages) {
  if (!packages.length) return;
  const releases = await github.paginate(github.rest.repos.listReleases, { ...repository, per_page: 100 });
  for (const release of releases.filter((item) => !item.draft && !item.prerelease)) {
    const assets = await github.paginate(github.rest.repos.listReleaseAssets, { ...repository, release_id: release.id, per_page: 100 });
    for (const pkg of packages) {
      const asset = assets.find((item) => item.name === pkg.path.split("/").pop());
      requireValue(!asset || asset.digest === `sha256:${pkg.sha256}`, "Package version already published with different bytes; bump that package version");
    }
  }
}

function packageAssets() {
  return ["integrations/package.json", "integrations/src/upstream/coding-agents/package.json"].map((path) => {
    const pkg = readJson(path);
    requireValue(releaseTag.test(`v${pkg.version}`), `Invalid downstream version: ${path}`);
    const filename = `${pkg.name.replace(/^@/, "").replace("/", "-")}-${pkg.version}.tgz`;
    requireValue(/^[a-z0-9.-]+\.tgz$/.test(filename), "Invalid package filename");
    const asset = `integrations/packages/${filename}`;
    return { name: pkg.name, path: asset, version: pkg.version, sha256: checksum(asset) };
  });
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

// The UI package version is assigned like the router's. A published version keeps its bytes:
// when the packed tarball (`pack`, from the token-less UI job) differs from it, the package moves
// past every published version.
async function uiVersion({ pack, versions = npmVersions }) {
  const pkg = readJson("ui/package.json");
  requireValue(releaseTag.test(`v${pkg.version}`), "Invalid UI package version");
  requireValue(pack?.version === pkg.version && /^sha512-[A-Za-z0-9+/]{86}==$/.test(pack.integrity ?? ""),
    "Pack the UI package of this snapshot before preparation");
  const published = await versions(pkg.name);
  const existing = published[pkg.version];
  if (!existing || existing.dist?.integrity === pack.integrity) return pkg.version;
  const semver = require("semver");
  return nextPatch(Object.keys(published).filter((version) => semver.valid(version) && !semver.prerelease(version))
    .reduce((max, version) => (semver.gt(version, max) ? version : max), pkg.version));
}

function uiVersionFiles(version) {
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

function uiPackageAssets() {
  if (!existsSync("ui/package.json")) return [];
  const pkg = readJson("ui/package.json");
  requireValue(releaseTag.test(`v${pkg.version}`), "Invalid UI package version");
  const filename = `${pkg.name.replace(/^@/, "").replace("/", "-")}-${pkg.version}.tgz`;
  requireValue(/^[a-z0-9.-]+\.tgz$/.test(filename), "Invalid UI package filename");
  return [filename, `${filename}.sigstore.json`];
}

function dispatchContext(context) {
  requireValue(context.eventName === "workflow_dispatch" && context.workflow === "release" &&
    context.ref === "refs/heads/main" && commitSha.test(context.sha),
    "Release dispatch is allowed only from main");
}

function releaseTarget(context, target) {
  const selected = target || { ref: context.ref, sha: context.sha };
  if (context.eventName === "workflow_dispatch") {
    dispatchContext(context);
  } else {
    requireValue(context.eventName === "push" && context.workflow === "release" &&
      selected.ref === context.ref && selected.sha === context.sha,
    "Publication is allowed only through the release workflow");
  }
  requireValue(typeof selected.ref === "string" && selected.ref.startsWith("refs/heads/release/"),
    "Release candidate must be a release branch");
  const version = selected.ref.slice("refs/heads/release/".length);
  requireValue(releaseTag.test(`v${version}`) && commitSha.test(selected.sha), "Invalid release candidate");
  return { ref: selected.ref, sha: selected.sha, version };
}

function candidateOutputs(core, target) {
  core.setOutput("sha", target.sha);
  core.setOutput("ref", target.ref);
}


async function requireOnMain(github, repository, sha, message) {
  const { data: main } = await github.rest.repos.compareCommitsWithBasehead({ ...repository, basehead: `${sha}...main` });
  requireValue(["ahead", "identical"].includes(main.status), message);
}

// The tagged release for a version, or null when its tag is absent. `complete` is false while
// finalization has not produced the immutable GitHub release yet.
async function publishedRelease(github, repository, version) {
  const tag = await optional(() => github.rest.git.getRef({ ...repository, ref: `tags/v${version}` }));
  if (!tag) return null;
  requireValue(tag.object.type === "commit" && commitSha.test(tag.object.sha), `Invalid release commit: v${version}`);
  const published = await optional(() => github.rest.repos.getReleaseByTag({ ...repository, tag: `v${version}` }));
  const { data: file } = await github.rest.repos.getContent({ ...repository, path: "release.json", ref: tag.object.sha });
  requireValue(file.type === "file" && file.encoding === "base64", "Published release manifest is missing");
  const manifest = JSON.parse(Buffer.from(file.content, "base64").toString("utf8"));
  requireValue(manifest.schema === 3 && manifest.version === version, "Invalid published release manifest");
  return { sha: tag.object.sha, manifest, complete: Boolean(published?.immutable && !published.draft && !published.prerelease) };
}

const incompleteRelease = "Version is reserved by an incomplete release; resume its existing release workflow";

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

// A candidate without a tag or GitHub release published nothing under its version, so a
// newer main snapshot or a new dry run takes the version over instead of reserving the next one.
async function replaceUnpublished(github, core, repository, version, reason) {
  requireValue(!await optional(() => github.rest.git.getRef({ ...repository, ref: `tags/v${version}` })),
    `release/${version} ${reason}, but v${version} is tagged; resume its release run`);
  const releases = await github.paginate(github.rest.repos.listReleases, { ...repository, per_page: 100 });
  requireValue(!releases.some((item) => item.tag_name === `v${version}`),
    `release/${version} ${reason}, but a v${version} GitHub release exists; resume its release run`);
  await github.rest.git.deleteRef({ ...repository, ref: `heads/release/${version}` });
  await core.summary.addRaw(`Replaced unpublished release/${version}: it ${reason}.\n`).write();
}

async function prepare({ github, context, core, inspect, dryRun = false, uiPack, npm = npmVersions, registry = registryTagged }) {
  dispatchContext(context);
  const repository = context.repo;
  await checkRules(github, repository, Number(process.env.RELEASE_APP_ID));
  let branches = await github.paginate(github.rest.repos.listBranches, { ...repository, per_page: 100 });
  const tags = await github.paginate(github.rest.repos.listTags, { ...repository, per_page: 100 });
  // release-version.json is a floor: versions published from other snapshots are skipped.
  let version = releaseVersion([], []);
  let published = tags.some((tag) => tag.name === `v${version}`) ? await publishedRelease(github, repository, version) : null;
  while (published && published.manifest.base !== context.sha) {
    requireValue(published.complete, incompleteRelease);
    version = nextPatch(version);
    published = tags.some((tag) => tag.name === `v${version}`) ? await publishedRelease(github, repository, version) : null;
  }
  const branch = `release/${version}`;
  let existing = branches.find((item) => item.name === branch);
  let head;
  let read;
  if (existing) {
    ({ data: head } = await github.rest.git.getRef({ ...repository, ref: `heads/${branch}` }));
    requireValue(head.object.type === "commit" && commitSha.test(head.object.sha), "Invalid prepared release commit");
    read = async (path) => {
      const { data: file } = await github.rest.repos.getContent({ ...repository, path, ref: head.object.sha });
      requireValue(file.type === "file" && file.encoding === "base64", `Cannot read prepared ${path}`);
      return Buffer.from(file.content, "base64").toString("utf8");
    };
    const prepared = JSON.parse(await read("release.json"));
    const stale = prepared.base !== context.sha ? "was prepared from another main snapshot"
      : prepared.dry_run && prepared.publication_run !== context.runId ? "is left over from a dry run" : null;
    if (stale) {
      await replaceUnpublished(github, core, repository, version, stale);
      branches = branches.filter((item) => item.name !== branch);
      existing = undefined;
    }
  }
  requireValue(!dryRun || !existing, `A dry run needs a free version; release/${version} exists`);
  if (existing) {
    const manifest = await validate({
      github, core, context, read,
      target: { ref: `refs/heads/${branch}`, sha: head.object.sha },
    });
    if (manifest.publication_run === context.runId) {
      candidateOutputs(core, { ref: `refs/heads/${branch}`, sha: head.object.sha });
      await core.summary.addRaw(`Continuing this run with retained candidate ${head.object.sha}.\n`).write();
      return;
    }
    core.setOutput("resume_run", manifest.publication_run || "");
    core.setOutput("resume_sha", head.object.sha);
    core.setOutput("version", version);
    await core.summary.addRaw(`Retained candidate: ${branch} at ${head.object.sha}. Resuming its release workflow.\n`).write();
    return;
  }
  requireValue(!dryRun || !tags.some((tag) => tag.name === `v${version}`), `A dry run needs a free version; v${version} exists`);
  if (published) {
    requireValue(published.complete, incompleteRelease);
    if (published.manifest.publication_run === context.runId) {
      candidateOutputs(core, { ref: `refs/heads/${branch}`, sha: published.sha });
      await core.summary.addRaw(`Resuming this run after cleanup at published candidate ${published.sha}.\n`).write();
      return;
    }
    await core.summary.addRaw(`v${version} is already published at ${published.sha}; no duplicate release was started.\n`).write();
    return;
  }
  requireValue(!tags.some((tag) => tag.name === `v${version}`), `v${version} is tagged without a published release; resume its release run`);
  await requireOnMain(github, repository, context.sha, "Validated snapshot is no longer on main; dispatch from current main");
  const pin = await latestHindsight(github, inspect);
  const packages = packageAssets();
  await checkPackageReuse(github, repository, packages);
  const { data: nix } = await github.rest.repos.getCommit({ owner: "openclaw", repo: "nix-openclaw", ref: "main" });
  requireValue(commitSha.test(nix.sha), "Invalid nix-openclaw commit");
  const pyproject = readFileSync("pyproject.toml", "utf8");
  await checkNpmPackages(packages, npm);
  let router = await routerArtifact(github, repository, async () => pyproject, `v${version}`);
  while (!router.reuse && await registry(router.version)) {
    const next = nextPatch(router.version);
    router = { version: next, source: routerSource(undefined, withRouterVersion(pyproject, next)) };
  }
  const ui = existsSync("ui/package.json") ? await uiVersion({ pack: uiPack, versions: npm }) : null;
  const manifest = {
    schema: 3, version, base: context.sha, preparation_run: context.runId, publication_run: context.runId,
    ...(dryRun ? { dry_run: true } : {}),
    hindsight: pin,
    router,
    packages,
    integration_upstreams: integrationUpstreams(),
    nix_openclaw: nix.sha,
  };
  // Assigned versions live only in the candidate; the follow-up PR syncs them to main.
  const tree = [
    { path: "release.json", mode: "100644", type: "blob", content: json(manifest) },
    { path: "compat/hindsight.json", mode: "100644", type: "blob", content: json({ channel: "release", ...pin }) },
    { path: "release-version.json", mode: "100644", type: "blob", content: json({ version }) },
    ...(router.version === routerVersion(pyproject) ? []
      : [{ path: "pyproject.toml", mode: "100644", type: "blob", content: withRouterVersion(pyproject, router.version) }]),
    ...(ui && ui !== readJson("ui/package.json").version ? uiVersionFiles(ui) : []),
  ];
  const { data: base } = await github.rest.git.getCommit({ ...repository, commit_sha: context.sha });
  const { data: createdTree } = await github.rest.git.createTree({ ...repository, base_tree: base.tree.sha, tree });
  const { data: commit } = await github.rest.git.createCommit({
    ...repository,
    message: `Prepare v${version}`,
    tree: createdTree.sha,
    parents: [context.sha],
  });
  await requireOnMain(github, repository, context.sha, "Validated snapshot left main while freezing inputs; dispatch from current main");
  await github.rest.git.createRef({ ...repository, ref: `refs/heads/release/${version}`, sha: commit.sha });
  candidateOutputs(core, { ref: `refs/heads/release/${version}`, sha: commit.sha });
  await core.summary
    .addRaw(`Release branch: release/${version}\nMain snapshot: ${context.sha}\nHindsight: ${pin.version}\n` +
      `Router: ${manifest.router.version}${manifest.router.reuse ? ` (reused from ${manifest.router.reuse.release})` : ""}\n` +
      (ui ? `UI package: ${ui}\n` : "") +
      `Commit: ${commit.sha}\n${dryRun ? "Dry run: candidate validation is pending; nothing will be published." : "Candidate validation and publication are pending."}\n`)
    .write();
}

async function validate({ github, context, core, target, read = (path) => readFileSync(path, "utf8") }) {
  const candidate = releaseTarget(context, target);
  const manifest = JSON.parse(await read("release.json"));
  requireValue(manifest.schema === 3 && releaseTag.test(`v${manifest.version}`), "Invalid release manifest");
  requireValue(candidate.ref === `refs/heads/release/${manifest.version}`, "Release branch does not match the manifest");
  requireValue(commitSha.test(manifest.base), "Invalid preparation base");
  if (context.eventName === "workflow_dispatch" && context.ref === "refs/heads/main") {
    requireValue(manifest.base === context.sha, "Candidate belongs to another main snapshot");
  }
  requireValue(manifest.publication_run === undefined ||
    (Number.isSafeInteger(manifest.publication_run) && manifest.publication_run > 0 && manifest.publication_run === manifest.preparation_run),
    "Invalid originating publication run");
  requireValue(JSON.parse(await read("release-version.json")).version === manifest.version, "Repository version differs from the release");
  requireValue(Array.isArray(manifest.packages) && manifest.packages.length === 2, "Invalid release package inventory");
  requireValue(manifest.dry_run === undefined || manifest.dry_run === true, "Invalid dry-run marker");
  validatePin(manifest.hindsight);
  requireValue(
    isDeepStrictEqual(JSON.parse(await read("compat/hindsight.json")), { channel: "release", ...manifest.hindsight }),
    "Release Hindsight inputs changed",
  );
  await checkRules(github, context.repo, Number(process.env.RELEASE_APP_ID));
  const { data: comparison } = await github.rest.repos.compareCommitsWithBasehead({
    ...context.repo,
    basehead: `${manifest.base}...${candidate.sha}`,
  });
  requireValue(
    comparison.status === "ahead" &&
      comparison.total_commits <= 250 &&
      comparison.commits.length === comparison.total_commits,
    "Release must descend from its prepared main commit",
  );
  if (context.eventName === "workflow_dispatch" && context.ref === "refs/heads/main" &&
      manifest.publication_run !== undefined) {
    requireValue(comparison.total_commits === 1, "Candidate changed after preparation; forward-port its fix and prepare a new version from main");
  }
  requireValue(
    comparison.files && comparison.files.length < 300,
    "Release diff is missing or too large to validate safely",
  );
  requireValue(
    !comparison.files.some((file) =>
      [file.filename, file.previous_filename || ""].some((path) => path.startsWith(".github/")),
    ),
    "Release automation must remain identical to its main baseline",
  );
  const { data: original } = await github.rest.repos.getContent({
    ...context.repo,
    path: "release.json",
    ref: comparison.commits[0].sha,
  });
  requireValue(original.type === "file" && original.encoding === "base64", "Preparation manifest is missing");
  const prepared = JSON.parse(Buffer.from(original.content, "base64").toString("utf8"));
  const frozen = ({ packages: _packages, ...fields }) => fields;
  requireValue(isDeepStrictEqual(frozen(prepared), frozen(manifest)), "Prepared release inputs are immutable");
  await requireOnMain(github, context.repo, manifest.base, "Preparation base is not on main");
  const branch = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `heads/release/${manifest.version}` }));
  if (branch) {
    requireValue(branch.object.sha === candidate.sha, "Release branch advanced; wait for its new validation run");
  } else {
    const published = await optional(() => github.rest.repos.getReleaseByTag({ ...context.repo, tag: `v${manifest.version}` }));
    requireValue(published?.immutable && !published.draft && !published.prerelease,
      "Prepared release branch is missing and no immutable release exists");
    await publishedTag(github, context.repo, manifest.version, candidate.sha);
  }
  requireValue(
    JSON.stringify(packageAssets()) === JSON.stringify(manifest.packages),
    "Refresh release.json package hashes and versions with the tested package changes",
  );
  requireValue(commitSha.test(manifest.nix_openclaw), "Invalid nix-openclaw pin");
  requireValue(isDeepStrictEqual(integrationUpstreams(), manifest.integration_upstreams), "Integration upstream provenance changed");
  await checkPackageReuse(github, context.repo, manifest.packages);
  requireValue(
    isDeepStrictEqual(await routerArtifact(github, context.repo, read, `v${manifest.version}`), manifest.router),
    "Router version, image inputs or reused image changed since preparation",
  );
  const tag = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `tags/v${manifest.version}` }));
  requireValue(
    !tag || (tag.object.type === "commit" && tag.object.sha === candidate.sha),
    "Release tag already belongs to another commit",
  );
  core.setOutput("version", manifest.version);
  core.setOutput("router_version", manifest.router.version);
  core.setOutput("router_ghcr", manifest.router.reuse?.image || "");
  core.setOutput("router_dockerhub", manifest.router.reuse?.dockerhub_image || "");
  return manifest;
}

async function retryArtifacts({ github, context, core, target }) {
  const candidate = releaseTarget(context, target);
  const artifacts = await github.paginate(github.rest.actions.listWorkflowRunArtifacts, {
    ...context.repo, run_id: context.runId, per_page: 100,
  });
  const image = artifacts.find((item) => item.name === `image-${candidate.sha}` && !item.expired);
  const prefix = `image-digests-${candidate.sha}-`;
  const assets = artifacts.filter((item) => !item.expired && item.name.startsWith(prefix) &&
    /^[1-9]\d*$/.test(item.name.slice(prefix.length)))
    .sort((left, right) => Number(right.name.slice(prefix.length)) - Number(left.name.slice(prefix.length)))[0];
  requireValue(image || !artifacts.some((item) => item.name === `image-${candidate.sha}`),
    "Saved release image expired; prepare a new version instead of rebuilding published bytes");
  const version = candidate.version;
  const tag = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `tags/v${version}` }));
  const reused = Boolean(readJson("release.json").router.reuse);
  requireValue(!tag || ((image || reused) && assets), "Publication already began but retained release bytes are missing");
  core.setOutput("artifact", image ? String(image.id) : "");
  core.setOutput("release_assets", assets ? String(assets.id) : "");
}

// The SBOM ships with a router image built by this release; a reused image keeps its original release's SBOM.
function imageAssets(router) {
  return router.reuse ? ["image-digests.txt"] : ["image-digests.txt", "sbom.cdx.json"];
}

function restoreReleaseAssets({ context, target, directory }) {
  const candidate = releaseTarget(context, target);
  const version = candidate.version;
  const { router } = readJson("release.json");
  const ui = uiPackageAssets();
  requireValue(ui.length === 2, "Release UI package inventory is missing");
  const paths = [...imageAssets(router), ...ui];
  const bytes = new Map(paths.map((path) => [path, readFileSync(join(directory, path))]));
  const digests = digestLines(bytes.get("image-digests.txt"));
  requireValue(digests.commit === candidate.sha && digests.version === version && digests.router === router.version,
    "Saved release assets belong to another commit or version");
  const checked = [[ui[0], "ui-package"], ...(router.reuse ? [] : [["sbom.cdx.json", "sbom"]])];
  for (const [path, field] of checked) {
    requireValue(digests[field] === `sha256:${createHash("sha256").update(bytes.get(path)).digest("hex")}`,
      `Saved release checksum differs: ${path}`);
  }
  requireValue(bytes.get(ui[1]).length > 0, "Saved UI signature bundle is empty");
  for (const path of paths) copyFileSync(join(directory, path), path);
}

async function resumePreparedRelease({ github, context, core, version, sha, runId }) {
  dispatchContext(context);
  requireValue(releaseTag.test(`v${version}`) && commitSha.test(sha), "Invalid release recovery target");
  const branch = `release/${version}`;
  const current = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `heads/${branch}` }));
  requireValue(current?.object.type === "commit" && current.object.sha === sha,
    "Prepared branch changed before recovery; refusing to rerun a stale candidate");
  let run;
  if (runId !== undefined) {
    requireValue(Number.isSafeInteger(runId) && runId > 0 && runId !== context.runId,
      "Invalid originating release run");
    ({ data: run } = await github.rest.actions.getWorkflowRun({ ...context.repo, run_id: runId }));
    requireValue(run.id === runId && run.path === ".github/workflows/release.yml" &&
      run.event === "workflow_dispatch" && run.head_branch === "main" && run.head_sha === context.sha,
    "Originating release run does not match its selected source snapshot");
  } else {
    const runs = await github.paginate(github.rest.actions.listWorkflowRuns, {
      ...context.repo, workflow_id: "release.yml", branch, event: "push", head_sha: sha, per_page: 100,
    });
    run = runs.filter((item) => item.head_sha === sha && item.head_branch === branch &&
      item.event === "push" && item.path === ".github/workflows/release.yml")
      .sort((left, right) => right.id - left.id)[0];
  }
  requireValue(run, "The prepared branch has no release workflow run; inspect its Actions startup failure");
  const link = `https://github.com/${context.repo.owner}/${context.repo.repo}/actions/runs/${run.id}`;
  if (run.status !== "completed") {
    await core.summary.addRaw(`Publication is ${run.status}: ${link}. No duplicate release was started.\n`).write();
    return;
  }
  if (run.conclusion === "success") {
    await core.summary.addRaw(`Release workflow already succeeded: ${link}.\n`).write();
    return;
  }
  requireValue(["failure", "cancelled", "timed_out", "startup_failure", "action_required"].includes(run.conclusion),
    `Release workflow cannot be resumed from ${run.conclusion}`);
  const { data: head } = await github.rest.git.getRef({ ...context.repo, ref: `heads/${branch}` });
  requireValue(head.object.sha === sha, "Prepared branch advanced before retry; refusing to rerun a stale candidate");
  const rerun = run.conclusion === "failure" ? github.rest.actions.reRunWorkflowFailedJobs : github.rest.actions.reRunWorkflow;
  await rerun({ ...context.repo, run_id: run.id });
  await core.summary.addRaw(`Release retry requested: ${link}. Publication is pending. Frozen commit: ${sha}.\n`).write();
}

function shouldPromote(version, releases) {
  const semver = require("semver");
  requireValue(releaseTag.test(`v${version}`), "Invalid release version");
  return !releases.some((release) => releaseTag.test(release.tag_name) && !release.draft && !release.prerelease && semver.gt(release.tag_name.slice(1), version));
}

function releaseNotes(manifest, sha) {
  const router = manifest.router.reuse
    ? `| Router image | ${manifest.router.version} (unchanged since ${manifest.router.reuse.release}) |`
    : `| Router image | ${manifest.router.version} |`;
  const rows = [router, ...manifest.packages.map((pkg) => `| ${pkg.name} | ${pkg.version} |`)];
  return `| Component | Version |\n| --- | --- |\n${rows.join("\n")}\n\nHindsight: ${manifest.hindsight.version}.\nCommit: ${sha}.\n\n` +
    "See release.json for upstream commits and package checksums, and image-digests.txt for the router image digests.";
}

async function candidateProvenance({ github, context, core, target, build = () =>
  require("./provenance.cjs").buildProvenance({ core, context }) }) {
  const candidate = releaseTarget(context, target);
  await validate({ github, context, core, target });
  const predicate = await build();
  const repository = `https://github.com/${context.repo.owner}/${context.repo.repo}`;
  requireValue(predicate.type === "https://slsa.dev/provenance/v1" &&
    predicate.params.buildDefinition.resolvedDependencies.some(dependency =>
      dependency.uri === `git+${repository}@${context.ref}` && dependency.digest?.gitCommit === context.sha),
    "Provenance workflow claims differ from the executing source");
  predicate.params.buildDefinition.resolvedDependencies.push({
    name: "release-candidate",
    uri: `git+${repository}@${candidate.ref}`,
    digest: { gitCommit: candidate.sha },
  });
  const path = join(process.env.RUNNER_TEMP, "release-provenance.json");
  writeFileSync(path, json(predicate.params));
  core.setOutput("path", path);
  core.setOutput("type", predicate.type);
  return predicate;
}

async function finalize({ github, context, core, target }) {
  const candidate = releaseTarget(context, target);
  const manifest = await validate({ github, context, core, target });
  const tag = `v${manifest.version}`;
  const existing = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `tags/${tag}` }));
  if (!existing) await github.rest.git.createRef({ ...context.repo, ref: `refs/tags/${tag}`, sha: candidate.sha });
  let release = await optional(() => github.rest.repos.getReleaseByTag({ ...context.repo, tag }));
  if (!release) {
    ({ data: release } = await github.rest.repos.createRelease({
      ...context.repo,
      tag_name: tag,
      target_commitish: candidate.sha,
      name: tag,
      draft: true,
      prerelease: false,
      body: releaseNotes(manifest, candidate.sha),
    }));
  }
  const paths = [
    "release.json",
    ...imageAssets(manifest.router),
    ...uiPackageAssets(),
    ...manifest.packages.map((pkg) => pkg.path),
    "integrations/PACKAGE_SHA256",
    "integrations/PACKAGE_NIX_HASHES",
  ];
  const assets = await github.paginate(github.rest.repos.listReleaseAssets, {
    ...context.repo,
    release_id: release.id,
    per_page: 100,
  });
  for (const path of paths) {
    const name = path.split("/").pop();
    const asset = assets.find((item) => item.name === name);
    if (asset) {
      requireValue(asset.digest === `sha256:${checksum(path)}`, `Existing release asset differs: ${name}`);
    } else {
      requireValue(release.draft, `Published release is missing ${name}`);
      await github.rest.repos.uploadReleaseAsset({
        ...context.repo,
        release_id: release.id,
        name,
        data: readFileSync(path),
        headers: { "content-type": "application/octet-stream" },
      });
    }
  }
  const releases = await github.paginate(github.rest.repos.listReleases, { ...context.repo, per_page: 100 });
  const latest = shouldPromote(manifest.version, releases);
  if (release.draft || latest) {
    await github.rest.repos.updateRelease({
      ...context.repo,
      release_id: release.id,
      draft: false,
      prerelease: false,
      make_latest: latest ? "true" : "false",
    });
  }
  core.setOutput("latest", String(latest));
}

function publishedVersion(context, target) {
  return releaseTarget(context, target).version;
}

function nextPatch(version) {
  requireValue(releaseTag.test(`v${version}`), "Invalid released version");
  const [major, minor, patch] = version.split(".").map(Number);
  return `${major}.${minor}.${patch + 1}`;
}

async function publishedTag(github, repository, version, sha) {
  const tag = await optional(() => github.rest.git.getRef({ ...repository, ref: `tags/v${version}` }));
  requireValue(
    tag && tag.object.type === "commit" && tag.object.sha === sha,
    `Refusing follow-up: v${version} is not published at this commit`,
  );
}

function mergeVersionBump({ repository, number, sha }) {
  execFileSync("gh", ["pr", "merge", String(number), "--repo", repository,
    "--auto", "--squash", "--match-head-commit", sha], { timeout: 30000, stdio: "pipe" });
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

async function queueVersionBump({ github, repository, number, branch, changes, merge }) {
  const params = { ...repository, pull_number: number };
  const { data: pull } = await github.rest.pulls.get(params);
  const fullName = `${repository.owner}/${repository.repo}`;
  requireValue(pull.state === "open" && !pull.draft && pull.base.ref === "main" &&
    pull.head.repo?.full_name === fullName && pull.head.ref === branch && commitSha.test(pull.head.sha),
  `Refusing auto-merge: #${number} is not the expected bump PR`);
  // On retries, a maintainer may have edited the generated PR. Only the exact
  // version-line replacements are eligible for unattended merging.
  const expected = Object.fromEntries(changes.map((change) => [change.path, change.lines]));
  const files = await github.paginate(github.rest.pulls.listFiles, { ...params, per_page: 100 });
  requireValue(files.length === changes.length &&
    files.every(file => expected[file.filename] && file.status === "modified" &&
      file.additions === expected[file.filename].length && file.deletions === expected[file.filename].length &&
      isDeepStrictEqual((file.patch || "").split("\n").filter(line => /^[+-]/.test(line)),
        expected[file.filename].flatMap(([from, to]) => [`-${from}`, `+${to}`]))),
  `Refusing auto-merge: #${number} contains changes beyond the version sync`);
  if (pull.auto_merge) {
    requireValue(pull.auto_merge.merge_method === "squash", `#${number} must use squash auto-merge`);
    return;
  }
  // gh queues pending checks or merges an already-green retry; branch rules apply.
  await merge({ repository: fullName, number, sha: pull.head.sha });
}

async function bumpReleasedVersion({ github, context, core, target, merge = mergeVersionBump }) {
  const candidate = releaseTarget(context, target);
  const version = candidate.version;
  await publishedTag(github, context.repo, version, candidate.sha);
  const next = nextPatch(version);
  const repository = context.repo;
  const branch = `ci/bump-release-version-${next.replaceAll(".", "-")}`;
  const summary = core.summary.addHeading("Release follow-up: version bump", 3);
  const { data: main } = await github.rest.git.getRef({ ...repository, ref: "heads/main" });
  const read = async (path) => {
    const { data: file } = await github.rest.repos.getContent({ ...repository, path, ref: main.object.sha });
    requireValue(file.type === "file" && file.encoding === "base64", `Cannot read ${path} on main`);
    return Buffer.from(file.content, "base64").toString("utf8");
  };
  const changes = await versionSync({ read, version, next });
  if (!changes.length) {
    await summary.addRaw("Main already targets newer versions; no bump needed.\n").write();
    return;
  }
  const open = await github.paginate(github.rest.pulls.list, {
    ...repository,
    state: "open",
    head: `${repository.owner}:${branch}`,
    per_page: 100,
  });
  if (open.length) {
    await queueVersionBump({ github, repository, number: open[0].number, branch, changes, merge });
    await summary.addRaw(`Reused #${open[0].number}; squash auto-merge enabled.\n`).write();
    return;
  }
  const { data: base } = await github.rest.git.getCommit({ ...repository, commit_sha: main.object.sha });
  const { data: tree } = await github.rest.git.createTree({
    ...repository,
    base_tree: base.tree.sha,
    tree: changes.map(({ path, content }) => ({ path, mode: "100644", type: "blob", content })),
  });
  const title = `Sync versions after release v${version}`;
  const { data: commit } = await github.rest.git.createCommit({
    ...repository,
    message: title,
    tree: tree.sha,
    parents: [main.object.sha],
  });
  const ref = `heads/${branch}`;
  if (await optional(() => github.rest.git.getRef({ ...repository, ref }))) {
    await github.rest.git.deleteRef({ ...repository, ref });
  }
  await github.rest.git.createRef({ ...repository, ref: `refs/${ref}`, sha: commit.sha });
  const { data: pr } = await github.rest.pulls.create({
    ...repository,
    title,
    head: branch,
    base: "main",
    body: `Release v${version} is published. Move main's versions past it.\n\n` +
      changes.map(({ path, lines }) => `- \`${path}\`: ${lines[0][0].trim()} -> ${lines[0][1].trim()}`).join("\n") +
      "\n- Squash-merges automatically after required checks pass\n",
    maintainer_can_modify: false,
  });
  await queueVersionBump({ github, repository, number: pr.number, branch, changes, merge });
  await summary.addRaw(`Opened #${pr.number}: ${title}; squash auto-merge enabled.\n`).write();
}

async function deletePublishedBranch({ github, context, core, target }) {
  const candidate = releaseTarget(context, target);
  const semver = require("semver");
  const version = candidate.version;
  await publishedTag(github, context.repo, version, candidate.sha);
  const summary = core.summary.addHeading("Release follow-up: release branch", 3);
  const ref = `heads/release/${version}`;
  const current = await optional(() => github.rest.git.getRef({ ...context.repo, ref }));
  if (!current) {
    await summary.addRaw(`Branch \`release/${version}\` is already absent.\n`);
  } else {
    requireValue(
      current.object.sha === candidate.sha,
      `Refusing to delete release/${version}: the branch advanced past the published commit`,
    );
    await github.rest.git.deleteRef({ ...context.repo, ref });
    await summary.addRaw(`Deleted \`release/${version}\`.\n`);
  }
  const branches = await github.paginate(github.rest.repos.listBranches, { ...context.repo, per_page: 100 });
  for (const item of branches) {
    if (!item.name.startsWith("release/") || item.name === `release/${version}`) continue;
    const stale = item.name.slice("release/".length);
    if (!releaseTag.test(`v${stale}`) || !semver.lt(stale, version)) continue;
    try {
      const tag = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `tags/v${stale}` }));
      if (!tag || tag.object.type !== "commit") continue;
      const published = await optional(() => github.rest.repos.getReleaseByTag({ ...context.repo, tag: `v${stale}` }));
      if (!published?.immutable || published.draft || published.prerelease) continue;
      const head = await optional(() => github.rest.git.getRef({ ...context.repo, ref: `heads/${item.name}` }));
      if (!head) continue;
      if (head.object.sha !== tag.object.sha) {
        core.warning(`Kept ${item.name}: the branch advanced past its published tag`);
        await summary.addRaw(`Kept \`${item.name}\`: the branch advanced past its published tag.\n`);
        continue;
      }
      await github.rest.git.deleteRef({ ...context.repo, ref: `heads/${item.name}` });
      await summary.addRaw(`Pruned \`${item.name}\`: v${stale} is published at the same commit.\n`);
    } catch (error) {
      if (error.status === 404) continue;
      core.error(`Pruning ${item.name} failed: ${error.message}`);
      await summary.addRaw(`Pruning \`${item.name}\` failed (${error.message}); delete it manually.\n`);
    }
  }
  await summary.write();
}

// A dry run must not leave its candidate behind: a later preparation would try to resume it.
async function deleteDryRunBranch({ github, context, core, version, sha }) {
  dispatchContext(context);
  requireValue(releaseTag.test(`v${version}`) && commitSha.test(sha), "Invalid dry-run candidate");
  const ref = `heads/release/${version}`;
  const current = await optional(() => github.rest.git.getRef({ ...context.repo, ref }));
  if (!current) {
    await core.summary.addRaw(`Dry run: release/${version} is already absent.\n`).write();
    return;
  }
  requireValue(current.object.sha === sha, `Refusing to delete release/${version}: it no longer points at the dry-run candidate`);
  const { data: file } = await github.rest.repos.getContent({ ...context.repo, path: "release.json", ref: sha });
  const manifest = JSON.parse(Buffer.from(file.content, "base64").toString("utf8"));
  requireValue(manifest.dry_run === true && manifest.publication_run === context.runId,
    `Refusing to delete release/${version}: it was not prepared by this dry run`);
  requireValue(!await optional(() => github.rest.git.getRef({ ...context.repo, ref: `tags/v${version}` })),
    `Refusing to delete release/${version}: v${version} is tagged`);
  await github.rest.git.deleteRef({ ...context.repo, ref });
  await core.summary.addRaw(`Dry run: deleted release/${version}.\n`).write();
}

module.exports = {
  ReleaseError,
  dispatchContext,
  releaseTarget,
  retry,
  validatePin,
  latestHindsight,
  resolve,
  checkRule,
  releaseVersion,
  integrationUpstreams,
  withRouterVersion,
  routerArtifact,
  validateRouter,
  routerVersion,
  routerSource,
  deleteDryRunBranch,
  checkPackageReuse,
  shouldPromote,
  prepare,
  validate,
  resumePreparedRelease,
  retryArtifacts,
  restoreReleaseAssets,
  finalize,
  candidateProvenance,
  publishedVersion,
  nextPatch,
  bumpReleasedVersion,
  deletePublishedBranch,
  checkRules,
  packageAssets,
  uiPackageAssets,
  uiVersion,
  npmVersions,
  registryTagged,
};
