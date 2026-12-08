const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, mkdirSync, writeFileSync, cpSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const {
  ROOT,
  CHECKSUMS,
  NIX_HASHES,
  CODING,
  PROVENANCE,
  INPUTS,
  MANIFESTS,
  hash,
  generatedPaths,
  bumpPackageInputs,
  packagePaths,
  validateChecksums,
  validateManifest,
  updateProvenance,
} = require("./dependency-files.cjs");
const {
  dependencyCommits,
  inspect,
  requestPreparation,
  requestDockerPreparation,
  publish,
  waitForPublishedHead,
} = require("./dependabot-preparation.cjs");
const { readFile, validatePullRequest } = require("./dependabot-validation.cjs");
const { PATCH, UPSTREAM, codingDependencyPatch, codingDockerPatch } = require("./coding-dependency-patch.cjs");

const bot = { login: "dependabot[bot]", id: 49699333 };
const owner = { login: "owner", id: 100 };
const actions = { login: "github-actions[bot]", id: 41898282 };
const releaseApp = { login: "mickey-kras-release-automation[bot]", id: 329687231 };
const head = "a".repeat(40);
const base = "b".repeat(40);
const generated = "c".repeat(40);
const manifest = {
  name: "@owner/root",
  version: "1.0.0",
  scripts: { build: "tsc" },
  devDependencies: { example: "1.0.0", "@types/node": "22.20.0" },
};
const coding = { ...manifest, name: "@owner/coding" };
const fixtureLock = (pkg) =>
  JSON.stringify(
    {
      version: pkg.version,
      packages: {
        "": { version: pkg.version },
        ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`node_modules/stable-${i}`, { version: "1.0.0" }])),
      },
    },
    null,
    2,
  );
function codingPatchFixture() {
  const directory = mkdtempSync(join(tmpdir(), "coding-patch-fixture-"));
  const git = (...args) => execFileSync("git", ["-C", directory, ...args], { encoding: "utf8" });
  const packageJson = JSON.stringify({ ...coding, name: "@upstream/coding" });
  const shrinkwrap = fixtureLock(coding);
  try {
    git("init", "--quiet", "--object-format=sha1");
    writeFileSync(join(directory, "package.json"), packageJson);
    writeFileSync(join(directory, "package-lock.json"), shrinkwrap);
    git("add", ".");
    const tree = git("write-tree").trim();
    git("rm", "--cached", "package-lock.json");
    writeFileSync(join(directory, "package.json"), JSON.stringify(coding));
    writeFileSync(join(directory, "npm-shrinkwrap.json"), shrinkwrap);
    git("add", "package.json", "npm-shrinkwrap.json");
    return {
      patch: git(
        "diff",
        "--cached",
        "--binary",
        "--no-ext-diff",
        "--no-textconv",
        "--find-renames=50%",
        "-l1000",
        "--no-color",
        "--abbrev=7",
        "--unified=1",
        "--diff-algorithm=myers",
        "--indent-heuristic",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        tree,
      ),
      upstream: { files: { "package.json": hash(packageJson), "package-lock.json": hash(shrinkwrap) } },
    };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
const codingFixture = codingPatchFixture();

test("coding dependency patch refresh is exact, deterministic and preserves unrelated adaptations", () => {
  const { readFileSync } = require("node:fs");
  const before = { packageJson: JSON.stringify(coding), shrinkwrap: fixtureLock(coding) };
  const after = {
    packageJson: `${JSON.stringify({ ...coding, version: "1.0.1" }, null, 2)}\n`,
    shrinkwrap: `${JSON.stringify({ ...JSON.parse(before.shrinkwrap), version: "1.0.1" }, null, 2)}\n`,
  };
  const unrelated =
    "diff --git a/notes.txt b/notes.txt\nnew file mode 100644\nindex 0000000..ce01362\n--- /dev/null\n+++ b/notes.txt\n@@ -0,0 +1 @@\n+hello\n";
  const baseline = unrelated + codingFixture.patch;
  assert.equal(codingDependencyPatch(baseline, codingFixture.upstream, before, before), baseline);
  const result = codingDependencyPatch(baseline, codingFixture.upstream, before, after);
  assert.equal(result, codingDependencyPatch(baseline, codingFixture.upstream, before, after));
  assert.ok(result.startsWith(unrelated));
  const directory = mkdtempSync(join(tmpdir(), "coding-patch-apply-"));
  try {
    writeFileSync(join(directory, "package.json"), JSON.stringify({ ...coding, name: "@upstream/coding" }));
    writeFileSync(join(directory, "package-lock.json"), before.shrinkwrap);
    execFileSync("git", ["apply", "-"], { cwd: directory, input: result });
    assert.equal(readFileSync(join(directory, "package.json"), "utf8"), after.packageJson);
    assert.equal(readFileSync(join(directory, "npm-shrinkwrap.json"), "utf8"), after.shrinkwrap);
    assert.equal(readFileSync(join(directory, "notes.txt"), "utf8"), "hello\n");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  assert.throws(() => codingDependencyPatch(baseline, { files: {} }, before, after), /pristine hash mismatch/);
  assert.throws(() =>
    codingDependencyPatch(baseline, codingFixture.upstream, { ...before, packageJson: "unrelated bytes" }, after),
  );
});
test("committed router.patch matches the committed coding dependency files and e2e base image", () => {
  // Dependabot preparation reverse-applies these sections; a hand edit to the
  // coding dependencies without regenerating router.patch blocks every npm update.
  const { readFileSync } = require("node:fs");
  const root = resolve(__dirname, "../..");
  const read = (path) => readFileSync(join(root, path), "utf8");
  const patch = read(PATCH);
  const current = { packageJson: read(`${CODING}/package.json`), shrinkwrap: read(`${CODING}/npm-shrinkwrap.json`) };
  assert.equal(codingDependencyPatch(patch, JSON.parse(read(UPSTREAM)), current, current), patch);
  const dockerfile = read(`${CODING}/e2e/Dockerfile.base`);
  assert.equal(codingDockerPatch(patch, JSON.parse(read(UPSTREAM)), dockerfile, dockerfile), patch);
});
const provenance = { "package.json": "old", "npm-shrinkwrap.json": "old", "src/index.ts": "preserved" };
const dependabotMessage = (type = "version-update:semver-patch") =>
  `Bump example\n\n---\nupdated-dependencies:\n- dependency-name: example\n  dependency-type: direct:development\n  update-type: ${type}\n...\n`;
const commit = { sha: head, author: bot, commit: { message: dependabotMessage(), verification: { verified: true } } };
const context = { repo: { owner: "owner", repo: "repo" }, ref: "refs/heads/main", sha: base };
const pull = {
  number: 1,
  user: bot,
  state: "open",
  draft: false,
  author_association: "NONE",
  head: { sha: head, ref: "dependabot/npm_and_yarn/example-1.0.1", repo: { full_name: "owner/repo" } },
  base: { ref: "main", sha: base, repo: { owner } },
};

function harness() {
  const state = {
    pull: structuredClone(pull),
    commits: [structuredClone(commit)],
    files: [{ filename: `${CODING}/package.json`, status: "modified" }],
    runs: [],
    guardRuns: [],
    dispatches: [],
    comments: [],
    messages: [],
    published: [],
    reported: [],
    ahead: 0,
    generated: { parents: [{ sha: head }], files: [{ filename: PROVENANCE, status: "modified" }] },
  };
  const contents = {
    [MANIFESTS[0]]: JSON.stringify(manifest),
    [`${CODING}/package.json`]: JSON.stringify(coding),
    ...Object.fromEntries([manifest, coding].map((pkg, index) => [INPUTS[index * 2 + 1], fixtureLock(pkg)])),
    [PROVENANCE]: JSON.stringify(provenance),
    [PATCH]: codingFixture.patch,
    [UPSTREAM]: JSON.stringify(codingFixture.upstream),
  };
  const github = {
    graphql: async (query, input) => {
      if (query.startsWith("mutation")) {
        state.published.push(input);
        state.pull = { ...state.pull, head: { ...state.pull.head, sha: generated } };
        state.commits.push({
          sha: generated,
          author: actions,
          commit: {
            verification: { verified: true },
            message: `${input.input.message.headline}\n\n${input.input.message.body}`,
          },
        });
        state.generated = {
          parents: [{ sha: input.input.expectedHeadOid }],
          files: input.input.fileChanges.additions.map(({ path }) => ({ filename: path, status: "modified" })),
        };
        return { createCommitOnBranch: { commit: { oid: generated } } };
      }
      return { repository: { object: { signature: { isValid: true, wasSignedByGitHub: true } } } };
    },
    rest: {
      git: { getRef: async ({ ref }) => ({ data: { object: { sha: ref === "heads/main" ? base : generated } } }) },
      repos: {
        get: async (repo) => {
          assert.deepEqual(repo, context.repo);
          return { data: { default_branch: "main", full_name: "owner/repo" } };
        },
        getContent: async ({ path }) => ({
          data: { type: "file", encoding: "base64", content: Buffer.from(contents[path]).toString("base64") },
        }),
        getCommit: async () => ({ data: state.generated }),
        compareCommitsWithBasehead: async () => ({ data: { ahead_by: state.ahead } }),
      },
      pulls: { get: async () => ({ data: state.pull }), listCommits: "commits", listFiles: "files" },
      actions: { listWorkflowRuns: "runs", createWorkflowDispatch: async (input) => state.dispatches.push(input) },
      checks: {
        create: async (input) => {
          state.reported.push(input);
          return { data: { id: 10 } };
        },
        update: async (input) => state.reported.push(input),
      },
      issues: { listComments: "comments", createComment: async (input) => state.messages.push(input) },
    },
    paginate: async (endpoint, params) =>
      state[endpoint === "runs" && params.workflow_id === "dependabot-guard.yml" ? "guardRuns" : endpoint],
  };
  const paths = generatedPaths();
  // Tarballs are CI-built and gitignored; prepared commits carry text-only
  // artifacts whose hash pins the PR's own CI run byte-verifies.
  const artifacts = {
    ...Object.fromEntries(INPUTS.map((path) => [path, contents[path]])),
    [PATCH]: contents[PATCH],
    [PROVENANCE]: JSON.stringify(
      updateProvenance(provenance, contents[`${CODING}/package.json`], contents[`${CODING}/npm-shrinkwrap.json`]),
    ),
  };
  artifacts[CHECKSUMS] = packagePaths(manifest, coding)
    .sort()
    .map((path, index) => `${String(index + 1).repeat(64)}  ${path}\n`)
    .join("");
  artifacts[NIX_HASHES] = `source=sha256-${hash("root archive", "base64")}\nnpm_deps=sha256-${hash("deps", "base64")}\n`;
  const payload = {
    number: 1,
    head,
    base,
    files: paths.map((path) => ({ path, contents: Buffer.from(artifacts[path]).toString("base64") })),
  };
  return { state, github, payload, contents };
}

test("dependency versions can change without reauthorizing scripts or package identity", () => {
  const updated = { ...manifest, devDependencies: { ...manifest.devDependencies, example: "1.0.1" } };
  assert.doesNotThrow(() => validateManifest(manifest, updated));
  for (const invalid of [
    { ...updated, scripts: { build: "untrusted" } },
    { ...updated, version: "2.0.0" },
    { ...updated, devDependencies: { ...updated.devDependencies, extra: "1.0.0" } },
    { ...updated, devDependencies: { example: "1.0.1" } },
    { ...updated, devDependencies: { ...updated.devDependencies, "@types/node": "26.4.1" } },
  ])
    assert.throws(() => validateManifest(manifest, invalid));
});

test("provenance refresh preserves every non-dependency hash", () => {
  const updated = updateProvenance(provenance, "package", "lock");
  assert.equal(updated["src/index.ts"], "preserved");
  assert.equal(updated["package.json"], hash("package"));
  assert.equal(updated["npm-shrinkwrap.json"], hash("lock"));
  assert.throws(() => updateProvenance({}, "package", "lock"));
});

test("dependency preparation bumps only changed packages and both shrinkwrap version fields", () => {
  const { contents } = harness();
  for (const index of [0, 1]) {
    const changed = { ...contents };
    const lockPath = INPUTS[index * 2 + 1];
    const lock = JSON.parse(changed[lockPath]);
    lock.packages["node_modules/example"] = { version: "1.0.1" };
    changed[lockPath] = JSON.stringify(lock);
    const bumped = bumpPackageInputs(contents, changed);
    for (const path of INPUTS) {
      if (![MANIFESTS[index], lockPath].includes(path)) assert.equal(bumped[path], contents[path]);
    }
    assert.equal(JSON.parse(bumped[MANIFESTS[index]]).version, "1.0.1");
    assert.equal(JSON.parse(bumped[lockPath]).version, "1.0.1");
    assert.equal(JSON.parse(bumped[lockPath]).packages[""].version, "1.0.1");
    assert.deepEqual(JSON.parse(bumped[lockPath]).packages["node_modules/example"], { version: "1.0.1" });
    assert.deepEqual(bumpPackageInputs(contents, changed), bumped);
  }
  assert.deepEqual(bumpPackageInputs(contents, contents), contents);
});

test("dependency preparation rejects prereleases and mismatched shrinkwrap versions", () => {
  const { contents } = harness();
  for (const version of ["1.0.0-beta.1", "01.0.0", "1.0.9007199254740991"]) {
    const changed = { ...contents, [MANIFESTS[0]]: JSON.stringify({ ...manifest, version }) };
    assert.throws(() => bumpPackageInputs(contents, changed), /stable package version|supported range/);
  }
  const changed = { ...contents, [MANIFESTS[0]]: JSON.stringify({ ...manifest, devDependencies: {} }) };
  changed[INPUTS[1]] = JSON.stringify({ version: "0.9.0", packages: { "": { version: "1.0.0" } } });
  assert.throws(() => bumpPackageInputs(contents, changed), /versions differ/);
});

test("publication rejects package scripts, dependencies, and extra shrinkwrap edits", async () => {
  for (const [path, mutate] of [
    [
      MANIFESTS[0],
      (pkg) => {
        pkg.scripts.build = "untrusted";
      },
    ],
    [
      MANIFESTS[0],
      (pkg) => {
        pkg.version = "9.9.9";
      },
    ],
    [
      MANIFESTS[0],
      (pkg) => {
        pkg.devDependencies.example = "9.9.9";
      },
    ],
    [
      INPUTS[1],
      (lock) => {
        lock.packages["node_modules/injected"] = { version: "9.9.9" };
      },
    ],
  ]) {
    const h = harness();
    const file = h.payload.files.find((file) => file.path === path);
    const value = JSON.parse(Buffer.from(file.contents, "base64"));
    mutate(value);
    file.contents = Buffer.from(JSON.stringify(value)).toString("base64");
    await assert.rejects(publish(h.github, context, h.payload), /patch bump/);
    assert.equal(h.state.published.length, 0);
  }
});

test("publication accepts patch bumps and validates their signed generated commit", async () => {
  for (const indexes of [[0], [1], [0, 1]]) {
    const h = harness();
    const original = { ...h.contents };
    const changed = { ...original };
    for (const index of indexes) {
      const path = INPUTS[index * 2 + 1];
      const lock = JSON.parse(changed[path]);
      lock.packages["node_modules/example"] = { version: "1.0.1" };
      changed[path] = JSON.stringify(lock);
    }
    const prepared = bumpPackageInputs(original, changed);
    const encoded = (value) => ({
      data: { type: "file", encoding: "base64", content: Buffer.from(value).toString("base64") },
    });
    h.github.rest.repos.getContent = async ({ path, ref }) =>
      encoded(
        path === PROVENANCE ? original[path] : (ref === base ? original : ref === head ? changed : prepared)[path],
      );
    const artifacts = {
      ...prepared,
      [PATCH]: codingDependencyPatch(
        original[PATCH],
        JSON.parse(original[UPSTREAM]),
        {
          packageJson: original[MANIFESTS[1]],
          shrinkwrap: original[INPUTS[3]],
        },
        { packageJson: prepared[MANIFESTS[1]], shrinkwrap: prepared[INPUTS[3]] },
      ),
      [PROVENANCE]: JSON.stringify(updateProvenance(provenance, prepared[MANIFESTS[1]], prepared[INPUTS[3]])),
      [CHECKSUMS]: packagePaths(...MANIFESTS.map((path) => JSON.parse(prepared[path])))
        .sort()
        .map((path) => `${"a".repeat(64)}  ${path}\n`)
        .join(""),
      [NIX_HASHES]: Buffer.from(
        h.payload.files.find((file) => file.path === NIX_HASHES).contents,
        "base64",
      ).toString(),
    };
    h.payload.files = generatedPaths().map((path) => ({
      path,
      contents: Buffer.from(artifacts[path]).toString("base64"),
    }));
    prepared[PATCH] = artifacts[PATCH];
    h.state.files = indexes.map((index) => ({ filename: INPUTS[index * 2 + 1], status: "modified" }));
    await publish(h.github, context, h.payload);
    assert.deepEqual(await dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits), [commit]);
    prepared[PATCH] = `${artifacts[PATCH]}\n`;
    await assert.rejects(
      dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits),
      /coding dependency patch unexpectedly/,
    );
    prepared[PATCH] = artifacts[PATCH];
    prepared[MANIFESTS[indexes[0]]] = JSON.stringify({
      ...JSON.parse(prepared[MANIFESTS[indexes[0]]]),
      scripts: { build: "untrusted" },
    });
    await assert.rejects(
      dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits),
      /more than the package patch version/,
    );
  }
});

test("publication rejects a changed reconstruction patch before creating a commit", async () => {
  const h = harness();
  h.payload.files.find((file) => file.path === PATCH).contents = Buffer.from(`${codingFixture.patch}\n`).toString(
    "base64",
  );
  await assert.rejects(publish(h.github, context, h.payload), /coding dependency patch differs/);
  assert.equal(h.state.published.length, 0);
});

test("publication and prepared-commit inspection read large patches through their pinned blob", async () => {
  const h = harness();
  const patch = `${codingFixture.patch}diff --git a/large.txt b/large.txt\n${" ".repeat(1024 * 1024)}\n`;
  const file = policyFileHarness(patch, true);
  h.contents[PATCH] = patch;
  h.payload.files.find((entry) => entry.path === PATCH).contents = Buffer.from(patch).toString("base64");
  const getContent = h.github.rest.repos.getContent;
  const reads = [];
  h.github.rest.repos.getContent = async (request) => {
    if (request.path !== PATCH) return getContent(request);
    reads.push(request);
    return { data: file.metadata };
  };
  const blobs = [];
  h.github.rest.git.getBlob = async (request) => {
    blobs.push(request);
    return { data: file.blob };
  };
  await publish(h.github, context, h.payload);
  assert.deepEqual(await dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits), [commit]);
  assert.deepEqual(
    reads.map(({ ref }) => ref),
    [base, generated, base],
  );
  assert.deepEqual(
    blobs,
    reads.map(() => ({ ...context.repo, file_sha: file.metadata.sha })),
  );
  file.blob.content = Buffer.from("different bytes").toString("base64");
  await assert.rejects(
    dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits),
    /Invalid blob content/,
  );
});

test("npm refresh emits a reconstruction patch for the prepared coding dependency inputs", () => {
  const { readFileSync, chmodSync } = require("node:fs");
  const directory = mkdtempSync(join(tmpdir(), "coding-dependency-refresh-"));
  const source = join(directory, "source");
  const bin = join(directory, "bin");
  const output = join(directory, "artifacts.json");
  const git = (...args) => execFileSync("git", ["-C", source, ...args], { encoding: "utf8" }).trim();
  try {
    mkdirSync(source);
    mkdirSync(bin);
    const baseline = {
      [MANIFESTS[0]]: JSON.stringify(manifest),
      [INPUTS[1]]: fixtureLock(manifest),
      [`${CODING}/package.json`]: JSON.stringify(coding),
      [`${CODING}/npm-shrinkwrap.json`]: fixtureLock(coding),
      [PATCH]: codingFixture.patch,
      [UPSTREAM]: JSON.stringify(codingFixture.upstream),
      [PROVENANCE]: JSON.stringify(provenance),
      [NIX_HASHES]: `source=sha256-${hash("old", "base64")}\nnpm_deps=sha256-${hash("deps", "base64")}\n`,
      [CHECKSUMS]: "old\n",
      [`${ROOT}/scripts/verify-coding-upstream.mjs`]: "",
      [`${ROOT}/scripts/verify-openclaw-overlay.mjs`]: "",
    };
    for (const [path, contents] of Object.entries(baseline)) {
      mkdirSync(join(source, path, ".."), { recursive: true });
      writeFileSync(join(source, path), contents);
    }
    writeFileSync(join(source, ".gitignore"), "node_modules/\npackages/\n");
    git("init", "--quiet");
    git("config", "user.name", "Test");
    git("config", "user.email", "test@example.invalid");
    git("add", ".");
    git("commit", "--quiet", "-m", "baseline");
    const baseSha = git("rev-parse", "HEAD");
    writeFileSync(
      join(source, `${CODING}/package.json`),
      JSON.stringify({ ...coding, devDependencies: { ...coding.devDependencies, example: "1.0.1" } }),
    );
    git("commit", "--quiet", "-am", "dependency update");
    const revision = git("rev-parse", "HEAD");
    writeFileSync(
      join(bin, "npm"),
      `#!${process.execPath}\nconst fs=require('node:fs'),p=require('node:path');
if(process.argv[2]==='--version') console.log('11.19.1');
else if(process.argv[2]==='pack') {const m=JSON.parse(fs.readFileSync('package.json'));fs.writeFileSync(p.join(process.argv[4],m.name.slice(1).replace('/','-')+'-'+m.version+'.tgz'),JSON.stringify(m));}\n`,
    );
    chmodSync(join(bin, "npm"), 0o755);
    execFileSync(
      process.execPath,
      [join(__dirname, "refresh-dependency-artifacts.cjs"), source, "376", revision, baseSha, output],
      { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, stdio: "pipe" },
    );
    const payload = JSON.parse(readFileSync(output, "utf8"));
    const files = Object.fromEntries(
      payload.files.map(({ path, contents }) => [path, Buffer.from(contents, "base64").toString()]),
    );
    assert.equal(JSON.parse(files[`${CODING}/package.json`]).version, "1.0.1");
    assert.equal(
      files[PATCH],
      codingDependencyPatch(
        codingFixture.patch,
        codingFixture.upstream,
        {
          packageJson: baseline[`${CODING}/package.json`],
          shrinkwrap: baseline[`${CODING}/npm-shrinkwrap.json`],
        },
        { packageJson: files[`${CODING}/package.json`], shrinkwrap: files[`${CODING}/npm-shrinkwrap.json`] },
      ),
    );
    assert.notEqual(files[PATCH], codingFixture.patch);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("preparation inspects only a current signed same-repository npm update", async () => {
  const h = harness();
  assert.equal((await inspect(h.github, context, 1, head)).pull.head.sha, head);
  for (const change of [
    { user: owner },
    { draft: true },
    { state: "closed" },
    { head: { ...pull.head, sha: base } },
    { head: { ...pull.head, repo: { full_name: "fork/repo" } } },
  ]) {
    h.state.pull = { ...pull, ...change };
    await assert.rejects(inspect(h.github, context, 1, head));
  }
  h.state.pull = pull;
  await assert.rejects(inspect(h.github, { ...context, ref: "refs/heads/feature" }, 1, head));
  h.state.files.push({ filename: "src/plugin.ts", status: "modified" });
  await assert.rejects(inspect(h.github, context, 1, head), /only accepts/);
  h.state.files = [{ filename: INPUTS[0], status: "renamed" }];
  await assert.rejects(inspect(h.github, context, 1, head), /only accepts/);
  h.state.files = [{ filename: INPUTS[0], status: "modified" }];
  h.state.commits[0].commit.verification.verified = false;
  await assert.rejects(inspect(h.github, context, 1, head), /signed/);
});

test("a signed preparation commit may only follow signed Dependabot commits and modify generated files", async () => {
  const h = harness();
  const prepared = {
    sha: generated,
    author: actions,
    commit: {
      verification: { verified: true },
      message: `Regenerate dependency artifacts [dependabot skip]\n\nDependabot-Head: ${head}`,
    },
  };
  const updated = { ...pull, head: { ...pull.head, sha: generated } };
  assert.deepEqual(await dependencyCommits(h.github, context.repo, updated, [commit, prepared]), [commit]);
  assert.deepEqual(await dependencyCommits(h.github, context.repo, updated, [commit, { ...prepared, author: owner }]), [
    commit,
  ]);
  assert.deepEqual(
    await dependencyCommits(h.github, context.repo, updated, [commit, { ...prepared, author: releaseApp }]),
    [commit],
  );
  for (const invalid of [
    { ...prepared, author: { login: "stranger", id: 200 } },
    { ...prepared, author: { login: "github-actions[bot]", id: 200 } },
    { ...prepared, author: { ...releaseApp, id: 200 } },
    { ...prepared, commit: { ...prepared.commit, verification: { verified: false } } },
    { ...prepared, commit: { ...prepared.commit, message: "unrelated commit" } },
    { ...prepared, commit: { ...prepared.commit, message: `Unrelated [dependabot skip]\n\nDependabot-Head: ${head}` } },
    { ...prepared, commit: { ...prepared.commit, message: `${prepared.commit.message}\n[skip ci]` } },
    { ...prepared, commit: { ...prepared.commit, message: prepared.commit.message.replace(head, base) } },
  ])
    await assert.rejects(dependencyCommits(h.github, context.repo, updated, [commit, invalid]));
  h.state.generated.files = [{ filename: "src/plugin.ts", status: "modified" }];
  await assert.rejects(dependencyCommits(h.github, context.repo, updated, [commit, prepared]), /outside/);
  h.state.generated.files = [{ filename: PROVENANCE, status: "removed" }];
  await assert.rejects(dependencyCommits(h.github, context.repo, updated, [commit, prepared]), /outside/);
  h.state.generated.parents = [{ sha: base }];
  await assert.rejects(dependencyCommits(h.github, context.repo, updated, [commit, prepared]), /outside/);
  h.state.generated = { parents: [{ sha: head }], files: [{ filename: PROVENANCE, status: "modified" }] };
  h.github.graphql = async () => ({
    repository: { object: { signature: { isValid: true, wasSignedByGitHub: false } } },
  });
  await assert.rejects(dependencyCommits(h.github, context.repo, updated, [commit, prepared]), /signed by GitHub/);
});

test("preparation dispatches once per head and does not intercept action updates", async () => {
  const h = harness();
  const core = { info() {} };
  assert.equal(await requestPreparation(h.github, context, pull, core), true);
  assert.equal(h.state.dispatches[0].inputs.expected_head, head);
  h.state.runs.push({ display_title: `Prepare dependencies #1 at ${head}`, conclusion: "failure" });
  await requestPreparation(h.github, context, pull, core);
  assert.equal(h.state.dispatches.length, 1);
  h.state.files = [{ filename: ".github/workflows/ci.yml" }];
  assert.equal(await requestPreparation(h.github, context, pull, core), false);
});

test("publication limits files and uses expectedHeadOid for an atomic update", async () => {
  const h = harness();
  assert.equal(await publish(h.github, context, h.payload), generated);
  assert.equal(h.state.published[0].input.expectedHeadOid, head);
  assert.deepEqual(h.state.published[0].input.fileChanges.additions, h.payload.files);
});

test("preparation publishes only the commit with a scoped App client", async () => {
  const h = harness();
  h.github.graphql = async () => assert.fail("The default token must not publish the prepared commit");
  const publisher = {
    graphql: async (query, input) => {
      assert.match(query, /^mutation/);
      assert.equal(input.input.expectedHeadOid, head);
      h.state.pull.head.sha = generated;
      h.state.commits.push({ sha: generated });
      return { createCommitOnBranch: { commit: { oid: generated } } };
    },
  };
  assert.equal(await publish(h.github, context, h.payload, publisher), generated);
});

test("preparation App token is limited to this repository's contents", () => {
  const { readFileSync } = require("node:fs");
  const YAML = require("yaml");
  const job = YAML.parse(readFileSync(resolve(__dirname, "../workflows/dependabot-preparation.yml"), "utf8")).jobs
    .publish;
  assert.equal(job.environment, "release-automation");
  assert.equal(job.if, "github.ref == 'refs/heads/main'");
  assert.equal(job.permissions.contents, "read");
  const token = job.steps.find((step) => step.name === "Scoped Release App token");
  assert.match(token.uses, /^actions\/create-github-app-token@[0-9a-f]{40}$/);
  assert.deepEqual(Object.keys(token.with).sort(), [
    "client-id",
    "owner",
    "permission-contents",
    "private-key",
    "repositories",
  ]);
  assert.equal(token.with["permission-contents"], "write");
  assert.equal(token.with.repositories, "${{ github.event.repository.name }}");
  const publishStep = job.steps.find((step) => step.name === "Publish generated files");
  assert.equal(publishStep.env.APP_TOKEN, "${{ steps.app.outputs.token }}");
  assert.match(publishStep.with.script, /getOctokit\(process\.env\.APP_TOKEN\)/);
});

test("publication waits for lagging PR metadata and commit lists", async () => {
  const h = harness();
  const pauses = [];
  h.github.rest.git.getRef = async () => ({ data: { object: { sha: pauses.length ? generated : head } } });
  await waitForPublishedHead(h.github, context.repo, pull, generated, async (ms) => {
    pauses.push(ms);
    h.state.pull = { ...pull, head: { ...pull.head, sha: generated } };
    if (pauses.length === 2) h.state.commits.push({ sha: generated });
  });
  assert.deepEqual(pauses, [2000, 2000]);
});

test("publication rejects genuine branch changes without retrying", async () => {
  for (const mutate of [
    (h) => {
      h.state.pull.head.sha = base;
    },
    (h) => {
      h.state.pull.state = "closed";
    },
    (h) => {
      h.state.pull.base.sha = head;
    },
    (h) => {
      h.github.rest.git.getRef = async () => ({ data: { object: { sha: base } } });
    },
  ]) {
    const h = harness();
    mutate(h);
    let sleeps = 0;
    await assert.rejects(
      waitForPublishedHead(h.github, context.repo, pull, generated, async () => {
        sleeps++;
      }),
      /PR changed/,
    );
    assert.equal(sleeps, 0);
  }
});

test("publication stops waiting after a bounded metadata delay", async () => {
  const h = harness();
  let sleeps = 0;
  await assert.rejects(
    waitForPublishedHead(h.github, context.repo, pull, generated, async () => {
      sleeps++;
    }),
    /not yet visible/,
  );
  assert.equal(sleeps, 9);
});

for (const [name, mutate] of [
  [
    "head race",
    (h) => {
      h.state.pull.head.sha = generated;
    },
  ],
  [
    "base race",
    (h) => {
      h.state.pull.base.sha = generated;
    },
  ],
  [
    "extra file",
    (h) => {
      h.payload.files.push({ path: ".github/workflows/main.yml", contents: "" });
    },
  ],
  [
    "duplicate file",
    (h) => {
      h.payload.files[0] = h.payload.files[1];
    },
  ],
  [
    "source provenance rewrite",
    (h) => {
      h.payload.files[0].contents = Buffer.from(JSON.stringify({ ...provenance, "src/index.ts": "changed" })).toString(
        "base64",
      );
    },
  ],
  [
    "incorrect checksum",
    (h) => {
      h.payload.files[1].contents = Buffer.from("wrong").toString("base64");
    },
  ],
  [
    "checksum entries for unknown packages",
    (h) => {
      h.payload.files[1].contents = Buffer.from(
        `${"9".repeat(64)}  packages/owner-unknown-9.9.9.tgz\n${"8".repeat(64)}  packages/owner-coding-1.0.0.tgz\n`,
      ).toString("base64");
    },
  ],
  [
    "malformed Nix source hash",
    (h) => {
      h.payload.files[2].contents = Buffer.from(
        `source=sha256-untrusted\nnpm_deps=sha256-${hash("deps", "base64")}\n`,
      ).toString("base64");
    },
  ],
  [
    "extra Nix hash field",
    (h) => {
      h.payload.files[2].contents = Buffer.from(
        `${Buffer.from(h.payload.files[2].contents, "base64")}extra=value\n`,
      ).toString("base64");
    },
  ],
  [
    "an unclassified update",
    (h) => {
      h.state.commits[0].commit.message = "Bump example";
    },
  ],
]) {
  test(`publication rejects ${name}`, async () => {
    const h = harness();
    mutate(h);
    await assert.rejects(publish(h.github, context, h.payload));
    assert.equal(h.state.published.length, 0);
  });
}

test("coding-agent dependency updates dispatch preparation and retain both checksum pins", async () => {
  const h = harness();
  h.state.files = [`${CODING}/package.json`, `${CODING}/npm-shrinkwrap.json`].map((filename) => ({
    filename,
    status: "modified",
  }));
  assert.equal(await requestPreparation(h.github, context, pull, { info() {} }), true);
  assert.equal(h.state.dispatches.length, 1);
  await inspect(h.github, context, 1, head);
  assert.equal(await publish(h.github, context, h.payload), generated);
  const checksums = h.payload.files.find((file) => file.path === CHECKSUMS);
  assert.match(Buffer.from(checksums.contents, "base64").toString(), /owner-coding-1\.0\.0\.tgz/);
});

test("checksum inventory rejects missing, duplicate, substituted, and malformed package pins", async () => {
  const paths = packagePaths(manifest, coding);
  const valid = paths.map((path) => `${"a".repeat(64)}  ${path}\n`).join("");
  assert.doesNotThrow(() => validateChecksums(valid, paths));
  for (const invalid of [
    `${valid.split("\n").slice(0, 1).join("\n")}\n`,
    valid.replace(paths[1], paths[0]),
    valid.replace(paths[1], "packages/owner-untrusted-1.0.0.tgz"),
    valid.replace(/^a/, "z"),
  ]) {
    const h = harness();
    h.payload.files.find((file) => file.path === CHECKSUMS).contents = Buffer.from(invalid).toString("base64");
    await assert.rejects(publish(h.github, context, h.payload), /checksum/);
    assert.equal(h.state.published.length, 0);
  }
  assert.throws(() => packagePaths(manifest), /inventory/);
});

test("coding-agent dependency preparation still rejects script changes", async () => {
  const h = harness();
  const original = h.github.rest.repos.getContent;
  h.github.rest.repos.getContent = async (args) =>
    args.path === MANIFESTS[1] && args.ref === head
      ? {
          data: {
            type: "file",
            encoding: "base64",
            content: Buffer.from(JSON.stringify({ ...coding, scripts: { build: "untrusted" } })).toString("base64"),
          },
        }
      : original(args);
  await assert.rejects(inspect(h.github, context, 1, head), /Non-dependency/);
});

test("generated artifact commits allow Dependabot rebasing and the new bot head gets fresh pins", async () => {
  const h = harness();
  const core = { info() {} };
  await requestPreparation(h.github, context, h.state.pull, core);
  await publish(h.github, context, h.payload);
  assert.deepEqual(h.state.published[0].input.message, {
    headline: "Regenerate dependency artifacts [dependabot skip]",
    body: `Dependabot-Head: ${head}`,
  });
  assert.deepEqual(await dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits), [commit]);
  h.state.runs.push({ display_title: `Prepare dependencies #1 at ${head}`, conclusion: "success" });
  const updatedHead = "d".repeat(40);
  const updatedBase = "e".repeat(40);
  h.state.pull = { ...pull, head: { ...pull.head, sha: updatedHead }, base: { ...pull.base, sha: updatedBase } };
  h.state.commits = [{ ...commit, sha: updatedHead }];
  h.state.files = INPUTS.slice(0, 2).map((filename) => ({ filename, status: "modified" }));
  const current = { ...context, sha: updatedBase };
  await requestPreparation(h.github, current, h.state.pull, core);
  assert.deepEqual(h.state.dispatches.at(-1).inputs, { number: "1", expected_head: updatedHead });
  await assert.rejects(publish(h.github, current, h.payload), /current same-repository/);
  const payload = { ...h.payload, head: updatedHead, base: updatedBase };
  payload.files = payload.files.map((file) =>
    file.path === NIX_HASHES
      ? {
          ...file,
          contents: Buffer.from(
            `source=sha256-${hash("updated root archive", "base64")}\nnpm_deps=sha256-${hash("updated dependencies", "base64")}\n`,
          ).toString("base64"),
        }
      : file.path === CHECKSUMS
        ? {
            ...file,
            contents: Buffer.from(
              packagePaths(manifest, coding)
                .sort()
                .map((path) => `${hash(`updated ${path}`)}  ${path}\n`)
                .join(""),
            ).toString("base64"),
          }
        : file,
  );
  await publish(h.github, current, payload);
  const published = h.state.published.at(-1).input;
  assert.equal(published.branch.branchName, pull.head.ref);
  assert.equal(published.expectedHeadOid, updatedHead);
  assert.deepEqual(published.fileChanges.additions, payload.files);
});

const { DOCKERFILE, dockerProvenance } = require("./docker-provenance.cjs");
const dockerBefore = `FROM node:22-bookworm-slim@sha256:${"1".repeat(64)}\nRUN echo unchanged\n`;
const dockerAfter = dockerBefore.replace("1".repeat(64), "2".repeat(64));
const dockerBaseline = { ...provenance, "e2e/Dockerfile.base": hash(dockerBefore) };
// router.patch pins the e2e base image digest over the pristine upstream FROM line.
const dockerPristine = "FROM node:22-bookworm-slim\nRUN echo unchanged\n";
const dockerPatch = (() => {
  const directory = mkdtempSync(join(tmpdir(), "docker-patch-fixture-"));
  const git = (...args) => execFileSync("git", ["-C", directory, ...args], { encoding: "utf8" });
  try {
    git("init", "--quiet", "--object-format=sha1");
    mkdirSync(join(directory, "e2e"));
    writeFileSync(join(directory, "e2e/Dockerfile.base"), dockerPristine);
    git("add", ".");
    const tree = git("write-tree").trim();
    writeFileSync(join(directory, "e2e/Dockerfile.base"), dockerBefore);
    git("add", ".");
    return git("diff", "--cached", "--binary", "--no-color", "--abbrev=7", "--unified=1", "--src-prefix=a/", "--dst-prefix=b/", tree);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
})();
const dockerFixture = {
  patch: `${codingFixture.patch}${dockerPatch}`,
  upstream: { files: { ...codingFixture.upstream.files, "e2e/Dockerfile.base": hash(dockerPristine) } },
};
const dockerArtifacts = {
  [PROVENANCE]: `${JSON.stringify(dockerProvenance(dockerBefore, dockerAfter, dockerBaseline), null, 2)}\n`,
  [PATCH]: codingDockerPatch(dockerFixture.patch, dockerFixture.upstream, dockerBefore, dockerAfter),
};

function dockerHarness() {
  const h = harness();
  h.state.files = [{ filename: DOCKERFILE, status: "modified" }];
  h.payload.files = [PROVENANCE, PATCH].map((path) => ({
    path,
    contents: Buffer.from(dockerArtifacts[path]).toString("base64"),
  }));
  const published = (path) =>
    Buffer.from(h.payload.files.find((file) => file.path === path).contents, "base64").toString();
  h.github.rest.git.getTree = async () => ({
    data: { truncated: false, tree: [DOCKERFILE, PROVENANCE].map((path) => ({ path, type: "blob", mode: "100644" })) },
  });
  const getContent = h.github.rest.repos.getContent;
  h.github.rest.repos.getContent = async (args) => {
    let value;
    if (args.path === DOCKERFILE) value = args.ref === base ? dockerBefore : dockerAfter;
    if (args.path === PROVENANCE) value = args.ref === generated ? published(PROVENANCE) : JSON.stringify(dockerBaseline);
    if (args.path === PATCH) value = args.ref === generated ? published(PATCH) : dockerFixture.patch;
    if (args.path === UPSTREAM) value = JSON.stringify(dockerFixture.upstream);
    return value === undefined
      ? getContent(args)
      : {
          data: { type: "file", encoding: "base64", content: Buffer.from(value).toString("base64") },
        };
  };
  return h;
}

test("Docker digest updates prepare only provenance and the base image patch section", async () => {
  const h = dockerHarness();
  assert.equal(await requestPreparation(h.github, context, h.state.pull, { info() {} }), true);
  assert.deepEqual((await inspect(h.github, context, 1, head)).paths, [PROVENANCE, PATCH]);
  assert.notEqual(dockerArtifacts[PATCH], dockerFixture.patch);
  assert.ok(dockerArtifacts[PATCH].includes(`+FROM node:22-bookworm-slim@sha256:${"2".repeat(64)}`));
  assert.equal(await publish(h.github, context, h.payload), generated);
  h.state.files.push(...[PROVENANCE, PATCH].map((filename) => ({ filename, status: "modified" })));
  assert.deepEqual(await dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits), [commit]);
});

test("Docker preparation rejects source edits, tag changes, malformed and ambiguous pins", () => {
  for (const after of [
    dockerBefore,
    dockerAfter.replace("22-bookworm", "26-bookworm"),
    dockerAfter.replace("echo unchanged", "curl attacker"),
    dockerAfter.replace("2".repeat(64), "2".repeat(63)),
    dockerAfter.replace("2".repeat(64), "G".repeat(64)),
    dockerAfter.replace("FROM node", "FROM attacker/node"),
    dockerAfter.replace("FROM node", "FROM \\\nnode"),
    `${dockerAfter}FROM node:22-bookworm-slim@sha256:${"3".repeat(64)}\n`,
    dockerAfter.replace("@sha256:", "@sha512:"),
  ])
    assert.throws(() => dockerProvenance(dockerBefore, after, dockerBaseline));
  assert.throws(() => dockerProvenance(dockerBefore, dockerAfter, provenance), /baseline provenance/);
});

test("Docker publication rejects unrelated provenance and artifacts, mixed inputs and stale identity", async () => {
  for (const mutate of [
    (h) => {
      h.payload.files[1].contents = Buffer.from(dockerFixture.patch).toString("base64");
    },
    (h) => {
      h.payload.files.pop();
    },
    (h) => {
      h.payload.files[0].contents = Buffer.from(
        JSON.stringify({ ...dockerBaseline, "src/index.ts": "forged" }),
      ).toString("base64");
    },
    (h) => {
      h.payload.files.push({ path: CHECKSUMS, contents: "" });
    },
    (h) => {
      h.state.files.push({ filename: INPUTS[0], status: "modified" });
    },
    (h) => {
      h.state.files[0].status = "renamed";
    },
    (h) => {
      h.github.rest.git.getTree = async () => ({
        data: { tree: [{ path: DOCKERFILE, type: "blob", mode: "100755" }] },
      });
    },
    (h) => {
      h.github.rest.git.getTree = async () => ({ data: { truncated: true, tree: [] } });
    },
    (h) => {
      h.state.pull.base.sha = generated;
    },
    (h) => {
      h.state.pull.head.sha = generated;
    },
    (h) => {
      h.state.commits[0].commit.verification.verified = false;
    },
  ]) {
    const h = dockerHarness();
    mutate(h);
    await assert.rejects(publish(h.github, context, h.payload));
    assert.equal(h.state.published.length, 0);
  }
});

test("signed Docker preparation commits cannot rewrite unrelated provenance or package pins", async () => {
  for (const mutate of [
    (h) => {
      h.payload.files[0].contents = Buffer.from(JSON.stringify(dockerBaseline)).toString("base64");
    },
    (h) => {
      h.payload.files[1].contents = Buffer.from(`${dockerArtifacts[PATCH]}\n`).toString("base64");
    },
    (h) => {
      h.state.generated.files.push({ filename: CHECKSUMS, status: "modified" });
    },
    (h) => {
      h.state.generated.files = h.state.generated.files.filter((file) => file.filename !== PATCH);
    },
  ]) {
    const h = dockerHarness();
    await publish(h.github, context, h.payload);
    h.state.files.push(...[PROVENANCE, PATCH].map((filename) => ({ filename, status: "modified" })));
    mutate(h);
    await assert.rejects(dependencyCommits(h.github, context.repo, h.state.pull, h.state.commits));
  }
});

test("Docker refresh emits only the verified provenance and patch section without running package or Docker commands", () => {
  const { readFileSync } = require("node:fs");
  const { refresh } = require("./refresh-dependency-artifacts.cjs");
  const directory = mkdtempSync(join(tmpdir(), "docker-preparation-"));
  const output = join(tmpdir(), `docker-preparation-${process.pid}.json`);
  const git = (...args) =>
    execFileSync("git", args, { cwd: directory, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  try {
    for (const [path, value] of [
      [DOCKERFILE, dockerBefore],
      [PROVENANCE, JSON.stringify(dockerBaseline)],
      [PATCH, dockerFixture.patch],
      [UPSTREAM, JSON.stringify(dockerFixture.upstream)],
    ]) {
      mkdirSync(join(directory, path, ".."), { recursive: true });
      writeFileSync(join(directory, path), value);
    }
    git("init");
    git("config", "user.email", "test@example.invalid");
    git("config", "user.name", "Test");
    git("add", ".");
    git("commit", "-m", "baseline");
    const baseline = git("rev-parse", "HEAD");
    writeFileSync(join(directory, DOCKERFILE), dockerAfter);
    git("commit", "-am", "digest update");
    const revision = git("rev-parse", "HEAD");
    refresh(directory, 193, revision, baseline, output);
    const payload = JSON.parse(readFileSync(output));
    assert.deepEqual(payload, {
      number: 193,
      head: revision,
      base: baseline,
      files: [PROVENANCE, PATCH].map((path) => ({
        path,
        contents: Buffer.from(dockerArtifacts[path]).toString("base64"),
      })),
    });
    assert.equal(git("status", "--porcelain"), "");
  } finally {
    rmSync(directory, { recursive: true, force: true });
    rmSync(output, { force: true });
  }
});

test("npm refresh rejects an unexpected packaging client before changing files", () => {
  const { readFileSync, chmodSync, existsSync } = require("node:fs");
  const directory = mkdtempSync(join(tmpdir(), "npm-preparation-version-"));
  const source = join(directory, "source");
  const bin = join(directory, "bin");
  const output = join(directory, "artifacts.json");
  const git = (...args) => execFileSync("git", args, { cwd: source, encoding: "utf8" }).trim();
  try {
    mkdirSync(source);
    mkdirSync(bin);
    writeFileSync(join(bin, "npm"), '#!/bin/sh\n[ "$1" = "--version" ] || exit 99\nprintf "11.9.0\\n"\n');
    chmodSync(join(bin, "npm"), 0o755);
    git("init", "--quiet");
    git("config", "user.email", "test@example.invalid");
    git("config", "user.name", "Test");
    mkdirSync(join(source, ROOT));
    writeFileSync(join(source, MANIFESTS[0]), JSON.stringify(manifest));
    git("add", ".");
    git("commit", "--quiet", "-m", "baseline");
    const baseline = git("rev-parse", "HEAD");
    const updated = JSON.stringify({ ...manifest, devDependencies: { ...manifest.devDependencies, example: "1.0.1" } });
    writeFileSync(join(source, MANIFESTS[0]), updated);
    git("commit", "--quiet", "-am", "dependency update");
    const revision = git("rev-parse", "HEAD");
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [join(__dirname, "refresh-dependency-artifacts.cjs"), source, "285", revision, baseline, output],
          { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, stdio: "pipe" },
        ),
      (error) => error.stderr.toString().includes("Dependency preparation requires npm 11.19.1"),
    );
    assert.equal(git("status", "--porcelain"), "");
    assert.equal(readFileSync(join(source, MANIFESTS[0]), "utf8"), updated);
    assert.equal(existsSync(output), false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

function policyFileHarness(text, large = false) {
  const bytes = Buffer.from(text);
  const sha = execFileSync("git", ["hash-object", "--stdin"], { input: bytes, encoding: "utf8" }).trim();
  const blob = { sha, size: bytes.length, encoding: "base64", content: bytes.toString("base64") };
  const metadata = { ...blob, type: "file", ...(large ? { encoding: "none", content: "" } : {}) };
  const requests = [];
  const github = {
    rest: {
      repos: {
        getContent: async (request) => {
          requests.push({ operation: "contents", ...request });
          return { data: metadata };
        },
      },
      git: {
        getBlob: async (request) => {
          requests.push({ operation: "blob", ...request });
          return { data: blob };
        },
      },
    },
  };
  const run = () => readFile(github, context.repo, "package.json", head);
  return { run, github, metadata, blob, requests };
}

const policyPackage = JSON.stringify({
  scripts: { "aislop:ci": "aislop ci", "test:coverage": "vitest run --coverage" },
});

test("pinned read reads inline base64 at the exact PR head without a blob request", async () => {
  const h = policyFileHarness(policyPackage);
  h.metadata.content = `${h.metadata.content.match(/.{1,60}/g).join("\n")}\n`;
  await h.run();
  assert.deepEqual(h.requests, [
    { operation: "contents", ...context.repo, path: "package.json", ref: head },
  ]);
});

test("pinned read reads a large file by its immutable blob and evaluates its trailing contents", async () => {
  const h = policyFileHarness(`${" ".repeat(1024 * 1024)}${policyPackage}`, true);
  await h.run();
  assert.deepEqual(h.requests, [
    { operation: "contents", ...context.repo, path: "package.json", ref: head },
    { operation: "blob", ...context.repo, file_sha: h.metadata.sha },
  ]);
  assert.equal(await h.run(), `${" ".repeat(1024 * 1024)}${policyPackage}`);
});

test("pinned read rejects non-files and malformed contents metadata before blob lookup", async () => {
  for (const metadata of [
    null,
    [],
    { type: "dir" },
    { type: "symlink" },
    { type: "file", encoding: "none", submodule_git_url: "https://example.invalid/repo" },
    { type: "file", encoding: "none", target: "package.json" },
    { type: "file", encoding: "none", sha: "not-a-sha", size: 2, content: "" },
    { type: "file", encoding: "none", sha: head, size: -1, content: "" },
    { type: "file", encoding: "none", sha: head, size: "2", content: "" },
    { type: "file", encoding: "none", sha: head, size: 2, content: "unexpected" },
    { type: "file", encoding: "base64", content: null },
    { type: "file", encoding: "base64", content: "!!!" },
    { type: "file", encoding: "utf-8", content: policyPackage },
  ]) {
    const h = policyFileHarness(policyPackage);
    h.github.rest.repos.getContent = async () => ({ data: metadata });
    await assert.rejects(h.run, /Not a regular file|Invalid file/);
    assert.deepEqual(h.requests, []);
  }
});

test("pinned read rejects malformed or mismatched blobs instead of accepting omitted file contents", async () => {
  for (const mutate of [
    (blob) => {
      blob.sha = base;
    },
    (blob) => {
      blob.size += 1;
    },
    (blob) => {
      blob.encoding = "none";
    },
    (blob) => {
      blob.content = undefined;
    },
    (blob) => {
      blob.content += "!";
    },
    (blob) => {
      blob.content = Buffer.from("x").toString("base64");
    },
    (blob) => {
      blob.content = Buffer.from(policyPackage.replace("aislop ci", "aislop xx")).toString("base64");
    },
  ]) {
    const h = policyFileHarness(policyPackage, true);
    mutate(h.blob);
    await assert.rejects(h.run, /Invalid (?:blob|file)/);
    assert.equal(h.requests.length, 2);
  }
  const h = policyFileHarness(policyPackage, true);
  h.github.rest.git.getBlob = async () => ({ data: null });
  await assert.rejects(h.run, /Invalid blob metadata/);
});

test("pinned read propagates content and blob retrieval failures without fallback or success", async () => {
  for (const operation of ["getContent", "getBlob"]) {
    const h = policyFileHarness(policyPackage, true);
    const failure = new Error("GitHub request failed");
    h.github.rest[operation === "getContent" ? "repos" : "git"][operation] = async () => {
      throw failure;
    };
    await assert.rejects(h.run, (error) => error === failure);
    assert.equal(h.requests.length, operation === "getContent" ? 0 : 1);
  }
});

test("PR validation limits Dependabot integrations PRs to dependency inputs and generated artifacts", async () => {
  const messages = [];
  const core = { info: (message) => messages.push(message) };
  const validate = (h, user = bot) =>
    validatePullRequest(h.github, { ...context, payload: { pull_request: { ...h.state.pull, user } } }, core);
  const h = harness();
  await validate(h, owner);
  await validate(h);
  assert.match(messages.at(-1), /awaiting preparation/);
  await publish(h.github, context, h.payload);
  h.state.files = [...h.state.files, ...h.state.generated.files];
  await validate(h);
  assert.match(messages.at(-1), /prepared/);
  for (const mutate of [
    (state) => state.files.push({ filename: `${ROOT}/src/index.ts`, status: "modified" }),
    (state) => (state.files[0].status = "added"),
    (state) => (state.files = [{ filename: PROVENANCE, status: "modified" }]),
  ]) {
    const changed = harness();
    mutate(changed.state);
    await assert.rejects(validate(changed), /outside its allowed set/);
  }
  const untrusted = harness();
  untrusted.state.commits.push({ ...commit, sha: generated, author: owner });
  untrusted.state.pull.head.sha = generated;
  await assert.rejects(validate(untrusted), /manual review/);
  const unrelated = harness();
  unrelated.state.files = [{ filename: "pyproject.toml", status: "modified" }];
  await validate(unrelated);
  assert.match(messages.at(-1), /no integrations changes/);
});

test("preparation retries failed runs at one head up to a bound and never duplicates active or successful runs", async () => {
  const title = `Prepare dependencies #1 at ${head}`;
  const request = async (runs) => {
    const h = harness();
    h.state.runs = runs.map(([status, conclusion]) => ({ display_title: title, status, conclusion }));
    const result = await requestPreparation(h.github, context, pull, { info() {} });
    return { result, dispatched: h.state.dispatches.length };
  };
  assert.deepEqual(await request([]), { result: true, dispatched: 1 });
  assert.deepEqual(await request([["completed", "failure"]]), { result: true, dispatched: 1 });
  assert.deepEqual(await request([["completed", "cancelled"], ["completed", "timed_out"]]), {
    result: true,
    dispatched: 1,
  });
  assert.deepEqual(await request([["completed", "failure"], ["in_progress", null]]), { result: true, dispatched: 0 });
  assert.deepEqual(await request([["queued", null]]), { result: true, dispatched: 0 });
  assert.deepEqual(await request([["completed", "success"]]), { result: true, dispatched: 0 });
  await assert.rejects(request(Array.from({ length: 3 }, () => ["completed", "failure"])), /failed 3 times/);
});

test("preparation waits for Dependabot to rebase a head that is behind its base", async () => {
  for (const docker of [false, true]) {
    const h = docker ? dockerHarness() : harness();
    h.state.ahead = 2;
    const messages = [];
    const core = { info: (message) => messages.push(message) };
    const request = docker ? requestDockerPreparation : requestPreparation;
    assert.equal(await request(h.github, context, h.state.pull, core), true);
    assert.equal(h.state.dispatches.length, 0);
    assert.match(messages.at(-1), /waiting for Dependabot to rebase onto main/);
    h.state.ahead = -1;
    await assert.rejects(request(h.github, context, h.state.pull, core), /Invalid base comparison/);
  }
});
