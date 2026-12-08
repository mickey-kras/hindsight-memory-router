const test = require("node:test");
const assert = require("node:assert/strict");
const { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const release = require("./release.cjs");
const { rulesets } = require("./release-settings.cjs");

const base = "a".repeat(40);
const sha = "b".repeat(40);
const digest = `sha256:${"c".repeat(64)}`;
const pin = { version: "0.9.2", sha: base, image: `ghcr.io/vectorize-io/hindsight:0.9.2@${digest}` };
const templateData = JSON.parse(readFileSync(".github/rulesets/protect-release-branches.json", "utf8"));
const fixtureChecks = templateData.rules.find((rule) => rule.type === "required_status_checks").parameters
  .required_status_checks;
for (const context of ["quality / container", "guard / guard", "guard", "branch-policy / branch name"]) {
  if (!fixtureChecks.some((check) => check.context === context)) fixtureChecks.push({ context, integration_id: 15368 });
}
const template = JSON.stringify(templateData);
const encode = (value) => ({
  type: "file",
  encoding: "base64",
  content: Buffer.from(`${JSON.stringify(value, null, 2)}\n`).toString("base64"),
});
const notFound = () => {
  throw Object.assign(new Error("Not found"), { status: 404 });
};
const put = (path, value) => writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
const routerImage = `ghcr.io/mickey-kras/hindsight-memory-router@${digest}`;
const routerDockerhub = `docker.io/mickeykrasilnikov/hindsight-memory-router@${digest}`;

// A committed checkout with the router image inputs and both packed integrations packages.
function checkout() {
  for (const path of ["Dockerfile", ".dockerignore", "build-requirements.txt", "requirements.txt", "LICENSE",
    "THIRD_PARTY_NOTICES.md", "writer_registry.example.json"]) writeFileSync(path, `${path}\n`);
  for (const dir of ["licenses", "memory_router"]) {
    mkdirSync(dir);
    writeFileSync(join(dir, "file"), `${dir}\n`);
  }
  mkdirSync("integrations/integrations/coding-agents", { recursive: true });
  mkdirSync("integrations/src/upstream/coding-agents", { recursive: true });
  mkdirSync("integrations/packages");
  writeFileSync("integrations/UPSTREAM_VERSION", `upstream_repo=vectorize-io/hindsight\nupstream_version=0.11.1\nupstream_commit=${base}\nupstream_path=hindsight-integrations/openclaw\n`);
  put("integrations/integrations/coding-agents/UPSTREAM.json", { source: "https://github.com/vectorize-io/hindsight", version: "0.5.1", commit: base, path: "hindsight-integrations/coding-agents" });
  put("integrations/package.json", { name: "@example/openclaw", version: "0.12.0" });
  put("integrations/src/upstream/coding-agents/package.json", { name: "@example/coding-agents", version: "0.6.0" });
  writeFileSync("integrations/packages/example-openclaw-0.12.0.tgz", "original test fixture");
  writeFileSync("integrations/packages/example-coding-agents-0.6.0.tgz", "coding test fixture");
  writeFileSync("integrations/PACKAGE_SHA256", "sums\n");
  writeFileSync("integrations/PACKAGE_NIX_HASHES", "nix\n");
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { stdio: "pipe" });
  git("init", "-q");
  git("add", "-A");
  git("commit", "-q", "-m", "fixture");
}

// A committed UI package with the publish workflow's toolchain pins.
function uiCheckout(version) {
  mkdirSync("ui", { recursive: true });
  mkdirSync(".github/workflows", { recursive: true });
  put("ui/package.json", { name: "@mickey-kras/memory-router-ui", version });
  put("ui/package-lock.json", { name: "@mickey-kras/memory-router-ui", version, lockfileVersion: 3, packages: { "": { version } } });
  writeFileSync(".github/workflows/publish.yml", "node-version: 22.23.3\nnpm install --global npm@11.19.1\n");
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { stdio: "pipe" });
  git("add", "-A");
  git("commit", "-q", "--allow-empty", "-m", "ui");
}

// The fields every schema 3 manifest carries for this checkout.
function artifacts() {
  return {
    router: { version: "0.1.0", source: release.routerSource() },
    packages: release.packageAssets(),
    integration_upstreams: release.integrationUpstreams(),
    nix_openclaw: base,
  };
}

async function fixture(fn) {
  const before = process.cwd();
  const previousId = process.env.RELEASE_APP_ID;
  const directory = mkdtempSync(join(tmpdir(), "release-test-"));
  process.chdir(directory);
  process.env.RELEASE_APP_ID = "123";
  mkdirSync(".github/rulesets", { recursive: true });
  mkdirSync("compat");
  writeFileSync(".github/rulesets/protect-release-branches.json", template);
  put("compat/hindsight.json", { channel: "latest" });
  put("release-version.json", { version: "0.1.0" });
  writeFileSync("pyproject.toml", '[project]\nversion = "0.1.0"\n');
  checkout();
  try {
    await fn();
  } finally {
    process.chdir(before);
    if (previousId === undefined) delete process.env.RELEASE_APP_ID;
    else process.env.RELEASE_APP_ID = previousId;
    rmSync(directory, { recursive: true, force: true });
  }
}

function mock() {
  const state = {
    refs: { "heads/main": { object: { type: "commit", sha: base } } },
    mainHistory: [base],
    rules: rulesets(123),
    tags: [],
    branches: [],
    calls: [],
    assets: [],
    releases: [],
    warnings: [],
    errors: [],
    comparison: { status: "ahead", total_commits: 1, commits: [{ sha }], files: [{ filename: "release.json" }] },
  };
  state.rules.push({
    name: "Enforce work branch names",
    enforcement: "active",
    conditions: { ref_name: { exclude: ["refs/heads/release/*"] } },
  });
  state.rules.forEach((rule, index) => {
    rule.id = index + 1;
  });
  const data = (value) => ({ data: value });
  const github = {
    rest: {
      repos: {
        getRepoRulesets: () => data(state.rules),
        getRepoRuleset: ({ ruleset_id }) => data(state.rules.find((rule) => rule.id === ruleset_id)),
        getLatestRelease: () => data({ tag_name: "v0.9.2", draft: false, prerelease: false }),
        listTags: () => data(state.tags),
        listBranches: () => data(state.branches),
        getCommit: () => data({ sha: base }),
        getContent: ({ path }) => {
          if (path === "compat/hindsight.json") return data(encode({ channel: "release", ...pin }));
          if (path === "release-version.json") return data(encode({ version: "0.1.0" }));
          if (path === "pyproject.toml") return data({ type: "file", encoding: "base64", content: Buffer.from('[project]\nversion = "0.1.0"\n').toString("base64") });
          if (path.startsWith("ui/")) return data({ type: "file", encoding: "base64", content: Buffer.from(state.files?.[path] ?? readFileSync(path, "utf8")).toString("base64") });
          return data(encode(state.prepared));
        },
        compareCommitsWithBasehead: ({ basehead }) => {
          if (!basehead.endsWith("...main")) return data(state.comparison);
          const from = basehead.slice(0, -"...main".length);
          if (from === state.refs["heads/main"].object.sha) return data({ status: "identical" });
          return data({ status: state.mainHistory?.includes(from) ? "ahead" : "diverged" });
        },
        getReleaseByTag: ({ tag }) => {
          const found = state.releasesByTag?.[tag] || state.release;
          return found ? data(found) : notFound();
        },
        createRelease: (args) => {
          state.calls.push("draft");
          state.release = { id: 1, ...args };
          return data(state.release);
        },
        listReleaseAssets: () => data(state.assets),
        uploadReleaseAsset: (args) => {
          state.calls.push(`asset:${args.name}`);
          if (state.failUpload) throw new Error("upload failed");
          state.assets.push({
            name: args.name,
            digest: `sha256:${createHash("sha256").update(args.data).digest("hex")}`,
          });
          return data({});
        },
        listReleases: () => data(state.releases),
        updateRelease: (args) => {
          state.calls.push("publish");
          Object.assign(state.release, args);
          return data(state.release);
        },
      },
      git: {
        getRef: ({ repo, ref }) =>
          repo === "hindsight"
            ? data({ object: { type: "commit", sha: base } })
            : state.refs[ref]
              ? data(state.refs[ref])
              : notFound(),
        getCommit: () => data({ tree: { sha: base } }),
        createTree: (args) => {
          state.calls.push("tree");
          state.tree = args.tree;
          return data({ sha });
        },
        createCommit: () => {
          state.calls.push("commit");
          return data({ sha });
        },
        createRef: ({ ref, sha: commit }) => {
          state.calls.push(ref);
          assert.equal(state.refs[ref.replace(/^refs\//, "")], undefined);
          state.refs[ref.replace(/^refs\//, "")] = { object: { type: "commit", sha: commit } };
          return data({});
        },
        deleteRef: ({ ref }) => {
          state.calls.push(`delete:${ref}`);
          if (!state.refs[ref]) throw Object.assign(new Error("Not found"), { status: 404 });
          delete state.refs[ref];
          return data({});
        },
      },
      actions: {
        listWorkflowRuns: () => data(state.runs || []),
        getWorkflowRun: ({ run_id }) => data((state.runs || []).find(run => run.id === run_id)),
        listWorkflowRunArtifacts: () => data(state.artifacts || []),
        reRunWorkflow: ({ run_id }) => { state.calls.push(`rerun:${run_id}`); return data({}); },
        reRunWorkflowFailedJobs: ({ run_id }) => { state.calls.push(`rerun-failed:${run_id}`); return data({}); },
      },
      pulls: {
        list: () => data(state.pulls || []),
        get: () => data(state.pull),
        listFiles: () => data(state.bumpFiles || [
          { filename: "release-version.json", status: "modified", additions: 1, deletions: 1,
            patch: '@@ -1,3 +1,3 @@\n {\n-  "version": "0.1.0"\n+  "version": "0.1.1"\n }' },
        ]),
        create: (args) => {
          state.calls.push(`pr:${args.head}`);
          state.pull = { number: 7, ...args, state: "open", draft: false,
            base: { ref: args.base },
            head: { ref: args.head, sha, repo: { full_name: "example/hindsight-memory-router" } } };
          state.pulls = [state.pull];
          return data(state.pull);
        },
      },
    },
    paginate: async (method, args) => (await method(args)).data,
  };
  const outputs = {};
  const summary = {
    addRaw: (value) => { state.summary = (state.summary || "") + value; return summary; },
    addHeading: () => summary,
    write: async () => {},
  };
  const core = {
    setOutput: (key, value) => {
      outputs[key] = value;
    },
    warning: (line) => state.warnings.push(line),
    error: (line) => state.errors.push(line),
    summary,
  };
  const context = {
    repo: { owner: "example", repo: "hindsight-memory-router" },
    eventName: "workflow_dispatch",
    workflow: "release",
    ref: "refs/heads/main",
    sha: base,
    runId: 5,
    payload: {},
  };
  const merge = async (args) => {
    state.calls.push(`merge:${args.number}`);
    state.merge = args;
    if (state.failMerge) throw new Error("auto-merge unavailable");
  };
  return { github, state, context, core, outputs, inspect: () => digest, merge, npm: async () => ({}), registry: async () => false };
}

function prepared(m) {
  uiCheckout("0.2.0");
  const manifest = { schema: 3, version: "0.1.0", base, preparation_run: 5, hindsight: pin, ...artifacts(),
    ui: { version: "0.2.0", source: release.uiSource("0.2.0") } };
  m.state.prepared = structuredClone(manifest);
  m.context.ref = "refs/heads/release/0.1.0";
  m.context.sha = sha;
  m.context.eventName = "push";
  m.context.workflow = "release";
  m.state.refs["heads/release/0.1.0"] = { object: { type: "commit", sha } };
  put("release.json", manifest);
  put("compat/hindsight.json", { channel: "release", ...pin });
  writeFileSync("pyproject.toml", '[project]\nversion = "0.1.0"\n');
  writeFileSync("image-digests.txt", `ghcr=${digest}\ndockerhub=${digest}\nrouter=0.1.0\n`);
  writeFileSync("sbom.cdx.json", '{"bomFormat":"CycloneDX"}\n');
  writeFileSync("mickey-kras-memory-router-ui-0.2.0.tgz", "tgz\n");
  writeFileSync("mickey-kras-memory-router-ui-0.2.0.tgz.sigstore.json", "{}\n");
  return manifest;
}

test("pins reject floating tags, mismatched versions, malformed SHAs and injected input", () => {
  assert.deepEqual(release.validatePin(pin), pin);
  for (const bad of [
    { image: "ghcr.io/vectorize-io/hindsight:latest" },
    { version: "01.9.2" },
    { sha: "main" },
    { image: pin.image.replace(":0.9.2@", ":0.9.1@") },
    { version: "0.9.2\nmalicious" },
  ]) {
    assert.throws(() => release.validatePin({ ...pin, ...bad }));
  }
});

test("latest resolves versioned image and peels annotated upstream tags", async () => {
  const m = mock();
  m.github.rest.git.getRef = async () => ({ data: { object: { type: "tag", sha } } });
  m.github.rest.git.getTag = async () => ({ data: { object: { type: "commit", sha: base } } });
  assert.deepEqual(
    await release.latestHindsight(m.github, (image) => {
      assert.equal(image, "ghcr.io/vectorize-io/hindsight:0.9.2");
      return digest;
    }),
    pin,
  );
  m.github.rest.repos.getLatestRelease = () => ({ data: { tag_name: "openclaw-v0.12.0" } });
  await assert.rejects(release.latestHindsight(m.github, m.inspect), /stable Hindsight/);
});

test("main and release PRs resolve consistently; release never queries moving upstream", () =>
  fixture(async () => {
    const m = mock();
    assert.deepEqual(await release.resolve(m), pin);
    assert.equal(m.outputs.image, pin.image);
    put("compat/hindsight.json", { channel: "release", ...pin });
    m.context.payload.pull_request = { base: { ref: "release/0.1.0" } };
    m.github.rest.repos.getLatestRelease = () => {
      throw new Error("must not query latest");
    };
    assert.deepEqual(await release.resolve(m), { channel: "release", ...pin });
    put("compat/hindsight.json", { channel: "latest" });
    await assert.rejects(release.resolve(m), /frozen/);
  }));

test("reviewed versions are independent of upstream and cannot reuse reserved branches or tags", () =>
  fixture(async () => {
    assert.equal(release.releaseVersion([], []), "0.1.0");
    assert.throws(() => release.releaseVersion([{ name: "v0.1.0" }], []), /reserved/);
    assert.throws(() => release.releaseVersion([], [{ name: "release/0.1.0" }]), /reserved/);
    for (const version of ["0.1.0-router.1", "0.1.0+build.1", "01.1.0", "main", "0.1.0\n"]) {
      put("release-version.json", { version });
      assert.throws(() => release.releaseVersion([], []), /plain/);
    }
  }));

test("latest follows component release versions, ignoring older releases and drafts", () => {
  assert.equal(release.shouldPromote("0.1.10", [{ tag_name: "v0.1.9" }]), true);
  assert.equal(release.shouldPromote("0.1.10", [{ tag_name: "v0.2.0" }]), false);
  assert.equal(release.shouldPromote("0.1.0", [{ tag_name: "v0.2.0", draft: true }]), true);
  assert.equal(release.shouldPromote("0.1.0", [{ tag_name: "v0.2.0", prerelease: true }]), true);
});

test("rules require creation-only App bypass and retain branch/tag protection", () =>
  fixture(async () => {
    const m = mock();
    // Object key order in GitHub responses is immaterial.
    m.state.rules[0].bypass_actors = [{ bypass_mode: "always", actor_type: "Integration", actor_id: 123 }];
    await release.checkRules(m.github, m.context.repo, 123);
    m.state.rules[1].bypass_actors = [{ actor_id: 123, actor_type: "Integration", bypass_mode: "always" }];
    await assert.rejects(release.checkRules(m.github, m.context.repo, 123), /bypass/);
    m.state.rules[1].bypass_actors = [];
    m.state.rules.find((rule) => rule.name === "Protect release tags").rules = [{ type: "deletion" }];
    await assert.rejects(release.checkRules(m.github, m.context.repo, 123), /protection/);
  }));

test("disabled naming exception and reduced scanning protections fail closed", () =>
  fixture(async () => {
    const m = mock();
    m.state.rules.at(-1).conditions.ref_name.exclude = [];
    await assert.rejects(release.checkRules(m.github, m.context.repo, 123), /Exclude/);
    m.state.rules.at(-1).conditions.ref_name.exclude = ["refs/heads/release/*"];
    m.state.rules[1].rules = m.state.rules[1].rules.filter((rule) => rule.type !== "code_scanning");
    await assert.rejects(release.checkRules(m.github, m.context.repo, 123), /scanning/);
  }));

test("preparation freezes inputs and retains the reviewed independent version", () =>
  fixture(async () => {
    const m = mock();
    await release.prepare(m);
    assert.deepEqual(m.state.calls, ["tree", "commit", "refs/heads/release/0.1.0"]);
    const files = Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    assert.deepEqual(JSON.parse(files["compat/hindsight.json"]), { channel: "release", ...pin });
    assert.equal(files["pyproject.toml"], undefined);
    assert.equal(JSON.parse(files["release.json"]).version, "0.1.0");
    m.state.prepared = JSON.parse(files["release.json"]);
    m.state.branches = [{ name: "release/0.1.0" }];
    await release.prepare(m);
    assert.equal(m.state.calls.length, 3, "rerunning preparation must not create another branch");
  }));

test("preparation rejects non-main dispatches and a snapshot that is no longer on main", () =>
  fixture(async () => {
    const m = mock();
    m.context.ref = "refs/heads/ci/example";
    await assert.rejects(release.prepare(m), /only from main/);
    m.context.ref = "refs/heads/main";
    m.context.sha = sha;
    await assert.rejects(release.prepare(m), /no longer on main/);
    assert.equal(m.state.calls.length, 0);
  }));

test("preparation freezes the validated snapshot when main advanced during checks", () =>
  fixture(async () => {
    const m = mock();
    const advanced = "d".repeat(40);
    m.state.refs["heads/main"].object.sha = advanced;
    m.state.mainHistory = [base, advanced];
    await release.prepare(m);
    assert.deepEqual(m.state.calls, ["tree", "commit", "refs/heads/release/0.1.0"]);
    const manifest = JSON.parse(m.state.tree.find((item) => item.path === "release.json").content);
    assert.equal(manifest.base, base);
  }));

test("release validation rejects changed pins, workflow changes, stale heads and moved tags", () =>
  fixture(async () => {
    const m = mock();
    const manifest = prepared(m);
    await release.validate(m);
    const changed = { ...manifest, hindsight: { ...pin, sha } };
    put("release.json", changed);
    put("compat/hindsight.json", { channel: "release", ...changed.hindsight });
    await assert.rejects(release.validate(m), /immutable/);
    prepared(m);
    m.state.comparison.files.push({ filename: ".github/workflows/release.yml" });
    await assert.rejects(release.validate(m), /automation/);
    m.state.comparison.files.pop();
    m.state.refs["heads/release/0.1.0"].object.sha = base;
    await assert.rejects(release.validate(m), /advanced/);
    prepared(m);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha: base } };
    await assert.rejects(release.validate(m), /another commit/);
  }));

test("finalization publishes only after uploading assets and never moves or recreates its tag", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    await release.finalize(m);
    assert.deepEqual(m.state.calls, [
      "refs/tags/v0.1.0",
      "draft",
      "asset:release.json",
      "asset:image-digests.txt",
      "asset:sbom.cdx.json",
      "asset:mickey-kras-memory-router-ui-0.2.0.tgz",
      "asset:mickey-kras-memory-router-ui-0.2.0.tgz.sigstore.json",
      "asset:example-openclaw-0.12.0.tgz",
      "asset:example-coding-agents-0.6.0.tgz",
      "asset:PACKAGE_SHA256",
      "asset:PACKAGE_NIX_HASHES",
      "publish",
    ]);
    assert.equal(m.outputs.latest, "true");
    await release.finalize(m);
    assert.equal(m.state.calls.filter((call) => call.startsWith("refs/tags/")).length, 1);
    m.state.assets[0].digest = `sha256:${"f".repeat(64)}`;
    await assert.rejects(release.finalize(m), /Existing release asset differs/);
  }));

test("partial release upload remains a draft and can be resumed without changing its tag", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.state.failUpload = true;
    await assert.rejects(release.finalize(m), /upload failed/);
    assert.equal(m.state.release.draft, true);
    assert.equal(m.state.calls.includes("publish"), false);
    m.state.failUpload = false;
    await release.finalize(m);
    assert.equal(m.state.release.draft, false);
    assert.equal(m.state.calls.filter((call) => call.startsWith("refs/tags/")).length, 1);
  }));

test("publication rejects dispatch through another workflow", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.context.eventName = "workflow_dispatch";
    m.context.workflow = "main";
    await assert.rejects(release.finalize(m), /only from main/);
    assert.deepEqual(m.state.calls, []);
  }));

test("integration package fixes can update tested assets while upstream pins remain frozen", () =>
  fixture(async () => {
    const m = mock();
    const manifest = prepared(m);
    await release.validate(m);
    put("integrations/package.json", { name: "@example/openclaw", version: "0.12.1" });
    writeFileSync("integrations/packages/example-openclaw-0.12.1.tgz", "fixed test fixture");
    await assert.rejects(release.validate(m), /Refresh release.json/);
    manifest.packages = release.packageAssets();
    put("release.json", manifest);
    await release.validate(m);
    manifest.nix_openclaw = sha;
    put("release.json", manifest);
    await assert.rejects(release.validate(m), /immutable/);
  }));

test("validation rejects UI package versions or inputs changed after preparation", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    await release.validate(m);
    uiCheckout("0.2.1");
    await assert.rejects(release.validate(m), /UI package version or inputs changed/);
    uiCheckout("0.2.0");
    await release.validate(m);
    writeFileSync("ui/index.html", "changed\n");
    uiCheckout("0.2.0");
    await assert.rejects(release.validate(m), /UI package version or inputs changed/);
  }));

test("router pins reject floating images and mismatched registry digests", () => {
  const pin = { release: "v0.3.0", image: routerImage, dockerhub_image: routerDockerhub };
  release.validateRouter(pin);
  for (const change of [{ image: "ghcr.io/mickey-kras/hindsight-memory-router:latest" }, { image: `ghcr.io/other/router@${digest}` }, { dockerhub_image: pin.dockerhub_image.replace("cccc", "dddd") }]) {
    assert.throws(() => release.validateRouter({ ...pin, ...change }));
  }
});

test("preparation records every artifact in one schema 3 manifest", () =>
  fixture(async () => {
    const m = mock();
    await release.prepare(m);
    const manifest = JSON.parse(m.state.tree.find((item) => item.path === "release.json").content);
    assert.deepEqual(
      { ...manifest, router: { ...manifest.router } },
      { schema: 3, version: "0.1.0", base, preparation_run: 5, publication_run: 5, hindsight: pin, ...artifacts() },
    );
    assert.equal(manifest.dry_run, undefined);
  }));

test("a dry run needs a free version, marks its candidate and removes only that branch", () =>
  fixture(async () => {
    const m = mock();
    await release.prepare({ ...m, dryRun: true });
    const manifest = JSON.parse(m.state.tree.find((item) => item.path === "release.json").content);
    assert.equal(manifest.dry_run, true);
    m.state.prepared = manifest;
    m.state.branches = [{ name: "release/0.1.0" }];
    await assert.rejects(release.prepare({ ...m, dryRun: true }), /dry run needs a free version; release\/0.1.0 exists/);
    m.context.runId = 6;
    await release.prepare(m);
    assert.match(m.state.summary, /Replaced unpublished release\/0.1.0: it is left over from a dry run/);
    assert.deepEqual(m.state.calls.slice(-4), ["delete:heads/release/0.1.0", "tree", "commit", "refs/heads/release/0.1.0"]);
    m.context.runId = 5;
    await assert.rejects(release.deleteDryRunBranch({ ...m, version: "0.1.0", sha: base }), /no longer points at the dry-run candidate/);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    await assert.rejects(release.deleteDryRunBranch({ ...m, version: "0.1.0", sha }), /is tagged/);
    delete m.state.refs["tags/v0.1.0"];
    m.state.prepared = { ...manifest, dry_run: undefined };
    await assert.rejects(release.deleteDryRunBranch({ ...m, version: "0.1.0", sha }), /not prepared by this dry run/);
    m.state.prepared = manifest;
    await release.deleteDryRunBranch({ ...m, version: "0.1.0", sha });
    assert.ok(m.state.calls.includes("delete:heads/release/0.1.0"));
    await release.deleteDryRunBranch({ ...m, version: "0.1.0", sha });
    m.state.branches = [];
    m.state.tags = [{ name: "v0.1.0" }];
    await assert.rejects(release.prepare({ ...m, dryRun: true }), /dry run needs a free version; v0.1.0 exists/);
  }));

test("validation rejects router changes made after preparation", () =>
  fixture(async () => {
    const m = mock();
    const manifest = prepared(m);
    await release.validate(m);
    assert.equal(m.outputs.router_version, "0.1.0");
    assert.equal(m.outputs.router_ghcr, "");
    for (const router of [{ ...manifest.router, version: "0.1.1" }, { ...manifest.router, source: digest },
      { ...manifest.router, reuse: { release: "v0.0.9", image: routerImage, dockerhub_image: routerDockerhub } }]) {
      put("release.json", { ...manifest, router });
      m.state.prepared = { ...manifest, router };
      await assert.rejects(release.validate(m), /Router version, image inputs or reused image changed/);
    }
  }));

test("router versions are assigned: matching inputs reuse their release, changed inputs take the next patch", () =>
  fixture(async () => {
    const m = mock();
    const read = async () => readFileSync("pyproject.toml", "utf8");
    const router = { version: "0.1.0", source: release.routerSource() };
    const bytes = Buffer.from(`commit=${sha}\nversion=0.3.0\nrouter=0.1.0\nghcr=${routerImage}\ndockerhub=${routerDockerhub}\n`);
    const published = { id: 8, tag_name: "v0.3.0", immutable: true, draft: false, prerelease: false };
    m.state.releases = [published];
    m.state.refs["tags/v0.3.0"] = { object: { type: "commit", sha } };
    m.state.prepared = { schema: 3, version: "0.3.0", router };
    m.state.assets = [{ id: 9, name: "image-digests.txt", digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}` }];
    m.github.rest.repos.getReleaseAsset = () => ({ data: bytes });
    const reuse = { release: "v0.3.0", image: routerImage, dockerhub_image: routerDockerhub };
    assert.deepEqual(await release.routerArtifact(m.github, m.context.repo, read), { ...router, reuse });
    assert.deepEqual(await release.routerArtifact(m.github, m.context.repo, read, "v0.3.0"), router, "a release never reuses itself");
    writeFileSync("pyproject.toml", '[project]\nversion = "0.1.4"\n');
    assert.deepEqual(await release.routerArtifact(m.github, m.context.repo, read), { ...router, reuse },
      "only the version line differs, so the shipped image and version are reused");
    m.state.prepared = { schema: 3, version: "0.3.0", router: { ...router, source: digest } };
    assert.deepEqual(await release.routerArtifact(m.github, m.context.repo, read),
      { version: "0.1.4", source: release.routerSource('[project]\nversion = "0.1.4"\n') },
      "an unshipped newer version is kept");
    writeFileSync("pyproject.toml", '[project]\nversion = "0.1.0"\n');
    assert.deepEqual(await release.routerArtifact(m.github, m.context.repo, read),
      { version: "0.1.1", source: release.routerSource('[project]\nversion = "0.1.1"\n') },
      "changed inputs under a shipped version move to the next free patch");
    m.state.prepared = { schema: 3, version: "0.3.0", router };
    published.immutable = false;
    await assert.rejects(release.routerArtifact(m.github, m.context.repo, read), /not immutable/);
    published.immutable = true;
    m.state.assets[0].digest = digest;
    await assert.rejects(release.routerArtifact(m.github, m.context.repo, read), /checksum differs/);
    m.state.prepared = { schema: 2, version: "0.1.0", packages: [] };
    m.state.releases = [{ ...published, tag_name: "v0.1.0" }];
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    assert.equal((await release.routerArtifact(m.github, m.context.repo, read)).version, "0.1.1", "legacy release tags count as shipped router versions");
  }));

test("preparation assigns the router and UI versions in the candidate", () =>
  fixture(async () => {
    const m = mock();
    uiCheckout("0.2.0");
    const files = () => Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    const again = () => {
      delete m.state.refs["heads/release/0.1.0"];
      return release.prepare(m);
    };
    m.npm = async () => ({ "0.1.9": {} });
    await release.prepare(m);
    assert.equal(files()["ui/package.json"], undefined, "a version npm does not have is kept");
    assert.equal(files()["pyproject.toml"], undefined, "an unshipped router version is kept");
    assert.deepEqual(JSON.parse(files()["release.json"]).ui, { version: "0.2.0", source: release.uiSource("0.2.0") });
    assert.match(m.state.summary, /UI package: 0.2.0/);
    m.npm = async () => ({ "0.2.0": {}, "0.2.3": {}, "0.3.0-rc.1": {} });
    m.state.releases = [{ id: 8, tag_name: "v0.0.9", immutable: true, draft: false, prerelease: false }];
    m.state.refs["tags/v0.0.9"] = { object: { type: "commit", sha } };
    m.state.prepared = { schema: 3, version: "0.0.9", router: { version: "0.1.0", source: digest }, ui: { version: "0.2.3", source: digest } };
    await again();
    assert.equal(JSON.parse(files()["ui/package.json"]).version, "0.2.4", "changed UI inputs move past every npm version");
    const lock = JSON.parse(files()["ui/package-lock.json"]);
    assert.deepEqual([lock.version, lock.packages[""].version], ["0.2.4", "0.2.4"]);
    assert.equal(files()["pyproject.toml"], '[project]\nversion = "0.1.1"\n');
    const manifest = JSON.parse(files()["release.json"]);
    assert.deepEqual(manifest.router, { version: "0.1.1", source: release.routerSource(files()["pyproject.toml"]) });
    assert.deepEqual(manifest.ui, { version: "0.2.4", source: release.uiSource("0.2.4") });
    m.state.prepared.ui = { version: "0.2.3", source: release.uiSource("0.2.3") };
    await again();
    assert.equal(JSON.parse(files()["ui/package.json"]).version, "0.2.3", "matching UI inputs reuse the released version");
    assert.deepEqual(JSON.parse(files()["release.json"]).ui, m.state.prepared.ui);
    const source = release.uiSource("0.2.0");
    writeFileSync(".github/workflows/publish.yml", "node-version: 22.24.0\nnpm install --global npm@11.19.1\n");
    assert.notEqual(release.uiSource("0.2.0"), source, "the packing toolchain is a UI input");
    writeFileSync(".github/workflows/publish.yml", "npm install --global npm@11.19.1\n");
    assert.throws(() => release.uiSource("0.2.0"), /UI package toolchain/);
  }));

test("router version comes from the [project] table only", () => {
  assert.equal(release.routerVersion('[tool.x]\nversion = "9.9.9"\n[project]\nname = "r"\nversion = "0.1.31"\n'), "0.1.31");
  for (const bad of ['[tool.x]\nversion = "0.1.0"\n', '[project]\nversion = "0.1"\n', '[project]\n[tool]\nversion = "0.1.0"\n']) {
    assert.throws(() => release.routerVersion(bad), /pyproject.toml/);
  }
});

test("unchanged integration artifacts can be reused but changed bytes need a new package version", async () => {
  const m = mock();
  m.state.releases = [{ id: 1, tag_name: "v0.1.0", draft: false }];
  const pkg = { name: "@example/example", version: "0.12.0", path: "packages/example-0.12.0.tgz", sha256: "c".repeat(64) };
  m.state.assets = [{ name: "example-0.12.0.tgz", digest }];
  await release.checkPackageReuse(m.github, m.context.repo, [pkg]);
  await assert.rejects(release.checkPackageReuse(m.github, m.context.repo, [{ ...pkg, sha256: "f".repeat(64) }]),
    /v0.1.0 already published @example\/example@0.12.0 with different bytes/);
  await release.checkPackageReuse(m.github, m.context.repo, [{ ...pkg, path: "packages/example-0.12.1.tgz" }]);
});

test("PR checks reject packed integrations packages that reuse a published version with other bytes", () =>
  fixture(async () => {
    const m = mock();
    await release.checkPublishedPackages(m);
    m.state.releases = [{ id: 1, tag_name: "v0.1.0", draft: false }];
    m.state.assets = [{ name: "example-openclaw-0.12.0.tgz", digest }];
    await assert.rejects(release.checkPublishedPackages(m), /v0.1.0 already published @example\/openclaw@0.12.0 with different bytes/);
    m.state.assets = [];
    m.npm = async (name) => (name === "@example/coding-agents" ? { "0.6.0": { dist: { integrity: "sha512-other" } } } : {});
    await assert.rejects(release.checkPublishedPackages(m), /npm already has @example\/coding-agents@0.6.0 with other bytes/);
  }));

 test("preparation refuses a main rewrite during upstream resolution before creating the branch", () =>
  fixture(async () => {
    const m = mock();
    m.context.eventName = "workflow_dispatch";
    m.context.ref = "refs/heads/main";
    m.context.sha = base;
    m.inspect = () => {
      m.state.refs["heads/main"].object.sha = sha;
      m.state.mainHistory = [sha];
      return digest;
    };
    await assert.rejects(release.prepare(m), /left main while freezing/);
    assert.ok(!m.state.calls.some((call) => call.startsWith("refs/heads/release/")));
  }));

 test("redacted bypass actors require an owner review of the current ruleset revision", () =>
  fixture(async () => {
    const rule = { ...rulesets(123)[0], id: 41, updated_at: "2026-09-11T00:00:00Z" };
    delete rule.bypass_actors;
    const previous = process.env.RELEASE_SETTINGS_REVIEW;
    delete process.env.RELEASE_SETTINGS_REVIEW;
    const check = () => release.checkRule(rule, "branch", "refs/heads/release/*", ["creation"], 123);
    try {
      assert.throws(check, /owner-reviewed/);
      process.env.RELEASE_SETTINGS_REVIEW = JSON.stringify({ app_id: 123, immutable_releases: true, rulesets: { 41: rule.updated_at } });
      check();
      process.env.RELEASE_SETTINGS_REVIEW = JSON.stringify({ app_id: 123, immutable_releases: true, rulesets: { 41: "2026-09-10T17:00:00.000-07:00" } });
      check();
      rule.updated_at = "2026-09-11T00:00:00.001Z";
      assert.throws(check, /owner-reviewed/);
      rule.updated_at = "2026-09-11T00:01:00Z";
      assert.throws(check, /owner-reviewed/);
      process.env.RELEASE_SETTINGS_REVIEW = "invalid";
      assert.throws(check, /Invalid RELEASE_SETTINGS_REVIEW/);
    } finally {
      if (previous === undefined) delete process.env.RELEASE_SETTINGS_REVIEW;
      else process.env.RELEASE_SETTINGS_REVIEW = previous;
    }
  }));

 test("upstream retries transient failures without hiding unavailable or invalid inputs", async () => {
  const waits = [];
  let attempts = 0;
  assert.equal(await release.retry(async () => {
    if (++attempts < 3) throw Object.assign(new Error("unavailable"), { status: 503 });
    return "resolved";
  }, async (ms) => waits.push(ms)), "resolved");
  assert.deepEqual(waits, [1000, 2000]);
  await assert.rejects(release.retry(async () => { throw Object.assign(new Error("missing"), { status: 404 }); }, async () => assert.fail("must not retry missing versions")), /missing/);
 });

test("follow-up versions derive only from the release workflow ref", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    assert.equal(release.publishedVersion(m.context), "0.1.0");
    assert.equal(release.nextPatch("0.1.0"), "0.1.1");
    assert.equal(release.nextPatch("1.9.9"), "1.9.10");
    assert.throws(() => release.nextPatch("0.1"), /Invalid released version/);
    m.context.eventName = "workflow_dispatch";
    assert.throws(() => release.publishedVersion(m.context), /only from main/);
    m.context.eventName = "push";
    m.context.ref = "refs/heads/main";
    assert.throws(() => release.publishedVersion(m.context), /release branch/);
    m.context.ref = "refs/heads/release/0.1";
    assert.throws(() => release.publishedVersion(m.context), /Invalid release candidate/);
  }));

function publishedFixture(m) {
  prepared(m);
  m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
  const files = {
    "release-version.json": `${JSON.stringify({ version: "0.1.0" }, null, 2)}\n`,
    "pyproject.toml": '[project]\nversion = "0.1.0"\n',
    "ui/package.json": `${JSON.stringify({ name: "@mickey-kras/memory-router-ui", version: "0.2.0" }, null, 2)}\n`,
    "ui/package-lock.json": `${JSON.stringify({ version: "0.2.0", packages: { "": { version: "0.2.0" } } }, null, 2)}\n`,
  };
  m.github.rest.repos.getContent = async ({ path }) => ({
    data: { type: "file", encoding: "base64", content: Buffer.from(files[path]).toString("base64") },
  });
  return files;
}

test("follow-up opens a next-patch bump PR on main and never repeats it", () =>
  fixture(async () => {
    const m = mock();
    const files = publishedFixture(m);
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, ["tree", "commit", "refs/heads/ci/bump-release-version-0-1-1", "pr:ci/bump-release-version-0-1-1", "merge:7"]);
    assert.equal(m.state.pull.base.ref, "main");
    assert.deepEqual(m.state.merge, { repository: "example/hindsight-memory-router", number: 7, sha });
    const tree = Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    assert.deepEqual(JSON.parse(tree["release-version.json"]), { version: "0.1.1" });
    assert.equal(tree["pyproject.toml"], undefined, "the router version changes only with the router");
    m.state.calls.length = 0;
    m.state.pulls = [{ number: 7 }];
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, ["merge:7"], "an open bump PR must be reused and queued");
    m.state.calls.length = 0;
    m.state.pull.auto_merge = { merge_method: "squash" };
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, [], "already queued PRs must not be queued again");
    m.state.pulls = [];
    files["release-version.json"] = `${JSON.stringify({ version: "0.2.0" }, null, 2)}\n`;
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, [], "a main that moved on must not be bumped");
    m.state.refs["heads/ci/bump-release-version-0-1-1"] = { object: { type: "commit", sha: base } };
    files["release-version.json"] = `${JSON.stringify({ version: "0.1.0" }, null, 2)}\n`;
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, ["tree", "commit", "delete:heads/ci/bump-release-version-0-1-1", "refs/heads/ci/bump-release-version-0-1-1", "pr:ci/bump-release-version-0-1-1", "merge:7"], "a stale bump branch must be recreated");

    m.state.calls.length = 0;
    m.state.pulls = [];
    files["release-version.json"] = `${JSON.stringify({ version: "0.0.9" }, null, 2)}\n`;
    m.state.bumpFiles = [{ filename: "release-version.json", status: "modified", additions: 1, deletions: 1,
      patch: '@@ -1,3 +1,3 @@\n {\n-  "version": "0.0.9"\n+  "version": "0.1.1"\n }' }];
    await release.bumpReleasedVersion(m);
    assert.equal(m.state.calls.at(-1), "merge:7", "a main that lags the published version must be brought past it");
    assert.deepEqual(JSON.parse(m.state.tree.find((item) => item.path === "release-version.json").content), { version: "0.1.1" });
  }));

test("follow-up retries a failed auto-merge without recreating the bump", () =>
  fixture(async () => {
    const m = mock();
    publishedFixture(m);
    m.state.failMerge = true;
    await assert.rejects(release.bumpReleasedVersion(m), /auto-merge unavailable/);
    m.state.calls.length = 0;
    m.state.failMerge = false;
    await release.bumpReleasedVersion(m);
    assert.deepEqual(m.state.calls, ["merge:7"]);
  }));

test("follow-up refuses modified or retargeted bump PRs on retry", () =>
  fixture(async () => {
    const m = mock();
    publishedFixture(m);
    await release.bumpReleasedVersion(m);
    m.state.calls.length = 0;
    m.state.pull.base.ref = "release/0.1.0";
    await assert.rejects(release.bumpReleasedVersion(m), /not the expected bump/);
    m.state.pull.base.ref = "main";
    m.state.pull.draft = true;
    await assert.rejects(release.bumpReleasedVersion(m), /not the expected bump/);
    m.state.pull.draft = false;
    const original = (await m.github.rest.pulls.listFiles()).data;
    for (const files of [
      [...original, { filename: "memory_router/config.py" }],
      [{ ...original[0], patch: original[0].patch.replace('"0.1.1"', '"0.2.0"') }],
      [{ ...original[0], patch: undefined }],
      [original[0], original[0]],
      [{ filename: "pyproject.toml", status: "modified", additions: 1, deletions: 1,
        patch: '@@ -1,2 +1,2 @@\n [project]\n-version = "0.1.0"\n+version = "0.1.1"' }],
    ]) {
      m.state.bumpFiles = files;
      await assert.rejects(release.bumpReleasedVersion(m), /beyond the version sync/);
    }
    assert.deepEqual(m.state.calls, []);
  }));

test("follow-up bump refuses unpublished versions and leaves the router version alone", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    await assert.rejects(release.bumpReleasedVersion(m), /not published/);
    const files = publishedFixture(m);
    m.state.refs["tags/v0.1.0"].object.sha = base;
    await assert.rejects(release.bumpReleasedVersion(m), /not published/);
    m.state.refs["tags/v0.1.0"].object.sha = sha;
    files["pyproject.toml"] = '[project]\nversion = "0.9.9"\n';
    await release.bumpReleasedVersion(m);
    assert.ok(!m.state.tree.some((item) => item.path === "pyproject.toml"), "a newer main router version is kept");
  }));

test("follow-up syncs the router and UI versions the release assigned", () =>
  fixture(async () => {
    const m = mock();
    const files = publishedFixture(m);
    files["release-version.json"] = `${JSON.stringify({ version: "0.2.0" }, null, 2)}\n`;
    writeFileSync("pyproject.toml", '[project]\nversion = "0.1.3"\n');
    put("ui/package.json", { name: "@mickey-kras/memory-router-ui", version: "0.2.5" });
    m.state.bumpFiles = [
      { filename: "pyproject.toml", status: "modified", additions: 1, deletions: 1,
        patch: '@@ -1,2 +1,2 @@\n [project]\n-version = "0.1.0"\n+version = "0.1.3"' },
      { filename: "ui/package.json", status: "modified", additions: 1, deletions: 1,
        patch: '@@ -1,4 +1,4 @@\n {\n   "name": "@mickey-kras/memory-router-ui",\n-  "version": "0.2.0"\n+  "version": "0.2.5"\n }' },
      { filename: "ui/package-lock.json", status: "modified", additions: 2, deletions: 2,
        patch: '@@ -1,6 +1,6 @@\n {\n-  "version": "0.2.0",\n+  "version": "0.2.5",\n   "packages": {\n     "": {\n-      "version": "0.2.0"\n+      "version": "0.2.5"' },
    ];
    await release.bumpReleasedVersion(m);
    const tree = Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    assert.deepEqual(Object.keys(tree).sort(), ["pyproject.toml", "ui/package-lock.json", "ui/package.json"],
      "a main release version already past the release is left alone");
    assert.equal(tree["pyproject.toml"], '[project]\nversion = "0.1.3"\n');
    assert.equal(JSON.parse(tree["ui/package-lock.json"]).packages[""].version, "0.2.5");
    assert.equal(m.state.calls.at(-1), "merge:7");
    m.state.bumpFiles[2].patch += '\n+  "extra": true';
    m.state.pulls = [{ number: 7 }];
    m.state.pull.auto_merge = null;
    await assert.rejects(release.bumpReleasedVersion(m), /beyond the version sync/);
  }));

test("follow-up deletes the published branch only at its tagged commit", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    await assert.rejects(release.deletePublishedBranch(m), /not published/);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha: base } };
    await assert.rejects(release.deletePublishedBranch(m), /not published/);
    m.state.refs["tags/v0.1.0"].object.sha = sha;
    m.state.refs["heads/release/0.1.0"].object.sha = base;
    await assert.rejects(release.deletePublishedBranch(m), /advanced past the published commit/);
    m.state.refs["heads/release/0.1.0"].object.sha = sha;
    await release.deletePublishedBranch(m);
    assert.deepEqual(m.state.calls, ["delete:heads/release/0.1.0"]);
    await release.deletePublishedBranch(m);
    assert.deepEqual(m.state.calls, ["delete:heads/release/0.1.0"], "an absent branch must be a no-op");
  }));

test("follow-up prunes stale branches published at their tag and keeps advanced ones", () =>
  fixture(async () => {
    const m = mock();
    publishedFixture(m);
    m.state.releasesByTag = Object.fromEntries(["v0.0.9", "v0.0.8", "v0.0.6"].map((tag) => [tag, { immutable: true, draft: false, prerelease: false }]));
    m.state.branches = [
      { name: "release/0.1.0", commit: { sha } },
      { name: "release/0.0.9", commit: { sha: base } },
      { name: "release/0.0.8", commit: { sha } },
      { name: "release/0.0.7", commit: { sha: base } },
      { name: "release/0.0.6", commit: { sha: base } },
      { name: "release/next", commit: { sha: base } },
      { name: "main", commit: { sha: base } },
    ];
    m.state.refs["heads/release/0.0.9"] = { object: { type: "commit", sha: base } };
    m.state.refs["tags/v0.0.9"] = { object: { type: "commit", sha: base } };
    m.state.refs["tags/v0.0.8"] = { object: { type: "commit", sha: base } };
    m.state.refs["heads/release/0.0.8"] = { object: { type: "commit", sha } };
    m.state.refs["tags/v0.0.6"] = { object: { type: "commit", sha: base } };
    await release.deletePublishedBranch(m);
    assert.deepEqual(m.state.calls, [
      "delete:heads/release/0.1.0",
      "delete:heads/release/0.0.9",
    ]);
    assert.deepEqual(m.state.errors, [], "a branch that vanished mid-run must be tolerated");
    assert.deepEqual(m.state.warnings, ["Kept release/0.0.8: the branch advanced past its published tag"]);
  }));


test("fresh preparation resumes the frozen candidate without resolving newer upstream inputs", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.context = { ...m.context, eventName: "workflow_dispatch", workflow: "release", ref: "refs/heads/main", sha: base, runId: 6 };
    m.state.branches = [{ name: "release/0.1.0" }];
    m.inspect = () => assert.fail("recovery must not repin Hindsight");
    await release.prepare(m);
    assert.equal(m.outputs.resume_sha, sha);
    assert.deepEqual(m.state.calls, []);
    m.state.prepared.base = "d".repeat(40);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    await assert.rejects(release.prepare(m), /another main snapshot, but v0.1.0 is tagged/);
    delete m.state.refs["tags/v0.1.0"];
    m.state.releases = [{ tag_name: "v0.1.0", draft: true }];
    await assert.rejects(release.prepare(m), /GitHub release exists/);
    assert.deepEqual(m.state.calls, [], "a candidate that reached publication is never replaced");
    m.state.releases = [];
    m.inspect = () => digest;
    await release.prepare(m);
    assert.deepEqual(m.state.calls, ["delete:heads/release/0.1.0", "tree", "commit", "refs/heads/release/0.1.0"]);
    assert.match(m.state.summary, /Replaced unpublished release\/0.1.0: it was prepared from another main snapshot/);
    assert.equal(JSON.parse(m.state.tree.find((item) => item.path === "release.json").content).base, base);
  }));

test("a candidate with an assigned UI version resumes from the same snapshot", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.state.prepared.ui = { version: "0.2.1", source: release.uiSource("0.2.1") };
    m.state.files = { "ui/package.json": JSON.stringify({ name: "@mickey-kras/memory-router-ui", version: "0.2.1" }) };
    m.context = { ...m.context, eventName: "workflow_dispatch", workflow: "release", ref: "refs/heads/main", sha: base, runId: 6 };
    m.state.branches = [{ name: "release/0.1.0" }];
    await release.prepare(m);
    assert.equal(m.outputs.resume_sha, sha, "the candidate's UI version is read from the candidate");
    m.state.files["ui/package.json"] = JSON.stringify({ name: "@mickey-kras/memory-router-ui", version: "0.2.2" });
    await assert.rejects(release.prepare(m), /UI package version or inputs changed/);
  }));

test("a tagged candidate of this snapshot with an incomplete release resumes its run", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.context = { ...m.context, eventName: "workflow_dispatch", workflow: "release", ref: "refs/heads/main", sha: base, runId: 6 };
    m.state.branches = [{ name: "release/0.1.0" }];
    m.state.tags = [{ name: "v0.1.0" }];
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    m.state.release = { immutable: false, draft: true, prerelease: false };
    await release.prepare(m);
    assert.equal(m.outputs.resume_sha, sha);
    assert.deepEqual(m.state.calls, []);
    m.state.prepared.base = "d".repeat(40);
    m.state.branches = [];
    await assert.rejects(release.prepare(m), /incomplete release/, "another snapshot's partial publication is never skipped");
  }));

test("preparation skips router versions left in a registry and refuses npm versions with other bytes", () =>
  fixture(async () => {
    const m = mock();
    const tagged = new Set(["0.1.0", "0.1.1"]);
    m.registry = async (version) => tagged.has(version);
    await release.prepare(m);
    const files = Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    assert.equal(files["pyproject.toml"], '[project]\nversion = "0.1.2"\n');
    assert.deepEqual(JSON.parse(files["release.json"]).router,
      { version: "0.1.2", source: release.routerSource(files["pyproject.toml"]) });
    delete m.state.refs["heads/release/0.1.0"];
    m.state.calls.length = 0;
    m.npm = async (name) => (name === "@example/openclaw" ? { "0.12.0": { dist: { integrity: "sha512-other" } } } : {});
    await assert.rejects(release.prepare(m), /npm already has @example\/openclaw@0.12.0 with other bytes/);
    assert.deepEqual(m.state.calls, []);
  }));

test("preparation skips versions published from other snapshots and freezes the advanced version", () =>
  fixture(async () => {
    const m = mock();
    m.state.tags = [{ name: "v0.1.0" }];
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    m.state.release = { immutable: true, draft: false, prerelease: false };
    m.state.prepared = { schema: 3, version: "0.1.0", base: "d".repeat(40), publication_run: 1 };
    await release.prepare(m);
    assert.deepEqual(m.state.calls, ["tree", "commit", "refs/heads/release/0.1.1"]);
    const files = Object.fromEntries(m.state.tree.map((item) => [item.path, item.content]));
    assert.equal(JSON.parse(files["release.json"]).version, "0.1.1");
    assert.deepEqual(JSON.parse(files["release-version.json"]), { version: "0.1.1" });
  }));

function recoverable(m, conclusion = "failure") {
  m.state.refs["heads/release/0.1.0"] = { object: { type: "commit", sha } };
  m.state.runs = [{ id: 99, event: "push", head_branch: "release/0.1.0", head_sha: sha,
    path: ".github/workflows/release.yml", status: "completed", conclusion }];
  return { ...m, version: "0.1.0", sha };
}

test("preparation reruns failed jobs and explicitly retries cancelled runs at the frozen SHA", () =>
  fixture(async () => {
    const m = mock();
    await release.resumePreparedRelease(recoverable(m));
    await release.resumePreparedRelease(recoverable(m, "cancelled"));
    assert.deepEqual(m.state.calls, ["rerun-failed:99", "rerun:99"]);
    assert.match(m.state.summary, /Publication is pending/);
  }));

test("repeated preparation leaves active and successful release runs alone", () =>
  fixture(async () => {
    const m = mock();
    const args = recoverable(m);
    m.state.runs[0].status = "in_progress";
    await release.resumePreparedRelease(args);
    assert.match(m.state.summary, /No duplicate release/);
    m.state.runs[0].status = "completed";
    m.state.runs[0].conclusion = "success";
    await release.resumePreparedRelease(args);
    assert.deepEqual(m.state.calls, []);
  }));

test("recovery refuses missing, mismatched, or advanced release candidates", () =>
  fixture(async () => {
    for (const change of [
      (m) => { delete m.state.refs["heads/release/0.1.0"]; },
      (m) => { m.state.refs["heads/release/0.1.0"].object.sha = base; },
      (m) => { m.state.runs[0].head_sha = base; },
      (m) => { m.state.runs[0].event = "pull_request"; },
      (m) => { m.state.runs[0].path = ".github/workflows/publish.yml"; },
      (m) => { m.state.runs = []; },
    ]) {
      const m = mock();
      const args = recoverable(m);
      change(m);
      await assert.rejects(release.resumePreparedRelease(args), release.ReleaseError);
      assert.deepEqual(m.state.calls, []);
    }
    const m = mock();
    const args = recoverable(m);
    m.github.rest.actions.listWorkflowRuns = () => {
      m.state.refs["heads/release/0.1.0"].object.sha = base;
      return { data: m.state.runs };
    };
    await assert.rejects(release.resumePreparedRelease(args), /advanced before retry/);
    assert.deepEqual(m.state.calls, []);
  }));

test("release retries require retained bytes once an immutable tag exists", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    m.state.artifacts = [
      { id: 1, name: `image-${sha}`, expired: false },
      { id: 2, name: `image-digests-${sha}-1`, expired: true },
      { id: 3, name: `image-digests-${base}-2`, expired: false },
      { id: 4, name: `image-digests-${sha}-2extra`, expired: false },
    ];
    await assert.rejects(release.retryArtifacts(m), /retained release bytes are missing/);
    m.state.artifacts.push({ id: 5, name: `image-digests-${sha}-2`, expired: false });
    await release.retryArtifacts(m);
    assert.equal(m.outputs.artifact, "1");
    assert.equal(m.outputs.release_assets, "5");
    m.state.artifacts[0].expired = true;
    await assert.rejects(release.retryArtifacts(m), /Saved release image expired/);
  }));

test("partial publication restores its original signature bytes before resuming asset uploads", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    const hash = (path) => `sha256:${createHash("sha256").update(readFileSync(path)).digest("hex")}`;
    writeFileSync("image-digests.txt", `commit=${sha}\nversion=0.1.0\nrouter=0.1.0\nsbom=${hash("sbom.cdx.json")}\nui-package=${hash("mickey-kras-memory-router-ui-0.2.0.tgz")}\n`);
    mkdirSync("saved");
    for (const path of ["image-digests.txt", "sbom.cdx.json", ...release.uiPackageAssets()]) {
      writeFileSync(join("saved", path), readFileSync(path));
    }
    const upload = m.github.rest.repos.uploadReleaseAsset;
    m.github.rest.repos.uploadReleaseAsset = (args) => {
      const result = upload(args);
      if (args.name.endsWith(".sigstore.json")) throw new Error("upload acknowledgement lost");
      return result;
    };
    await assert.rejects(release.finalize(m), /acknowledgement lost/);
    writeFileSync("mickey-kras-memory-router-ui-0.2.0.tgz.sigstore.json", '{"regenerated":"different bytes"}');
    await assert.rejects(release.finalize(m), /Existing release asset differs/);
    release.restoreReleaseAssets({ context: m.context, directory: "saved" });
    await release.finalize(m);
    assert.equal(m.state.release.draft, false);
    assert.equal(m.state.calls.filter((call) => call === "refs/tags/v0.1.0").length, 1);
  }));

test("restoring release assets rejects incomplete inventory, corrupt bytes, and another commit", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    mkdirSync("saved");
    await assert.rejects(async () => release.restoreReleaseAssets({ context: m.context, directory: "saved" }), /ENOENT/);
    for (const path of ["image-digests.txt", "sbom.cdx.json", ...release.uiPackageAssets()]) {
      writeFileSync(join("saved", path), readFileSync(path));
    }
    assert.throws(() => release.restoreReleaseAssets({ context: m.context, directory: "saved" }), /another commit/);
    writeFileSync("saved/image-digests.txt", `commit=${sha}\nversion=0.1.0\nrouter=0.1.0\nsbom=wrong\n`);
    assert.throws(() => release.restoreReleaseAssets({ context: m.context, directory: "saved" }), /checksum differs/);
    writeFileSync("saved/image-digests.txt", `commit=${sha}\nversion=0.1.0\nrouter=0.1.1\n`);
    assert.throws(() => release.restoreReleaseAssets({ context: m.context, directory: "saved" }), /another commit or version/);
  }));

test("full rerun accepts a deleted branch only for its immutable published commit", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    delete m.state.refs["heads/release/0.1.0"];
    await assert.rejects(release.validate(m), /branch is missing/);
    m.state.release = { immutable: false, draft: true, prerelease: false };
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    await assert.rejects(release.validate(m), /branch is missing/);
    m.state.release = { immutable: true, draft: false, prerelease: false };
    await release.validate(m);
    m.state.refs["tags/v0.1.0"].object.sha = base;
    await assert.rejects(release.validate(m), /not published at this commit/);
  }));


test("preparation does not repeat an immutable publication after branch cleanup", () =>
  fixture(async () => {
    const m = mock();
    prepared(m);
    delete m.state.refs["heads/release/0.1.0"];
    m.context = { ...m.context, eventName: "workflow_dispatch", workflow: "release", ref: "refs/heads/main", sha: base, runId: 6 };
    m.state.tags = [{ name: "v0.1.0" }];
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    m.state.release = { immutable: true, draft: false, prerelease: false };
    m.inspect = () => assert.fail("completed release must not repin Hindsight");
    await release.prepare(m);
    assert.deepEqual(m.state.calls, []);
    assert.match(m.state.summary, /already published/);
    m.state.release.immutable = false;
    await assert.rejects(release.prepare(m), /incomplete release/);
  }));

test("startup failure recovery retries the caller instead of nonexistent failed jobs", () =>
  fixture(async () => {
    const m = mock();
    await release.resumePreparedRelease(recoverable(m, "startup_failure"));
    assert.deepEqual(m.state.calls, ["rerun:99"]);
  }));


test("published branch pruning retains newer releases awaiting their own follow-up", () =>
  fixture(async () => {
    const m = mock();
    publishedFixture(m);
    m.state.branches = [{ name: "release/0.2.0", commit: { sha } }];
    m.state.refs["heads/release/0.2.0"] = { object: { type: "commit", sha } };
    m.state.refs["tags/v0.2.0"] = { object: { type: "commit", sha } };
    await release.deletePublishedBranch(m);
    assert.deepEqual(m.state.calls, ["delete:heads/release/0.1.0"]);
    assert.equal(m.state.refs["heads/release/0.2.0"].object.sha, sha);
  }));


test("published branch pruning retains tag-only and draft releases", () =>
  fixture(async () => {
    for (const published of [undefined, { immutable: false, draft: true }, { immutable: false, draft: false }]) {
      const m = mock();
      publishedFixture(m);
      m.state.branches = [{ name: "release/0.0.9", commit: { sha: base } }];
      m.state.refs["heads/release/0.0.9"] = { object: { type: "commit", sha: base } };
      m.state.refs["tags/v0.0.9"] = { object: { type: "commit", sha: base } };
      m.state.releasesByTag = { "v0.0.9": published };
      await release.deletePublishedBranch(m);
      assert.deepEqual(m.state.calls, ["delete:heads/release/0.1.0"]);
      assert.equal(m.state.refs["heads/release/0.0.9"].object.sha, base);
    }
  }));

function unified(m) {
  const manifest = prepared(m);
  manifest.publication_run = 5;
  m.state.prepared = structuredClone(manifest);
  put("release.json", manifest);
  m.target = { ref: m.context.ref, sha };
  m.context = { ...m.context, eventName: "workflow_dispatch", ref: "refs/heads/main", sha: base };
  return manifest;
}

test("unified preparation publishes its candidate as outputs without launching another run", () =>
  fixture(async () => {
    const m = mock();
    m.context.workflow = "release";
    await release.prepare(m);
    assert.equal(m.outputs.sha, sha);
    assert.equal(m.outputs.ref, "refs/heads/release/0.1.0");
    const manifest = JSON.parse(m.state.tree.find(file => file.path === "release.json").content);
    assert.equal(manifest.publication_run, m.context.runId);
    assert.equal(manifest.base, base);
    assert.equal(m.outputs.resume_sha, undefined);
  }));

test("a native full rerun reuses acknowledged or unacknowledged preparation after main advances", () =>
  fixture(async () => {
    const m = mock();
    unified(m);
    m.state.branches = [{ name: "release/0.1.0" }];
    m.state.refs["heads/main"].object.sha = "d".repeat(40);
    m.inspect = () => assert.fail("native retry must not resolve new upstream inputs");
    await release.prepare(m);
    assert.equal(m.outputs.sha, sha);
    assert.equal(m.outputs.resume_sha, undefined);
    assert.deepEqual(m.state.calls, []);
    m.state.comparison.total_commits = 2;
    m.state.comparison.commits.push({ sha: "d".repeat(40) });
    await assert.rejects(release.prepare(m), /Candidate changed after preparation/);
  }));

test("a native full rerun survives published branch cleanup and the later version bump", () =>
  fixture(async () => {
    const m = mock();
    unified(m);
    delete m.state.refs["heads/release/0.1.0"];
    m.state.refs["heads/main"].object.sha = "d".repeat(40);
    m.state.refs["tags/v0.1.0"] = { object: { type: "commit", sha } };
    m.state.tags = [{ name: "v0.1.0" }];
    m.state.release = { immutable: true, draft: false, prerelease: false };
    m.inspect = () => assert.fail("completed release must retain its original inputs");
    await release.prepare(m);
    assert.equal(m.outputs.sha, sha);
    await release.validate(m);
    await assert.rejects(release.retryArtifacts(m), /retained release bytes are missing/);
    m.state.artifacts = [{ id: 1, name: `image-${sha}` }, { id: 2, name: `image-digests-${sha}-1` }];
    await release.retryArtifacts(m);
    assert.equal(m.outputs.artifact, "1");
    assert.equal(m.context.sha, base);
    assert.deepEqual(m.state.calls, []);
  }));

test("another release dispatch redirects to the originating main run and preserves its artifacts", () =>
  fixture(async () => {
    const m = mock();
    unified(m);
    m.context.runId = 6;
    m.state.branches = [{ name: "release/0.1.0" }];
    m.state.runs = [{ id: 5, path: ".github/workflows/release.yml", event: "workflow_dispatch",
      head_branch: "main", head_sha: base, status: "completed", conclusion: "failure" }];
    await release.prepare(m);
    assert.equal(m.outputs.sha, undefined);
    assert.equal(m.outputs.resume_run, 5);
    await release.resumePreparedRelease({ ...m, version: "0.1.0", sha, runId: 5 });
    assert.deepEqual(m.state.calls, ["rerun-failed:5"]);
    m.state.runs[0].conclusion = "cancelled";
    await release.resumePreparedRelease({ ...m, version: "0.1.0", sha, runId: 5 });
    assert.equal(m.state.calls.at(-1), "rerun:5");
    m.state.runs[0].head_sha = sha;
    await assert.rejects(release.resumePreparedRelease({ ...m, version: "0.1.0", sha, runId: 5 }), /source snapshot/);
  }));

test("the dispatch candidate keeps frozen compatibility and publishes its own commit", () =>
  fixture(async () => {
    const m = mock();
    unified(m);
    m.inspect = () => assert.fail("candidate validation must not query floating Hindsight");
    assert.deepEqual(await release.resolve(m), { channel: "release", ...pin });
    await release.finalize(m);
    assert.equal(m.state.refs["tags/v0.1.0"].object.sha, sha);
    assert.equal(m.state.release.target_commitish, sha);
    assert.equal(m.context.sha, base);
    assert.equal(m.context.ref, "refs/heads/main");
  }));

test("candidate targets reject unrelated workflows, source snapshots and branch dispatch substitutions", () =>
  fixture(async () => {
    for (const change of [
      m => { m.context.workflow = "main"; },
      m => { m.context.eventName = "pull_request"; },
      m => { m.context.ref = "refs/heads/feature/test"; },
      m => { m.target.sha = "main"; },
      m => { m.target.ref = "refs/heads/release/01.0.0"; },
      m => { m.context.sha = "d".repeat(40); },
      m => { m.context.ref = m.target.ref; },
    ]) {
      const m = mock();
      unified(m);
      change(m);
      await assert.rejects(release.finalize(m), release.ReleaseError);
      assert.deepEqual(m.state.calls, []);
    }
  }));

test("provenance preserves actual workflow claims and binds the separately validated candidate", () =>
  fixture(async () => {
    const m = mock();
    unified(m);
    const previous = process.env.RUNNER_TEMP;
    process.env.RUNNER_TEMP = process.cwd();
    const workflow = { uri: `git+https://github.com/example/hindsight-memory-router@${m.context.ref}`,
      digest: { gitCommit: base } };
    const build = async () => ({ type: "https://slsa.dev/provenance/v1", params: {
      buildDefinition: { resolvedDependencies: [structuredClone(workflow)] },
      runDetails: { builder: { id: "real-oidc-workflow" } },
    } });
    try {
      const result = await release.candidateProvenance({ ...m, build });
      assert.deepEqual(result.params.buildDefinition.resolvedDependencies, [workflow, {
        name: "release-candidate", uri: `git+https://github.com/example/hindsight-memory-router@${m.target.ref}`,
        digest: { gitCommit: sha },
      }]);
      assert.equal(result.params.runDetails.builder.id, "real-oidc-workflow");
      assert.deepEqual(JSON.parse(readFileSync(m.outputs.path, "utf8")), result.params);
      workflow.digest.gitCommit = sha;
      await assert.rejects(release.candidateProvenance({ ...m, build }), /workflow claims differ/);
    } finally {
      if (previous === undefined) delete process.env.RUNNER_TEMP;
      else process.env.RUNNER_TEMP = previous;
    }
  }));

test("non-main dispatches fail before preparation can inspect or mutate the repository", async () => {
  const github = new Proxy({}, { get() { assert.fail("entry rejection must precede GitHub access"); } });
  for (const ref of ["refs/heads/release/0.1.0", "refs/heads/fix/release", "refs/tags/v0.1.0"]) {
    const context = { workflow: "release", eventName: "workflow_dispatch", ref, sha: base };
    await assert.rejects(release.prepare({ github, context }), /Release dispatch is allowed only from main/);
  }
});

test("registry probe reports a tag in either registry and fails closed on errors", async () => {
  const stub = (statuses) => async (url, options) => {
    if (url.includes("token")) return { ok: true, status: 200, json: async () => ({ token: "t" }) };
    assert.equal(options.method, "HEAD");
    return { status: statuses.shift() };
  };
  assert.equal(await release.registryTagged("0.1.0", stub([404, 404])), false);
  assert.equal(await release.registryTagged("0.1.0", stub([404, 200])), true);
  assert.equal(await release.registryTagged("0.1.0", stub([200])), true);
  await assert.rejects(release.registryTagged("0.1.0", stub([500])), /HTTP 500/);
  await assert.rejects(release.registryTagged("latest", stub([])), /Invalid router version/);
});
