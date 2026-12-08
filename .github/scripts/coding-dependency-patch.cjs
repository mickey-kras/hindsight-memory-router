const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { dirname, join, relative } = require("node:path");

const PATCH = "integrations/integrations/coding-agents/router.patch";
const UPSTREAM = "integrations/integrations/coding-agents/UPSTREAM.json";
const MANIFEST = "diff --git a/package.json b/package.json\n";
const LOCK = "diff --git a/package-lock.json b/npm-shrinkwrap.json\n";
const DOCKER = "diff --git a/e2e/Dockerfile.base b/e2e/Dockerfile.base\n";

// Only the named sections may change. Recover their pristine inputs from the
// trusted baseline patch; no upstream checkout or network fetch is needed.
// files: [{ local, pristine, header }] with before/after keyed by local path.
function replaceSections(patch, upstream, files, before, after) {
  const sections = patch.split(/(?=^diff --git )/m);
  const headers = files.map((file) => file.header);
  const selected = sections.filter((section) => headers.some((header) => section.startsWith(header)));
  if (selected.length !== headers.length || !headers.every((header) => selected.some((section) => section.startsWith(header)))) {
    throw new Error("Missing coding patch sections");
  }
  const directory = mkdtempSync(join(tmpdir(), "coding-dependency-patch-"));
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("GIT_")));
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_NO_REPLACE_OBJECTS: "1",
  });
  const git = (args, input) =>
    execFileSync(
      "git",
      ["--no-lazy-fetch", "-C", directory, "-c", "core.autocrlf=false", "-c", "core.attributesFile=/dev/null", ...args],
      { env, input, maxBuffer: 32 * 1024 * 1024, stdio: ["pipe", "pipe", "pipe"] },
    );
  try {
    for (const { local } of files) {
      mkdirSync(dirname(join(directory, local)), { recursive: true });
      writeFileSync(join(directory, local), before[local]);
    }
    git(["apply", "--reverse", "--binary", "-"], selected.join(""));
    const listed = readdirSync(directory, { recursive: true, withFileTypes: true })
      .filter((entry) => !entry.isDirectory())
      .map((entry) => relative(directory, join(entry.parentPath, entry.name)))
      .sort();
    if (listed.join(",") !== files.map((file) => file.pristine).sort().join(",")) {
      throw new Error("Unexpected reconstructed coding files");
    }
    const pristine = Object.fromEntries(
      files.map(({ pristine: path }) => {
        const bytes = readFileSync(join(directory, path));
        if (createHash("sha256").update(bytes).digest("hex") !== upstream.files[path]) {
          throw new Error(`Coding dependency pristine hash mismatch: ${path}`);
        }
        return [path, bytes];
      }),
    );
    git(["init", "-q", "--object-format=sha1"]);
    const tree = (contents) => {
      git(["read-tree", "--empty"]);
      const entries = Object.entries(contents)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([path, bytes]) => {
          const sha = git(["hash-object", "-w", "--no-filters", "--stdin"], bytes).toString().trim();
          return `100644 blob ${sha}\t${path}\0`;
        });
      git(["update-index", "-z", "--index-info"], entries.join(""));
      return git(["write-tree"]).toString().trim();
    };
    const base = tree(pristine);
    const diff = (inputs) => {
      tree(Object.fromEntries(files.map(({ local }) => [local, inputs[local]])));
      return git([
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
        base,
      ]).toString();
    };
    // Reject drift rather than silently accepting a noncanonical baseline.
    if (diff(before) !== selected.join("")) throw new Error("Coding dependency baseline patch differs");
    const replacements = diff(after)
      .split(/(?=^diff --git )/m)
      .filter(Boolean);
    if (
      replacements.length !== headers.length ||
      !headers.every((header) => replacements.some((part) => part.startsWith(header)))
    )
      throw new Error("Unexpected coding dependency diff");
    return sections
      .map((section) => {
        const header = headers.find((candidate) => section.startsWith(candidate));
        return header ? replacements.find((part) => part.startsWith(header)) : section;
      })
      .join("");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const DEPENDENCY_FILES = [
  { local: "package.json", pristine: "package.json", header: MANIFEST },
  { local: "npm-shrinkwrap.json", pristine: "package-lock.json", header: LOCK },
];
const dependencyInputs = ({ packageJson, shrinkwrap }) => ({ "package.json": packageJson, "npm-shrinkwrap.json": shrinkwrap });

function codingDependencyPatch(patch, upstream, before, after) {
  return replaceSections(patch, upstream, DEPENDENCY_FILES, dependencyInputs(before), dependencyInputs(after));
}

// Docker digest updates change only the e2e base image's FROM line.
function codingDockerPatch(patch, upstream, before, after) {
  const files = [{ local: "e2e/Dockerfile.base", pristine: "e2e/Dockerfile.base", header: DOCKER }];
  return replaceSections(patch, upstream, files, { "e2e/Dockerfile.base": before }, { "e2e/Dockerfile.base": after });
}

module.exports = { PATCH, UPSTREAM, codingDependencyPatch, codingDockerPatch };
