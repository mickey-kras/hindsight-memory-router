const { createHash } = require("node:crypto");
const { DOCKERFILE } = require("./docker-provenance.cjs");
const { ROOT, INPUTS, generatedPaths } = require("./dependency-files.cjs");

async function readFile(github, repo, path, ref) {
  const { data } = await github.rest.repos.getContent({ ...repo, path, ref });
  if (data?.type !== "file" || data.submodule_git_url !== undefined || data.target !== undefined) {
    throw new Error(`Not a regular file: ${path}`);
  }
  let content = data;
  // Contents omits bytes above 1 MiB. Resolve only the blob from this pinned
  // path/ref response, never a moving branch or a supplied download URL.
  if (data.encoding === "none") {
    if (!/^[0-9a-f]{40}$/.test(data.sha) || data.content !== "" || !Number.isSafeInteger(data.size) || data.size < 0) {
      throw new Error(`Invalid file metadata: ${path}`);
    }
    ({ data: content } = await github.rest.git.getBlob({ ...repo, file_sha: data.sha }));
    if (content?.sha !== data.sha || content.size !== data.size) throw new Error(`Invalid blob metadata: ${path}`);
  }
  if (content.encoding !== "base64" || typeof content.content !== "string") {
    throw new Error(`Invalid file encoding: ${path}`);
  }
  const encoded = content.content.replace(/[\r\n]/g, "");
  const decoded = Buffer.from(encoded, "base64");
  if (decoded.toString("base64") !== encoded) throw new Error(`Invalid file content: ${path}`);
  if (data.encoding === "none") {
    const sha = createHash("sha1").update(`blob ${decoded.length}\0`).update(decoded).digest("hex");
    if (decoded.length !== data.size || sha !== data.sha) throw new Error(`Invalid blob content: ${path}`);
  }
  return decoded.toString("utf8");
}

// A Dependabot PR that touches the integrations packages may change only their
// dependency inputs, the e2e base image and the generated artifacts; a
// preparation commit must pass the same checks as before auto-merge.
async function validatePullRequest(github, context, core) {
  const pull = context.payload.pull_request;
  if (!pull || pull.user?.login !== "dependabot[bot]" || pull.user.id !== 49699333) {
    core.info("Not a Dependabot PR; integrations dependency scope does not apply");
    return;
  }
  const params = { ...context.repo, pull_number: pull.number };
  const files = await github.paginate(github.rest.pulls.listFiles, { ...params, per_page: 100 });
  if (!files.some((file) => file.filename.startsWith(`${ROOT}/`))) {
    core.info(`#${pull.number}: no integrations changes`);
    return;
  }
  const allowed = new Set([DOCKERFILE, ...generatedPaths()]);
  const outside = files.filter((file) => file.status !== "modified" || !allowed.has(file.filename));
  if (!files.some((file) => INPUTS.includes(file.filename) || file.filename === DOCKERFILE) || outside.length) {
    throw new Error(
      `Dependabot integrations PR changes files outside its allowed set: ${outside.map((file) => file.filename).join(", ")}`,
    );
  }
  const { data: current } = await github.rest.pulls.get(params);
  if (current.head.sha !== pull.head.sha) throw new Error("PR head changed during validation");
  const commits = await github.paginate(github.rest.pulls.listCommits, { ...params, per_page: 100 });
  const { dependencyCommits } = require("./dependabot-preparation.cjs");
  const original = await dependencyCommits(github, context.repo, current, commits);
  core.info(
    `#${pull.number}: integrations dependency scope passed (${original.length === commits.length ? "awaiting preparation" : "prepared"})`,
  );
}

module.exports = { readFile, validatePullRequest };
