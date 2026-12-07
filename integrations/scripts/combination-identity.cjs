const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");

async function assertLiveness(response) {
  assert.equal(response.status, 200, "Router liveness request must succeed");
  assert.equal((await response.json()).status, "alive", "Router must report alive");
}

// The running router distribution must be the one built from this checkout.
function verifyRouterVersion({ source, compose, run = execFileSync }) {
  const project = readFileSync(source, "utf8")
    .split(/^\[/m)
    .find((section) => section.startsWith("project]"));
  const expected = project?.match(/^version = "([^"]+)"$/m)?.[1];
  assert.match(expected ?? "", /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/, "Invalid checked-out router version");
  const actual = run(
    compose[0],
    [
      ...compose.slice(1),
      "exec",
      "-T",
      "memory-router",
      "python",
      "-c",
      "from importlib.metadata import version; print(version('hindsight-memory-router'))",
    ],
    { encoding: "utf8" },
  );
  assert.equal(actual, `${expected}\n`, "Running router distribution must match checked-out source");
}

if (require.main === module) {
  verifyRouterVersion({ source: process.argv[2], compose: process.argv.slice(3) });
}

module.exports = { assertLiveness, verifyRouterVersion };
