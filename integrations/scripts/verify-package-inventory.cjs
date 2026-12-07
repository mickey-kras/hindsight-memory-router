// Checks that PACKAGE_SHA256 lists exactly the tarballs `npm pack` writes for both packages.
const { readFileSync } = require("node:fs");
const { isDeepStrictEqual } = require("node:util");

const MANIFESTS = ["package.json", "src/upstream/coding-agents/package.json"];

const tarballs = MANIFESTS.map((path) => {
  const { name, version } = JSON.parse(readFileSync(path, "utf8"));
  if (!/^@[a-z0-9-]+\/[a-z0-9-]+$/.test(name) || !/^[0-9A-Za-z.+-]+$/.test(version)) {
    throw new Error(`Invalid package identity in ${path}`);
  }
  return `packages/${name.slice(1).replace("/", "-")}-${version}.tgz`;
});
const lines = readFileSync("PACKAGE_SHA256", "utf8").split("\n");
if (
  lines.length !== tarballs.length + 1 ||
  lines.at(-1) !== "" ||
  !lines.slice(0, -1).every((line) => /^[0-9a-f]{64} {2}packages\/[a-z0-9.-]+\.tgz$/.test(line))
) {
  throw new Error("Invalid package checksums");
}
const listed = lines.slice(0, -1).map((line) => line.slice(66));
if (!isDeepStrictEqual(listed.sort(), tarballs.sort())) throw new Error("Package checksum mismatch");
