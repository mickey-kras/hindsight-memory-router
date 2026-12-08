const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const semver = require("semver");
const { packageAssets } = require("./release.cjs");

const registry = "https://registry.npmjs.org";
// Package name -> directory its release tarball is packed into.
const locations = {
  "@mickey-kras/memory-router-ui": "",
  "@mickey-kras/hindsight-memory-router-openclaw": "integrations/packages/",
  "@mickey-kras/hindsight-memory-router-coding-agents": "integrations/packages/",
};

async function metadata(name, version) {
  const response = await fetch(`${registry}/${encodeURIComponent(name)}/${encodeURIComponent(version)}`, {
    signal: AbortSignal.timeout(30_000),
    redirect: "error",
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`npm metadata request failed: HTTP ${response.status}`);
  return response.json();
}

function verifyPublished(pkg, published, integrity) {
  if (published.name !== pkg.name || published.version !== pkg.version || published.dist?.integrity !== integrity) {
    throw new Error(`npm integrity mismatch: ${pkg.name}@${pkg.version}`);
  }
  if (published.dist?.attestations?.provenance?.predicateType !== "https://slsa.dev/provenance/v1") {
    throw new Error(`npm provenance missing: ${pkg.name}@${pkg.version}`);
  }
}

async function publishPackages({
  packages,
  checkOnly = false,
  read = readFileSync,
  lookup = metadata,
  publish = (args) => execFileSync("npm", args, { stdio: "inherit", timeout: 120_000 }),
  wait = sleep,
  now = () => performance.now(),
}) {
  const names = Object.keys(locations);
  if (
    !Array.isArray(packages) ||
    packages.length !== names.length ||
    names.some((name) => packages.filter((pkg) => pkg.name === name).length !== 1)
  ) {
    throw new Error("Invalid npm package inventory");
  }
  const prepared = packages.map((pkg) => {
    const filename = `${pkg.name.slice(1).replace("/", "-")}-${pkg.version}.tgz`;
    if (!semver.valid(pkg.version) || semver.prerelease(pkg.version) || pkg.path !== `${locations[pkg.name]}${filename}`) {
      throw new Error(`Invalid npm package path or version: ${pkg.name}`);
    }
    const bytes = read(pkg.path);
    if (createHash("sha256").update(bytes).digest("hex") !== pkg.sha256) {
      throw new Error(`Release package checksum mismatch: ${pkg.name}`);
    }
    return { pkg, integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}` };
  });
  // Check every package before making any irreversible publication.
  for (const item of prepared) {
    item.existing = await lookup(item.pkg.name, item.pkg.version);
    if (item.existing) verifyPublished(item.pkg, item.existing, item.integrity);
  }
  if (checkOnly) return;
  for (const { pkg, integrity, existing } of prepared) {
    if (existing) continue;
    const latest = await lookup(pkg.name, "latest");
    if (latest && !semver.valid(latest.version)) throw new Error("Invalid npm latest version");
    const tag = latest && semver.gt(latest.version, pkg.version) ? `release-${pkg.version}` : "latest";
    publish(["publish", resolve(pkg.path), "--registry", registry, "--access", "public",
      "--provenance", "--ignore-scripts", "--tag", tag]);
    // npm can accept a publication several minutes before serving its metadata.
    // Registry errors count as not yet visible; one slow request may overrun the window.
    const deadline = now() + 1_200_000;
    let delay = 10_000;
    let lastError;
    const poll = async () => {
      try {
        return await lookup(pkg.name, pkg.version);
      } catch (error) {
        lastError = error;
        return null;
      }
    };
    let published = await poll();
    while (!published) {
      const remaining = deadline - now();
      if (remaining <= 0) {
        const cause = lastError ? ` (last error: ${lastError.message})` : "";
        throw new Error(`npm publication not visible: ${pkg.name}@${pkg.version}${cause}; rerun failed jobs once npm serves it`);
      }
      await wait(Math.min(delay, remaining));
      delay = Math.min(delay * 2, 60_000);
      published = await poll();
    }
    verifyPublished(pkg, published, integrity);
  }
}

// The UI checksum comes from image-digests.txt, recorded before the release became immutable.
// A check run before that point (or in a dry run) hashes the tarball it just packed.
function releasePackages({ checkOnly, read = readFileSync, assets = packageAssets }) {
  const manifest = JSON.parse(read("release.json", "utf8"));
  const integrations = assets();
  if (JSON.stringify(integrations) !== JSON.stringify(manifest.packages)) {
    throw new Error("Release package inventory changed");
  }
  const ui = JSON.parse(read("ui/package.json", "utf8"));
  const path = `${ui.name.slice(1).replace("/", "-")}-${ui.version}.tgz`;
  let sha256 = createHash("sha256").update(read(path)).digest("hex");
  if (!checkOnly) {
    const recorded = read("image-digests.txt", "utf8").trim().split("\n").filter((line) => line.startsWith("ui-package="));
    if (recorded.length !== 1 || recorded[0] !== `ui-package=sha256:${sha256}`) {
      throw new Error("Release UI package checksum mismatch");
    }
  }
  return [{ name: ui.name, path, version: ui.version, sha256 }, ...integrations];
}

if (require.main === module) {
  const checkOnly = process.argv.includes("--check");
  Promise.resolve()
    .then(() => publishPackages({ packages: releasePackages({ checkOnly }), checkOnly }))
    .catch((error) => {
      console.error(error.message);
      process.exitCode = 1;
    });
}

module.exports = { publishPackages, releasePackages, metadata };
