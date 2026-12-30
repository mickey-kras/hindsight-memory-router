# Releases

[Documentation](README.md) | [Repository](../README.md)

## Run a release

One release publishes the router image, the quarantine UI package and both integrations packages from one frozen candidate.

1. Merge the intended version changes and code into `main`.
2. Select **Actions > release > Run workflow > main**.
3. The run validates main, including Sonar, and freezes `release/X.Y.Z`.
   It builds the router image and all npm tarballs from that candidate.
   After the candidate passes all release gates, the run publishes the changed artifacts, signatures, attestations and the immutable release `vX.Y.Z`.
   It promotes `latest`.
   It queues the next-version PR.
   It removes the published branch.

### Dry run

Set **dry_run** to check a candidate without publication.
The run freezes `release/X.Y.Z` and runs every release gate, including the combination smoke and the npm availability checks.
It does not log in to registries, push images, create the tag or release, or publish to npm.
At the end, the `delete-dry-run` job deletes the candidate branch.

A dry run needs a version that no tag and no candidate of the same snapshot reserves.
If the deletion fails, the next dispatch replaces the left-over dry-run branch.

The release workflow is the publication entry point.
`main` runs automatically on pushes or through its validation dispatch without inputs.
It never publishes.
Creating or updating a new release branch does not start another publication run.

A release dispatch from a branch other than `main` fails at the entry guard.
This occurs before validation, candidate checkout, or release credential use.

The workflow graph has separate main and candidate validation stages.
Candidate jobs clone and scan the frozen candidate SHA.
The GitHub workflow source stays the selected dispatch SHA.
The release baseline keeps Sonar and architecture validation.
Pages publication and PR branch updates run in ordinary main workflows.
The release baseline excludes these jobs.

The summary of the run records the candidate and baseline commits.
The candidate is the main commit that the run selected and validated.
Merges to main during the run do not stop preparation.
Preparation stops only if that commit is no longer on main.
Native retries keep the original selected snapshot even if main advances later.
A new dispatch does not select an older main snapshot.

After publication, automation opens a PR that increases `release-version.json` to the next patch version.
It enables squash auto-merge after required checks pass.
Retries make sure that the PR contains only that version change.
PR creation and later branch updates use the Release App.
This lets GitHub start required PR checks without the approval that `GITHUB_TOKEN` updates must have.
The App has no workflow-write permission.

The updater reports denied workflow-file updates as failures. A maintainer must rebase them.
After automation queues the version PR, it deletes the published `release/X.Y.Z` branch.
It also deletes older release branches still at their immutable published tags.
It keeps advanced branches.
The single release run pauses Dependabot auto-merge through publication and the steps after it.

Avoid manual merges until the run finishes.
Only automation creates release branches and tags.

The release tags are lightweight and unsigned.
Examine the artifacts by their recorded digest. Compare them with the immutable GitHub release and the cosign signatures.
The reusable signing workflow is `publish.yml`.

A release started on main has its actual main workflow identity.
The SLSA provenance of the image keeps that source.
It adds a `release-candidate` resolved dependency that names the release ref and exact candidate commit.

Check that dependency against the release tag and `image-digests.txt`.
The provenance helper examines GitHub OIDC signatures and binds claims to the executing workflow.
Cosign signs provenance and CycloneDX predicates for each registry digest.

Before publication, the workflow examines the local bundle and the registry, uploads the GitHub attestation, and examines it with the GitHub CLI through repository discovery.
If the registry or GitHub does not show the new attestation yet, the workflow tries that lookup again for about 90 seconds. All other verification failures stop the release immediately.
Workflow artifacts keep the examined Sigstore bundles.

## Versions and inputs

| Part | Version source | Tag or registry version |
| --- | --- | --- |
| Release | `release-version.json` | Git tag and GitHub release `vX.Y.Z` |
| Router image and Python package | `pyproject.toml` | Image tag `X.Y.Z` in GHCR and Docker Hub |
| Quarantine UI | `ui/package.json` | npm `@mickey-kras/memory-router-ui` |
| OpenClaw | `integrations/package.json` | npm `@mickey-kras/hindsight-memory-router-openclaw` |
| Coding agents | `integrations/src/upstream/coding-agents/package.json` | npm `@mickey-kras/hindsight-memory-router-coding-agents` |

Versions advance independently.
Use plain SemVer.
Below 1.0, minor versions show breaking changes and patch versions show compatible fixes.

Review version changes on main.
Refresh the locks and the provenance.
Rebuild changed packages.
Refresh `integrations/PACKAGE_SHA256` and `integrations/PACKAGE_NIX_HASHES`.

The release version names the tested combination.
Matching version numbers do not imply compatibility.
An upstream Hindsight upgrade does not dictate any part's version number.

### Same bytes, new version

You can use a published package version again only with the same bytes.
The `integrations` CI job checks the integrations packages on each PR and each push to main that changes them.
It compares each built package with the assets of all published releases and with npm.
If the bytes change and the version stays the same, the job fails and shows the package name. Increase that version in the same PR.
Dependabot preparation increases the version for dependency updates.

The router image follows the same rule through its inputs.
Preparation computes a fingerprint of the image inputs: `Dockerfile`, `.dockerignore`, the requirements files, `pyproject.toml`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `licenses/`, `memory_router/` and `writer_registry.example.json`.

Preparation assigns the router version. Do not change it by hand.

- If an earlier release has the same fingerprint, apart from the version line in `pyproject.toml`, the run uses that image and its version again.
  It checks that both registries resolve the version tag to the recorded digest.
  It does not push, sign or attest the image again. `image-digests.txt` keeps the earlier digests and has no `sbom=` line.
  The release notes name the release that built the image.
- If no release shipped the `pyproject.toml` version or a newer one, the run keeps that version. It builds, scans and pushes a new image.
- Otherwise, preparation selects the next patch version after the newest shipped router version.
- A failed or canceled candidate can leave a version tag in a registry without a release. Preparation skips that version.

Preparation also assigns the UI package version.
Its fingerprint covers `ui/` and the Node and npm versions that `publish.yml` packs it with.

- If an earlier release has the same fingerprint, apart from the version, the run uses that version again. npm already has those bytes.
- If npm has neither the `ui/package.json` version nor a newer one, the run keeps that version.
- Otherwise, preparation selects the next patch version after the newest version on npm.

If npm already has an integrations package version with other bytes, preparation fails. Increase that package version on main.

Preparation writes the assigned versions into the candidate.
After publication, the follow-up PR copies them to main.

On reuse, the candidate pulls the recorded digest and runs every gate against it. Publication checks that the tested image is that digest.

A created release branch keeps its version for its own main snapshot, including after failure or cancellation.
A dispatch from another snapshot replaces the branch when it has no tag and no GitHub release.
A tag or a GitHub release reserves the version.
Failure before branch creation does not reserve a version.

`release-version.json` is the lowest release version.
If a release from another snapshot already published that version, preparation selects the next free patch version.
Preparation writes the selected version into the candidate.
After publication, the follow-up PR moves `release-version.json` on main past the published version.

### Tested combination

CI tests the integrations packages against the router image built from the same commit, with the same Hindsight pin.
`release.json` identifies the exact tested combination.
It records the release version, the router version and image inputs, any reused image, package versions and checksums, Hindsight, upstream integration provenance and the `nix-openclaw` commit.
The Nix pin is deployment metadata.

CI does not launch every coding harness or Nix OpenClaw.

Router main resolves the latest stable Hindsight one time for its checks. Preparation freezes a new resolution in `compat/hindsight.json` and `release.json`.
The release runs never look up a newer upstream version.

Ordinary PRs use the reviewed router and Hindsight pins in `.github/scripts/combination.cjs`. Release PRs use `release.json`.
The combination smoke tests the packaged OpenClaw retain and recall, a packaged Codex hook and the coding-agent package's MCP knowledge tools.
It uses a real router, Hindsight and a deterministic test LLM.
The candidate repeats it against the frozen candidate image.
It verifies the installed router distribution against the version in `pyproject.toml`.

### Artifacts

The router publishes the tested Linux amd64 image to GHCR and Docker Hub with version and commit tags.
It signs and attests the digest and records `image-digests.txt`.
It builds a CycloneDX SBOM from the pushed digest.
It normalizes the SBOM for reproducible bytes.
It attests the SBOM to both registries as an OCI referrer.

The workflow attaches the SBOM to the GitHub release as `sbom.cdx.json`.
It records the checksum as `sbom=` in `image-digests.txt`.
It builds the quarantine UI package with `npm pack` in `ui/`.
It signs the tarball keyless with cosign sign-blob.
It attaches `mickey-kras-memory-router-ui-<version>.tgz` and its `.sigstore.json` bundle to the release.
It records the tarball checksum as `ui-package=` in `image-digests.txt`.

Preparation assigns the UI version. Do not change it by hand.

The workflow packs the integrations packages from the candidate with the pinned npm CLI.
It checks them against `integrations/PACKAGE_SHA256`.
It attaches the tarballs, `PACKAGE_SHA256` and `PACKAGE_NIX_HASHES` to the release.
The checksums in `release.json` and the immutable release identify them.
npm provenance attests their build.

Before it publishes the immutable GitHub release, the workflow checks all three packages in npm.
An existing version must have the same tarball bytes and provenance.
This check does not reserve the npm version.
The publication step checks it again.

The workflow examines the immutable GitHub assets and the UI signature.
It then publishes those exact tarballs to public npm with OIDC and provenance.
It does not rebuild or repack them.
It skips versions that npm already has with the same SHA-512 integrity and provenance.
Mismatches fail.

If npm rejects different bytes after the GitHub release is immutable, do not replace either artifact.
Increase the package version through a main PR.
Update the locks and pins to match.
After that PR merges, start a new release from main.
A retry of the old run uses the same frozen bytes and cannot resolve this conflict.

`latest` tracks the highest released version.
Fixes for older version lines cannot move it backwards.

Each pull request runs a dependency review.
The check rejects added or updated dependencies with HIGH or CRITICAL advisories.
`.github/dependency-review-config.yml` enables vulnerability checks and disables automated license checks.
Review dependency licenses manually under the [dependency license policy](../SECURITY.md#dependency-licenses).
Existing dependencies do not prove license approval.

## One-time setup

1. Merge reviewed automation through existing gates.
   Keep the guard enabled.
   Never write false statuses.
   Never give the release App a guard bypass.
2. Create a dedicated GitHub App installed only here.
   Grant **Contents: Read and write**, **Pull requests: Read and write**, and the implicit **Metadata: Read**.
   Grant **no Administration** permission.
   Create environment **release-automation**, restricted to `main` and `release/*`.
   Add environment secret `RELEASE_APP_PRIVATE_KEY`.

   Add repository variable `RELEASE_APP_ID`.
   Configure no environment reviewers.
3. Generate the import files for the rulesets:

   ```sh
   node .github/scripts/release-settings.cjs YOUR_NUMERIC_APP_ID /tmp/release-rulesets
   ```

4. In **Settings > Rules > Rulesets**, import or update all five generated rulesets.
   Only the creation rules and the deletion-only **Release branch deletion** rule let the App bypass them.
   The protections of release branches and tags have no bypass.
   Keep main protections and **Enforce release tag names** accepting `vX.Y.Z`.
   Exclude `refs/heads/release/*` from work-branch naming.

   After import, confirm every rule appears in Settings.
   The template uses preview rule types such as copilot_code_review.
   Re-import or adjust missing rules before you rely on this procedure.
5. Enable **immutable releases**.
   Review all bypass actors in Settings.
   Run the following command with your owner `gh` login:

   ```sh
   node .github/scripts/release-settings.cjs --review-immutable-settings YOUR_NUMERIC_APP_ID OWNER/REPO
   ```

   Save the JSON as environment variable `RELEASE_SETTINGS_REVIEW` in **release-automation**.
   The flag confirms your manual immutable-setting check.
   Preflight rejects redacted bypass actors without this review.
   It also rejects changed ruleset revisions.
   Recheck settings after changes.
   Regenerate the review after changes.
6. For the router, confirm `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` and Actions access to GHCR.
   Enable the Dependency graph in **Settings > Code security** for PR dependency review.
   Protect the version and commit tags in each registry that supports it.
   Leave `latest` mutable.
   Git tag rules do not protect registry tags.
7. Examine the `main` CI.
   Dispatch the release workflow with **dry_run**.
   Then dispatch it without **dry_run**.
   Examine the manifest, the immutable release and the registry digests.

The release fix PRs use the independent implementation App and owner-reviewed squash merges.
After activation of the CI review ruleset, every fix PR requires approval.
The person who approves the latest push must not be its pusher.
CI changes also need code-owner approval.

Follow the activation procedure below.
Dry-run and release checks stay mandatory.
Sonar runs only on `main` by design.
The release tests, CodeQL, Aislop and Trivy stay mandatory.

## npm first publication

[Trusted publishing requirements](https://docs.npmjs.com/trusted-publishers/):
GitHub-hosted runner, Node >=22.14, npm >=11.5.1, `id-token: write`, a public repository and a public package.
The workflow pins its npm CLI and uses no npm token secret.

The workflow publishes `@mickey-kras/memory-router-ui`, `@mickey-kras/hindsight-memory-router-openclaw` and `@mickey-kras/hindsight-memory-router-coding-agents`.
Complete these steps for each package before its first automated publication.
For a package that moved from another repository, only step 2 applies.

1. If the scoped package does not exist, publish a bootstrap version from a disposable checkout.
   Set the package version and its lockfile to an unused version lower than the intended release, for example `0.0.0`.
   Build with `npm ci --prefix ui`.
   Pack with `npm pack ./ui --pack-destination .`.
   Run `npm login` locally.

   Run `npm publish ./mickey-kras-memory-router-ui-0.0.0.tgz --access public --ignore-scripts --tag bootstrap`.

   Keep bootstrap edits out of main.
   This setup version has no CI provenance and is not a release.
   Never use the intended release version for setup.
   You cannot overwrite an npm version.
2. In each npm package's **Settings > Trusted publishing**, add GitHub Actions.
   Replace any entry for another repository:

   | Field | Value |
   | --- | --- |
   | Owner | `mickey-kras` |
   | Repository | `hindsight-memory-router` |
   | Workflow filename | `release.yml` |
   | Environment | `release-automation` |
   | Allowed action | Direct `npm publish` |

   The npm registry checks the caller `release.yml`.
   Cosign's signing identity is the reusable `publish.yml`.
   Restrict publication access to accounts with 2FA.
   Disallow tokens.
   Newly configured trust must complete a publish within npm's configuration expiry window.
3. Dispatch **release** from main.
   Use new package versions, or published versions that have the same bytes and provenance.
   If npm publication fails, the run keeps the candidate and skips the version-bump and branch-deletion steps.
   After you correct npm setup, rerun failed jobs.
4. Confirm `npm view <package>@<version> dist --json` reports integrity and provenance.
   For the UI package:
   Download with `npm pack @mickey-kras/memory-router-ui@<version> --ignore-scripts`.
   Compare SHA-256 with `ui-package=` in the GitHub release's `image-digests.txt`.
   Examine the signature with [the UI instructions](../ui/README.md#package).

Examine the installation, download, integrity and provenance against the actual public registry before you mark first publication complete.
If you publish a release version manually without provenance, you must publish a new package version.
The retry check does not bypass provenance.

## Recovery

- **Code checks fail:** Fix the code through a PR to main.
  Dispatch release again.
  If the failed candidate has no tag and no GitHub release, the new candidate replaces it at the same version.
  New release candidates always originate from reviewed main.
  A change to a kept candidate is not a retry.
- **Package fix:** Update the package on main.
  Update its version.
  Dispatch release again.
- **Different pins or automation:** Merge the change to main and dispatch release again.
- **Credential, upload, signing or alias failure:** Correct the cause.
  Select **Re-run failed jobs** on the original release run.
  A repeated dispatch from the same main snapshot links that original run and requests its native retry.
  It does not prepare another candidate.
  The summary links active and successful runs without duplication.
  The new run summary explicitly reports this recovery redirect.

  There is no polling workflow.
- **Canceled:** Select **Re-run all jobs** on the original release run.
  Alternatively, dispatch release again from the same snapshot.
  Cancellation preserves state and never schedules a retry or failure issue.
- **Partial publication:** The router restores the tested image and original release assets from the kept artifacts of the same run.
  These assets include the UI signature bundle.
  The router then repeats the smoke tests and the scans.
  Existing tags and assets must match.
  If kept bytes are missing after publication starts, the run fails and stops all publication.
- **Version-bump follow-up failure:** Select **Re-run failed jobs**.
  The branch stays until automation queues the version PR.
  Retries use that PR again and keep its required checks.
- **Delay of npm visibility:** After npm accepts a package, the publisher checks its metadata for up to 20 minutes.
  Temporary registry failures do not stop these checks. Integrity or provenance mismatches stop publication.
- **Bytes must change after publication began, or saved image expired:** Use a new version.
- **Released:** Automation deletes the branch.
  The tag and the immutable release stay.
  A native full rerun of the unified main dispatch can recover the exact candidate from its published tag.
  This works even after main advances to the next development version.
  The original kept bytes stay necessary.

Do not merge release fixes during publication. GitHub and the registries do not publish atomically.
Use the recorded digests to recover a partial publication.

### Cleanup and older runs

Failure cleanup keeps prepared branches, including a branch created before preparation lost its
acknowledgement. Registry cleanup stays scoped to unpublished version and commit tags and their signing
and attestation artifacts. It preserves `latest`, other versions, tags owned by a newer digest, and
images referenced by any existing Git tag or release. Cleanup errors do not hide the original failure.
The tested image stays available for a retry for 30 days. Cancellation leaves candidate and registry
state available for an explicit retry.

Existing releases and branches prepared before consolidation keep their frozen automation.
Recover them through their original push-triggered release run.
Repeated preparation recognizes their legacy run identity.
They do not automatically migrate to the new dispatch pipeline.
If GitHub cannot start an old run after branch deletion, use a new version.
The new main-dispatch recovery does not change GitHub's startup behavior for old workflows.

The workflow reports a missing originating run as a failure.

Releases from the former integrations repository stay in that repository.
Their tags and assets do not move.


## SonarQube masking helper

The router repository owns the SonarQube endpoint masking helper.
There is one implementation: `.github/scripts/mask-sonar-context.py`. Its tests are in `tests/test_sonar_privacy.py`.
Router workflows call the helper at their own revision. No other copy exists.

## CI policy admission

The `policy` workflow runs from the trusted base with `pull_request_target`.
It reads candidate files through the GitHub API.
It never uses `git checkout` to load PR code.
It never executes PR code.
The YAML parser comes from `.github/scripts` at the executing `github.workflow_sha`.
Its installation disables lifecycle scripts.

The guard never loads the candidate manifest, lockfile or parser.

The required check stays `guard / guard`.
Do not call the guard from a candidate `pull_request` workflow.
That would let the candidate replace its own validator.

### Scanner inputs

Security and Aislop use tools, helpers and settings from one reviewed commit.
The commit reference is immutable.
Each job scans the proposed code in a separate directory.
It does not install packages from that code.

For Node audits, the job copies manifests and lockfiles without npm settings.
Python audits accept only pinned versions with SHA-256 hashes and do not invoke pip.

Semgrep uses trusted rules. Candidate ignore files and inline exclusions cannot suppress its findings.
Gitleaks uses trusted exclusions and scans the complete Git history, including binary-marked files.
Aislop uses trusted settings and rejects candidate links.
It rejects exclusion directives for Aislop, ESLint, Oxlint and Biome.

Existing Python inline `noqa` and `nosec` exclusions keep their current behavior.
CodeQL uses its pinned action without a candidate build.

A scanner pin update changes the trusted execution contract and requires policy migration.
The initial change uses the administrative migration procedure below.
Do not remove required checks or replace their results.

### Lockfile checks

The guard checks `.github/scripts/package-lock.json` as npm lockfile version 3.
Each dependency must have these properties:

- An HTTPS tarball from exactly `registry.npmjs.org`.
- A tarball path that matches its package name and version.
- Canonical SHA-512 integrity.
- No new install script compared with the immutable base lockfile.

The guard rejects linked packages, bundled packages and nested shrinkwrap files.
The root dependency declarations must match the separately checked `package.json`.
These checks constrain the source and installation behavior.
They do not prove that registry content is safe or free from vulnerabilities.
Dependency review, audit and all other required CI checks still apply.

Changes to `.npmrc` in the repository root, `.github`, or `.github/scripts` are forbidden.
A shadow `.github/scripts/npm-shrinkwrap.json` is also forbidden.
This restriction applies when the checked lockfile has no changes.
These files can redirect registry requests or replace the checked lockfile.

A routine lockfile update does not need changes to the guard hashes.
Do not restore a lockfile hash allowlist.
Do not admit an old vulnerable lockfile to release a package.

### Code approval

Executable workflows, helpers and security configuration keep one reviewed hash per path.
Replace the existing hash when you update an admission.
Do not append an older version.
Policy source must equal the trusted base or receive the same independent review as an unknown code hash.

The guard can admit a new code hash in the same PR only when all these conditions apply:

- A GitHub App bot (`type: Bot`) is the PR author.
  It must be separate from the owner.
  A machine-user account has `type: User` and cannot use this approval path.
- The base branch's `.github/CODEOWNERS` assigns `/.github/` to `@mickey-kras`.
- Live branch rules need code-owner approval and at least one approval.
  They dismiss stale approvals.
  They need approval of the latest push by someone other than its pusher.
  The applicable repository ruleset must be active and have no bypass actors.
  The guard checks its current source and review parameters.
  If the API does not show bypass actors, the guard needs the administrator's readback for that revision of the ruleset.
- The owner's latest decisive review is `APPROVED` for the exact current head SHA.
  A later change request or dismissal invalidates it.
  API errors cause the guard to fail.

Approval admits only the changed code hash.
It cannot override workflow security checks, malformed lockfiles, removal protection or required CI checks.
Protected workflows must keep their existing execution controls from the immutable base.
These include jobs, dependencies, conditions and the order of existing steps.
Existing commands, action targets, inputs, environment variables and failure handling must stay unchanged.
Action commit pins can change.

Independent owner review can admit more jobs or steps in the same PR.
Reviewers must check that additions do not weaken existing checks.
Removal or change of mandatory controls requires an explicit trusted-policy migration.
Ordinary hash approval is not enough.

After approval, rerun the failed trusted-base `policy` job.
The next push requires a new approval and run.
Native rules dismiss stale reviews even after a successful job.
Human review and agent-generated code must never use the same owner credential.

### One-time administrative activation

1. Create a separate implementation GitHub App.
   Install it in the repository.
   Give it only the necessary contents, pull-request and workflow write permissions.
   Keep administration, review approval and release credentials out of this identity.
   Configure the implementation connection to use the App.
   Check that a test PR has that bot as its author.
   The human owner must review it independently.
2. Add `.github/CODEOWNERS`.
   Import `.github/rulesets/require-ci-owner-review.json` as a separate active ruleset for the default and release branches.
   Keep existing status checks, protections and bypass restrictions.
   A JSON file in Git does not activate a rule.
   This template requires one review for every PR and code-owner approval for CI files.
   The review ruleset must have no bypass actors.
3. Check the live rule through `GET /repos/{owner}/{repo}/rules/branches/{branch}`.
   Get its `ruleset_id`.
   With an administrator's local `gh` login, read the full ruleset:

   ```sh
   gh api repos/mickey-kras/hindsight-memory-router/rulesets/RULESET_ID --jq 'if has("bypass_actors") and .bypass_actors == [] then {repository: .source, ruleset_id: .id, updated_at: .updated_at, bypass_actors: []} else error("Administrator readback must show no bypass actors") end'
   ```

   Replace `RULESET_ID` with the applicable rule's numeric ID.
   Store the JSON output in the repository Actions variable `CI_POLICY_SETTINGS_REVIEW`.
   Only an administrator can configure this trusted variable.
   Never give the guard an administrator token.

   The normal read-only token can hide bypass actors.
   The guard then needs an exact repository, ruleset ID and `updated_at` match with this readback.
   Missing, malformed or stale data disables same-PR code approval.
   After any ruleset change, repeat the administrator readback.
   A visible bypass list must always be empty, even with a matching readback.

   Test a policy PR that the bot created.
   Without review, it must fail.
   Approval of the exact head must pass.
   A later push or dismissed review must prevent the merge.
4. In repository **Settings > Actions > Policies**, add an active event policy.
   Apply it to `.github/workflows/policy-guard.yml` and allow `pull_request_target`.
   Keep all other event and actor restrictions.
   If actor rules apply, let the implementation App and Dependabot run the guard.
   Check the inherited policies and **Policy insights** for blocks.
   Test a new PR and a later push. Confirm that `guard / guard` runs on each current head.
   Record the policy settings, run links and head SHAs in the migration PR.
   Complete this check before you make `guard / guard` mandatory.

   The default policy for public repositories will block this event from November 2, 2026.
   See [Event policies for GitHub Actions](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution).
   The guard must only run trusted base code and inspect candidate files as data.
5. Merge the migration through the existing protected process.
   If the old guard cannot admit the migration, the owner must record a one-time exception in that PR.
   Record the exact reviewed head, evidence and inherited failures.
   The owner must explicitly authorize this initial exception.
   Never write false check results or introduce a permanent bypass.

Until the administrator installs the independent bot and activates the live rules, same-PR code approval stays disabled.
Repository files cannot create the App, change the connection identity or activate rulesets.
After activation, use the single-PR review procedure.
Do not return to paired hash-admission PRs or owner bypasses.
Registry integrity does not replace human approval of executable code.
