#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "::error file=.github/scripts/publish-image.sh,line=$LINENO::exit $?: $BASH_COMMAND" >&2' ERR

: "${VERSION:?missing release version}"
: "${SOURCE_IMAGE:?missing tested image}"
: "${IMAGE_GHCR:?missing GHCR repository}"
: "${IMAGE_DOCKERHUB:?missing Docker Hub repository}"

[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]

source_sha="${SOURCE_SHA:-$GITHUB_SHA}"
[[ "$source_sha" =~ ^[a-f0-9]{40}$ ]]

digest_of() {
  docker buildx imagetools inspect "$1" --format '{{json .Manifest.Digest}}' | jq -er .
}

# The classic image store reports a config digest as .Id; the containerd store reports the manifest digest.
local_id="$(docker image inspect "$SOURCE_IMAGE" --format '{{.Id}}')"

if [[ -n "${REUSE_GHCR:-}" ]]; then
  # An earlier release shipped this router version from the same inputs: verify it, push nothing.
  reused="${REUSE_GHCR#"$IMAGE_GHCR@"}"
  [[ "$reused" =~ ^sha256:[a-f0-9]{64}$ && "${REUSE_DOCKERHUB:-}" == "$IMAGE_DOCKERHUB@$reused" ]]
  test "$(digest_of "$IMAGE_GHCR:$VERSION")" = "$reused"
  test "$(digest_of "$IMAGE_DOCKERHUB:$VERSION")" = "$reused"
  # The candidate gates ran against this image: it must be the reused digest, not a rebuild.
  docker manifest inspect "$REUSE_GHCR" > "$RUNNER_TEMP/reuse-manifest.json"
  if [[ "$local_id" != "$reused" && "$local_id" != "$(jq -er '.config.digest' "$RUNNER_TEMP/reuse-manifest.json")" ]]; then
    echo "Tested image $SOURCE_IMAGE ($local_id) is not the reused $REUSE_GHCR" >&2
    exit 1
  fi
  {
    echo 'published=true'
    echo 'built=false'
    echo "ghcr_digest=$reused"
    echo "dockerhub_digest=$reused"
  } >> "$GITHUB_OUTPUT"
  exit 0
fi

revision="$(docker image inspect "$SOURCE_IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
test "$revision" = "$source_sha"

tags=("$IMAGE_GHCR:$VERSION" "$IMAGE_GHCR:$source_sha" "$IMAGE_DOCKERHUB:$VERSION" "$IMAGE_DOCKERHUB:$source_sha")
missing=()
for tag in "${tags[@]}"; do
  if docker manifest inspect "$tag" > "$RUNNER_TEMP/release-manifest.json" 2> "$RUNNER_TEMP/release-manifest.err"; then
    media_type="$(jq -r '.mediaType // ""' "$RUNNER_TEMP/release-manifest.json")"
    if [[ "$media_type" == *image.index* || "$media_type" == *manifest.list* ]]; then
      echo "Refusing to replace a multi-arch manifest list: $tag ($media_type)" >&2
      exit 1
    fi
    remote_config="$(jq -er '.config.digest' "$RUNNER_TEMP/release-manifest.json")"
    if [[ "$remote_config" != "$local_id" && "$(digest_of "$tag")" != "$local_id" ]]; then
      echo "Refusing to replace an existing image: $tag" >&2
      exit 1
    fi
  elif ! grep -Eq 'manifest unknown|no such manifest|manifest (.* )?not found' "$RUNNER_TEMP/release-manifest.err"; then
    cat "$RUNNER_TEMP/release-manifest.err" >&2
    exit 1
  else
    missing+=("$tag")
  fi
done

push_with_retry() {
  local tag="$1" delay
  for delay in 0 5 15; do
    if [ "$delay" -gt 0 ]; then
      echo "Push of $tag hit a transient registry error; retrying in ${delay}s" >&2
      sleep "$delay"
    fi
    if docker push "$tag" 2>&1 | tee "$RUNNER_TEMP/release-push.log"; then
      return 0
    fi
    if grep -Eiq 'denied|unauthorized' "$RUNNER_TEMP/release-push.log" ||
       ! grep -Eiq 'unknown blob|EOF|i/o timeout|timeout|TLS handshake' "$RUNNER_TEMP/release-push.log"; then
      return 1
    fi
  done
  echo "Push failed after 3 attempts: $tag" >&2
  return 1
}

for tag in "${missing[@]}"; do
  docker tag "$SOURCE_IMAGE" "$tag"
  push_with_retry "$tag"
done

ghcr_digest="$(digest_of "$IMAGE_GHCR:$VERSION")"
dockerhub_digest="$(digest_of "$IMAGE_DOCKERHUB:$VERSION")"
[[ "$ghcr_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
test "$ghcr_digest" = "$dockerhub_digest"
{
  echo 'published=true'
  echo 'built=true'
  echo "ghcr_digest=$ghcr_digest"
  echo "dockerhub_digest=$dockerhub_digest"
} >> "$GITHUB_OUTPUT"
