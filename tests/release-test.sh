#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# Tests scripts/release.sh against fake crane, cosign and syft. Needs jq.
# The fake tools keep the registry in files under $FAKE and log every write.
set -u

SCRIPT=$(cd "$(dirname "$0")/.." && pwd)/scripts/release.sh
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
FAILED=0
HUB=modem7/network-multitool
GHCR=ghcr.io/modem7/network-multitool

mkdir "$ROOT/bin"
# shellcheck disable=SC2016 # the fake tools expand these when they run
cat >"$ROOT/bin/crane" <<'EOF'
#!/bin/sh
key() { printf '%s' "$1" | tr '/:@' '___'; }
cmd=$1
shift
case $1 in --platform=*) platform=${1#--platform=}; shift ;; *) platform="" ;; esac
case $cmd in
  ls)
    if [ -f "$FAKE/error" ]; then echo "connection refused" >&2; exit 1; fi
    if [ ! -f "$FAKE/tags/$(key "$1")" ]; then echo "NAME_UNKNOWN: repository name not known" >&2; exit 1; fi
    cat "$FAKE/tags/$(key "$1")" ;;
  config) cat "$FAKE/config/$(key "$1")" 2>/dev/null || exit 1 ;;
  digest)
    # Both registries hold the same digests, unless $FAKE/differ is there.
    [ ! -f "$FAKE/crane-fails" ] || [ "$1 $platform" != "$(cat "$FAKE/crane-fails")" ] || exit 1
    ref=$1
    [ -f "$FAKE/differ" ] || ref=${ref#ghcr.io/}
    echo "sha256:$(printf '%s%s' "$ref" "$platform" | cksum | cut -d' ' -f1)" ;;
  tag) echo "tag $1 $2" >>"$FAKE/log" ;;
  copy) echo "copy $1 $2" >>"$FAKE/log" ;;
esac
EOF
# shellcheck disable=SC2016
cat >"$ROOT/bin/cosign" <<'EOF'
#!/bin/sh
echo "cosign $*" >>"$FAKE/log"
[ ! -f "$FAKE/cosign-fails-$1" ] || exit 1
if [ -f "$FAKE/cosign-flaky-$1" ]; then rm -f "$FAKE/cosign-flaky-$1" && exit 1; fi
for image in "$@"; do :; done
# One image fails at once; the others take longer, so an unawaited job shows.
if [ -f "$FAKE/cosign-fails-image" ] && [ "$1" = sign ]; then
  [ "$image" != "$(cat "$FAKE/cosign-fails-image")" ] || exit 1
  sleep 1
  echo "finished $image" >>"$FAKE/log"
fi
# The predicate must be the SBOM of the image it is attested to.
if [ "$1" = attest ]; then
  while [ "$1" != --predicate ]; do shift; done
  grep -q -- "${image#*@}" "$2" || exit 1
fi
EOF
# shellcheck disable=SC2016
cat >"$ROOT/bin/syft" <<'EOF'
#!/bin/sh
echo "syft $*" >>"$FAKE/log"
[ ! -f "$FAKE/syft-fails" ] || exit 1
if [ -f "$FAKE/syft-slow" ]; then
  : >"$FAKE/running/$$"
  find "$FAKE/running" -type f | wc -l >>"$FAKE/concurrent"
  sleep 1
  rm "$FAKE/running/$$"
fi
echo "{\"image\":\"${1#*@}\"}"
EOF
chmod +x "$ROOT/bin/crane" "$ROOT/bin/cosign" "$ROOT/bin/syft"

reset() {
  FAKE="$ROOT/registry"
  rm -rf "$FAKE"
  mkdir -p "$FAKE/tags" "$FAKE/config" "$FAKE/running"
  : >"$FAKE/log"
}

# kept: the 2022 images have been copied to their 1.0.0 tags.
kept() {
  published "$HUB" 1.0.0 none 2022-11-21
  published "$HUB" 1.0.0-extra none 2022-11-21
}

# digest IMAGE: what the fake registry answers for it.
digest() {
  echo "sha256:$(printf '%s' "${1#ghcr.io/}" | cksum | cut -d' ' -f1)"
}

# moved REPO SOURCE_TAG NEW_TAG: NEW_TAG was pointed at SOURCE_TAG's image.
moved() {
  grep -qxF "tag $1@$(digest "$1:$2") $3" "$FAKE/log"
}

# published REPO TAG REVISION CREATED
published() {
  _repo=$(printf '%s' "$1" | tr '/:@' '___')
  echo "$2" >>"$FAKE/tags/$_repo"
  printf '{"created":"%s","config":{"Labels":{"org.opencontainers.image.revision":"%s"}}}\n' "$4" "$3" \
    >"$FAKE/config/$(printf '%s' "$1:$2" | tr '/:@' '___')"
}

release() {
  PATH="$ROOT/bin:$PATH" FAKE="$FAKE" VERSION="$2" REVISION=abc RETRY_WAIT=0 sh "$SCRIPT" "$1" >"$ROOT/out" 2>&1
}

logged() {
  grep -q -- "$1" "$FAKE/log"
}

report() {
  if [ "$1" -eq 0 ]; then
    echo "PASS $2"
  else
    echo "FAIL $2"
    sed 's/^/    /' "$ROOT/out" "$FAKE/log"
    FAILED=1
  fi
}

reset
! release check 2.0
report $? "check rejects a version that is not X.Y.Z"

reset
kept
! release check 2.0.0-extra && grep -q "is not X.Y.Z" "$ROOT/out"
report $? "check rejects a version that collides with a variant tag"

reset
kept
! release check 2.0.0-full && grep -q "is not X.Y.Z" "$ROOT/out"
report $? "check rejects a version that collides with the full tag"

reset
kept
release check 2.0.0
report $? "check accepts a first release"

reset
! release check 2.0.0 && grep -q "by hand" "$ROOT/out"
report $? "check stops before building until the 2022 images are kept"

reset
kept
published "$HUB" 2.0.0 other 2026-01-01
! release check 2.0.0 && grep -q "already exists" "$ROOT/out"
report $? "check refuses to overwrite a release from another commit"

reset
kept
published "$HUB" 2.0.0 abc 2026-01-01
! release check 2.0.0 && grep -q "already exists" "$ROOT/out"
report $? "check refuses to rebuild a release from the same commit"

reset
kept
published "$GHCR" 2.0.0-extra other 2026-01-01
! release check 2.0.0 && grep -q "already exists" "$ROOT/out"
report $? "check looks at both registries"

reset
kept
published "$GHCR" 2.0.0-full other 2026-01-01
! release check 2.0.0 && grep -q "already exists" "$ROOT/out"
report $? "check refuses when only the full tag exists"

reset
: >"$FAKE/error"
! release check 2.0.0 && grep -q "cannot list" "$ROOT/out"
report $? "check stops when the registry cannot be read"

reset
kept
published "$HUB" 2.0.0 abc 2026-01-01
release promote 2.0.0
_ok=$?
for repo in "$HUB" "$GHCR"; do
  for tag in latest alpine-minimal minimal 2 2.0; do
    moved "$repo" 2.0.0 "$tag" || _ok=1
  done
  for tag in alpine-extra extra 2-extra 2.0-extra; do
    moved "$repo" 2.0.0-extra "$tag" || _ok=1
  done
  for tag in full 2-full 2.0-full; do
    moved "$repo" 2.0.0-full "$tag" || _ok=1
  done
done
report "$_ok" "promote points every moving tag at the right image in both registries"

reset
published "$HUB" 1.0.0 none 2022-11-21
! release promote 2.0.0 && [ ! -s "$FAKE/log" ]
report $? "promote refuses until both 2022 images are kept"

reset
kept
release promote 2.1.0-rc1 && [ ! -s "$FAKE/log" ]
report $? "promote leaves moving tags alone for a pre-release"

reset
kept
published "$HUB" 2.1.0 abc 2026-01-01
release promote 2.0.1 && moved "$HUB" 2.0.1 2.0 && moved "$GHCR" 2.0.1-extra 2.0-extra \
  && moved "$GHCR" 2.0.1-full 2.0-full && [ "$(grep -c '^tag ' "$FAKE/log")" -eq 6 ]
report $? "promote moves only the minor tags for a patch to an older minor"

reset
kept
published "$HUB" 2.10.0 abc 2026-01-01
release promote 2.9.0 && moved "$HUB" 2.9.0 2.9 && [ "$(grep -c '^tag ' "$FAKE/log")" -eq 6 ]
report $? "promote compares versions as numbers"

IDENTITY=https://github.com/modem7/Network-MultiTool/.github/workflows/release.yml@refs/tags/v2.0.0
ISSUER=https://token.actions.githubusercontent.com

count() {
  grep -c -- "$1" "$FAKE/log"
}

# signed SBOMS: the last sign did all its work, with that many SBOMs.
signed() {
  [ "$(count '^cosign sign --yes --recursive ')" -eq 6 ] \
    && [ "$(count "^cosign verify --certificate-identity $IDENTITY --certificate-oidc-issuer $ISSUER ")" -eq 6 ] \
    && [ "$(count '^cosign attest --yes --type spdxjson ')" -eq 18 ] \
    && [ "$(count '^syft ')" -eq "$1" ] \
    && [ "$(grep '^syft ' "$FAKE/log" | sed 's/.*@//; s/ .*//' | sort -u | wc -l)" -eq "$1" ] \
    && ! logged "--key"
}

# line PATTERN: the number of the log line that matches it.
line() {
  grep -n -- "$1" "$FAKE/log" | cut -d: -f1
}

# ordered: each image was signed, then verified, then attested for each platform.
ordered() {
  for repo in "$HUB" "$GHCR"; do
    for tag in 2.0.0 2.0.0-extra 2.0.0-full; do
      index="$repo@$(digest "$repo:$tag")"
      verified_at=$(line "^cosign verify .* $index\$")
      [ "$(line "^cosign sign .* $index\$")" -lt "$verified_at" ] || return 1
      for platform in linux/amd64 linux/arm64 linux/arm/v7; do
        [ "$verified_at" -lt "$(line "^cosign attest .* $repo@$(digest "$repo:$tag$platform")\$")" ] || return 1
      done
    done
  done
}

reset
release sign 2.0.0 && signed 9
report $? "sign signs keyless, verifies the signer and attests each platform with one SBOM per digest"

ordered
report $? "sign keeps the order within an image"

reset
: >"$FAKE/differ"
: >"$FAKE/syft-slow"
release sign 2.0.0 && signed 18
report $? "sign makes an SBOM for each registry when the digests differ"

at_most_three() {
  [ "$(sort -n "$FAKE/concurrent" | tail -n 1 | tr -d ' ')" -le 3 ]
}
at_most_three
report $? "sign runs at most three syft at once"

for step in sign verify attest; do
  reset
  : >"$FAKE/cosign-fails-$step"
  ! release sign 2.0.0
  report $? "sign fails when cosign $step fails"
done

reset
: >"$FAKE/syft-fails"
! release sign 2.0.0 && ! logged "^cosign attest "
report $? "sign fails when syft fails"

reset
echo "$GHCR:2.0.0-extra linux/arm64" >"$FAKE/crane-fails"
! release sign 2.0.0 && ! logged "^cosign attest "
report $? "sign fails when crane fails"

for step in sign attest; do
  reset
  : >"$FAKE/cosign-flaky-$step"
  release sign 2.0.0
  report $? "sign retries a cosign $step that fails once"
done

reset
echo "$GHCR@$(digest "$GHCR:2.0.0-extra")" >"$FAKE/cosign-fails-image"
! release sign 2.0.0 && [ "$(count '^finished ')" -eq 5 ] && ! logged "^cosign attest " \
  && grep -q "ERROR: failed: .*2.0.0-extra" "$ROOT/out"
report $? "sign fails when one image fails, after waiting for the others"

reset
published "$HUB" latest none 2022-11-21
published "$HUB" alpine-extra none 2022-11-21
release keep-2022 x && logged "copy $HUB:latest $HUB:1.0.0\$" && logged "copy $HUB:alpine-extra $HUB:1.0.0-extra\$"
report $? "keep-2022 copies both old images"

reset
published "$HUB" latest abc 2026-12-30
published "$HUB" alpine-extra none 2022-11-21
! release keep-2022 x && [ ! -s "$FAKE/log" ]
report $? "keep-2022 refuses once latest is no longer the 2022 image"

reset
published "$HUB" latest none 2022-11-21
published "$HUB" alpine-extra none 2022-11-21
published "$HUB" 1.0.0 none 2022-11-21
release keep-2022 x && logged "copy $HUB:alpine-extra $HUB:1.0.0-extra\$" \
  && [ "$(grep -c '^copy ' "$FAKE/log")" -eq 1 ]
report $? "keep-2022 finishes a half-done run"

exit "$FAILED"
