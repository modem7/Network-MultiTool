#!/bin/sh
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
  digest) echo "sha256:$(printf '%s%s' "$1" "$platform" | cksum | cut -d' ' -f1)" ;;
  tag) echo "tag $1 $2" >>"$FAKE/log" ;;
  copy) echo "copy $1 $2" >>"$FAKE/log" ;;
esac
EOF
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "cosign $*" >>"$FAKE/log"\n[ ! -f "$FAKE/cosign-fails-$1" ]\n' >"$ROOT/bin/cosign"
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "syft $*" >>"$FAKE/log"\necho "{}"\n' >"$ROOT/bin/syft"
chmod +x "$ROOT/bin/crane" "$ROOT/bin/cosign" "$ROOT/bin/syft"

reset() {
  FAKE="$ROOT/registry"
  rm -rf "$FAKE"
  mkdir -p "$FAKE/tags" "$FAKE/config"
  : >"$FAKE/log"
}

# kept: the 2022 images have been copied to their 1.0.0 tags.
kept() {
  published "$HUB" 1.0.0 none 2022-11-21
  published "$HUB" 1.0.0-extra none 2022-11-21
}

# digest IMAGE: what the fake registry answers for it.
digest() {
  echo "sha256:$(printf '%s' "$1" | cksum | cut -d' ' -f1)"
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
  PATH="$ROOT/bin:$PATH" FAKE="$FAKE" VERSION="$2" REVISION=abc sh "$SCRIPT" "$1" >"$ROOT/out" 2>&1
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

reset
release sign 2.0.0 \
  && [ "$(grep -c '^cosign sign --yes --recursive ' "$FAKE/log")" -eq 6 ] \
  && [ "$(grep -c "^cosign verify --certificate-identity $IDENTITY --certificate-oidc-issuer $ISSUER " "$FAKE/log")" -eq 6 ] \
  && [ "$(grep -c '^cosign attest --yes --type spdxjson ' "$FAKE/log")" -eq 18 ] \
  && [ "$(grep -c '^syft ' "$FAKE/log")" -eq 18 ] && ! logged "--key"
report $? "sign signs keyless, verifies the signer and attests an SBOM for each platform"

reset
: >"$FAKE/cosign-fails-verify"
! release sign 2.0.0
report $? "sign fails when the signature does not verify"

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
