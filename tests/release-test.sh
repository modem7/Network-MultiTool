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
printf '#!/bin/sh\necho "cosign $*" >>"$FAKE/log"\n' >"$ROOT/bin/cosign"
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "syft $*" >>"$FAKE/log"\necho "{}"\n' >"$ROOT/bin/syft"
chmod +x "$ROOT/bin/crane" "$ROOT/bin/cosign" "$ROOT/bin/syft"

reset() {
  FAKE="$ROOT/registry"
  rm -rf "$FAKE"
  mkdir -p "$FAKE/tags" "$FAKE/config"
  : >"$FAKE/log"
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
! release check 2.0.0-extra
report $? "check rejects a version that collides with a variant tag"

reset
release check 2.0.0
report $? "check accepts a first release, even with no repository yet"

reset
published "$HUB" 2.0.0 other 2026-01-01
! release check 2.0.0
report $? "check refuses to overwrite a release from another commit"

reset
published "$GHCR" 2.0.0-extra other 2026-01-01
! release check 2.0.0
report $? "check looks at both registries and both variants"

reset
published "$HUB" 2.0.0 abc 2026-01-01
release check 2.0.0
report $? "check allows a re-run of the same commit"

reset
: >"$FAKE/error"
! release check 2.0.0
report $? "check stops when the registry cannot be read"

reset
published "$HUB" 2.0.0 abc 2026-01-01
published "$GHCR" 2.0.0 abc 2026-01-01
published "$HUB" 1.0.0 none 2022-11-21
release promote 2.0.0 \
  && logged "tag $HUB@sha256:[0-9]* latest\$" && logged "tag $HUB@sha256:[0-9]* alpine-minimal\$" \
  && logged "tag $HUB@sha256:[0-9]* minimal\$" && logged "tag $HUB@sha256:[0-9]* 2\$" \
  && logged "tag $HUB@sha256:[0-9]* 2.0\$" && logged "tag $HUB@sha256:[0-9]* alpine-extra\$" \
  && logged "tag $HUB@sha256:[0-9]* extra\$" && logged "tag $HUB@sha256:[0-9]* 2-extra\$" \
  && logged "tag $HUB@sha256:[0-9]* 2.0-extra\$" && logged "tag $GHCR@sha256:[0-9]* latest\$"
report $? "promote moves every moving tag in both registries"

reset
published "$HUB" 2.0.0 abc 2026-01-01
! release promote 2.0.0 && [ ! -s "$FAKE/log" ]
report $? "promote refuses until the 2022 images are kept as 1.0.0"

reset
release promote 2.1.0-rc1 && [ ! -s "$FAKE/log" ]
report $? "promote leaves moving tags alone for a pre-release"

reset
published "$HUB" 1.0.0 none 2022-11-21
published "$HUB" 2.0.0 abc 2026-01-01
release promote 1.9.9 && [ ! -s "$FAKE/log" ]
report $? "promote leaves moving tags alone for an older version"

reset
release sign 2.0.0 \
  && [ "$(grep -c '^cosign sign --key env://COSIGN_PRIVATE_KEY --yes --recursive' "$FAKE/log")" -eq 4 ] \
  && [ "$(grep -c '^cosign attest ' "$FAKE/log")" -eq 12 ] && [ "$(grep -c '^syft ' "$FAKE/log")" -eq 12 ]
report $? "sign signs four images and attests an SBOM for each platform"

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

exit "$FAILED"
