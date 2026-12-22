#!/bin/sh
# Release steps run by Woodpecker. Needs crane and jq; sign also needs cosign and syft.
#
#   release.sh check      stop before building if the version is bad or already taken
#   release.sh sign       sign both images and attest an SBOM for each platform
#   release.sh promote    point the moving tags (latest, 2, ...) at this version
#   release.sh keep-2022  keep the 2022 images as 1.0.0 and 1.0.0-extra
#
# Env: VERSION (the tag without "v"), REVISION (the commit), COSIGN_PRIVATE_KEY.
set -eu

HUB=modem7/network-multitool
GHCR=ghcr.io/modem7/network-multitool
PLATFORMS="linux/amd64 linux/arm64 linux/arm/v7"
VERSION=${VERSION:-}
REVISION=${REVISION:-}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

die() {
  echo "ERROR: $1" >&2
  exit 1
}

# tags_of REPO: its tags, one per line; nothing for a repository that does not exist yet.
tags_of() {
  if crane ls "$1" >"$WORK/tags" 2>"$WORK/error"; then
    cat "$WORK/tags"
  elif ! grep -q NAME_UNKNOWN "$WORK/error"; then
    die "cannot list $1: $(cat "$WORK/error")"
  fi
}

has_tag() {
  _tags=$(tags_of "$1") || exit 1
  printf '%s\n' "$_tags" | grep -qxF -- "$2"
}

# label_of IMAGE JQ_FILTER
label_of() {
  _config=$(crane config "$1") || die "cannot read the config of $1"
  printf '%s' "$_config" | jq -r "$2 // \"none\""
}

valid_version() {
  printf '%s\n' "$VERSION" | grep -qE '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.?[0-9]*)?$' \
    || die "'$VERSION' is not X.Y.Z or X.Y.Z-rc1"
}

check() {
  valid_version
  [ -n "$REVISION" ] || die "REVISION is empty"
  for repo in "$HUB" "$GHCR"; do
    for tag in "$VERSION" "$VERSION-extra"; do
      has_tag "$repo" "$tag" || continue
      revision=$(label_of "$repo:$tag" '.config.Labels["org.opencontainers.image.revision"]')
      [ "$revision" = "$REVISION" ] \
        || die "$repo:$tag already exists from commit $revision; choose a new version"
    done
  done
}

sign() {
  valid_version
  for repo in "$HUB" "$GHCR"; do
    for tag in "$VERSION" "$VERSION-extra"; do
      digest=$(crane digest "$repo:$tag")
      cosign sign --key env://COSIGN_PRIVATE_KEY --yes --recursive "$repo@$digest"
      for platform in $PLATFORMS; do
        digest=$(crane digest --platform="$platform" "$repo:$tag")
        syft "registry:$repo@$digest" -o spdx-json >"$WORK/sbom.json"
        cosign attest --key env://COSIGN_PRIVATE_KEY --yes --type spdxjson \
          --predicate "$WORK/sbom.json" "$repo@$digest"
      done
    done
  done
}

# move REPO TAG NEW_TAG...
move() {
  _repo=$1
  _digest=$(crane digest "$1:$2")
  shift 2
  for _new in "$@"; do
    crane tag "$_repo@$_digest" "$_new"
  done
}

promote() {
  valid_version
  case $VERSION in
    *-*)
      echo "$VERSION is a pre-release: the moving tags stay where they are."
      return 0
      ;;
  esac
  tags=$(tags_of "$HUB") || exit 1
  # latest is about to move: the 2022 image must already be kept.
  printf '%s\n' "$tags" | grep -qxF 1.0.0 \
    || die "$HUB:1.0.0 is missing: run the retag pipeline first"
  highest=$(printf '%s\n%s\n' "$tags" "$VERSION" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' \
    | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
  if [ "$highest" != "$VERSION" ]; then
    echo "$highest is newer than $VERSION: the moving tags stay where they are."
    return 0
  fi
  major=${VERSION%%.*}
  minor=${VERSION%.*}
  for repo in "$HUB" "$GHCR"; do
    move "$repo" "$VERSION" latest alpine-minimal minimal "$major" "$minor"
    move "$repo" "$VERSION-extra" alpine-extra extra "$major-extra" "$minor-extra"
  done
}

keep_2022() {
  for tag in 1.0.0 1.0.0-extra; do
    if has_tag "$HUB" "$tag"; then
      die "$HUB:$tag already exists"
    fi
  done
  for tag in latest alpine-extra; do
    created=$(label_of "$HUB:$tag" .created)
    case $created in
      2022-*) ;;
      *) die "$HUB:$tag was created $created, so it is not the 2022 image" ;;
    esac
  done
  crane copy "$HUB:latest" "$HUB:1.0.0"
  crane copy "$HUB:alpine-extra" "$HUB:1.0.0-extra"
}

case ${1:-} in
  check) check ;;
  sign) sign ;;
  promote) promote ;;
  keep-2022) keep_2022 ;;
  *) die "usage: release.sh check|sign|promote|keep-2022" ;;
esac
