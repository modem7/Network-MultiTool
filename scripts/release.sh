#!/bin/sh
# Release steps run by .github/workflows/release.yml. Needs crane and jq; sign also needs cosign and syft.
#
#   release.sh check      stop before building if the version is bad or already taken
#   release.sh sign       sign the three images and attest an SBOM for each platform
#   release.sh promote    point the moving tags (latest, 2, ...) at this version
#   release.sh keep-2022  keep the 2022 images as 1.0.0 and 1.0.0-extra
#
# Env: VERSION (the tag without "v"). Signing is keyless: it needs the
# workflow's id-token.
#
# A version tag is built once. After a failed release, delete its X.Y.Z,
# X.Y.Z-extra and X.Y.Z-full tags by hand or release the next version.
set -eu

HUB=modem7/network-multitool
GHCR=ghcr.io/modem7/network-multitool
PLATFORMS="linux/amd64 linux/arm64 linux/arm/v7"
VERSION=${VERSION:-}
# Only this workflow, run for this version's tag, is a valid signer.
SIGNER=https://github.com/modem7/Network-MultiTool/.github/workflows/release.yml
ISSUER=https://token.actions.githubusercontent.com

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

# created_of IMAGE
created_of() {
  _config=$(crane config "$1") || die "cannot read the config of $1"
  printf '%s' "$_config" | jq -r '.created // "none"'
}

valid_version() {
  printf '%s\n' "$VERSION" | grep -qE '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.?[0-9]*)?$' \
    || die "'$VERSION' is not X.Y.Z or X.Y.Z-rc1"
}

# The moving tags leave the 2022 images, so both must be kept first.
require_kept() {
  for _kept in 1.0.0 1.0.0-extra; do
    has_tag "$HUB" "$_kept" || die "$HUB:$_kept is missing: run the Release workflow by hand first"
  done
}

check() {
  valid_version
  require_kept
  for repo in "$HUB" "$GHCR"; do
    for tag in "$VERSION" "$VERSION-extra" "$VERSION-full"; do
      if has_tag "$repo" "$tag"; then
        die "$repo:$tag already exists: delete it or choose a new version"
      fi
    done
  done
}

sign() {
  valid_version
  for repo in "$HUB" "$GHCR"; do
    for tag in "$VERSION" "$VERSION-extra" "$VERSION-full"; do
      digest=$(crane digest "$repo:$tag")
      cosign sign --yes --recursive "$repo@$digest"
      # Nothing is promoted unless the signature verifies as published.
      cosign verify --certificate-identity "$SIGNER@refs/tags/v$VERSION" \
        --certificate-oidc-issuer "$ISSUER" "$repo@$digest" >/dev/null
      for platform in $PLATFORMS; do
        digest=$(crane digest --platform="$platform" "$repo:$tag")
        syft "registry:$repo@$digest" -o spdx-json >"$WORK/sbom.json"
        cosign attest --yes --type spdxjson \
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

# highest PREFIX: the highest release under PREFIX among $tags and $VERSION.
highest() {
  printf '%s\n%s\n' "$tags" "$VERSION" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' \
    | awk -v p="$1" 'p == "" || index($0, p) == 1' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1
}

promote() {
  valid_version
  case $VERSION in
    *-*)
      echo "$VERSION is a pre-release: the moving tags stay where they are."
      return 0
      ;;
  esac
  require_kept
  tags=$(tags_of "$HUB") || exit 1
  major=${VERSION%%.*}
  minor=${VERSION%.*}
  newest=$(highest "")
  newest_major=$(highest "$major.")
  newest_minor=$(highest "$minor.")
  for repo in "$HUB" "$GHCR"; do
    if [ "$newest" = "$VERSION" ]; then
      move "$repo" "$VERSION" latest alpine-minimal minimal
      move "$repo" "$VERSION-extra" alpine-extra extra
      move "$repo" "$VERSION-full" full
    fi
    if [ "$newest_major" = "$VERSION" ]; then
      move "$repo" "$VERSION" "$major"
      move "$repo" "$VERSION-extra" "$major-extra"
      move "$repo" "$VERSION-full" "$major-full"
    fi
    if [ "$newest_minor" = "$VERSION" ]; then
      move "$repo" "$VERSION" "$minor"
      move "$repo" "$VERSION-extra" "$minor-extra"
      move "$repo" "$VERSION-full" "$minor-full"
    fi
  done
}

# Safe to run again: a copy that is already there is left alone.
keep_2022() {
  todo=""
  for pair in latest:1.0.0 alpine-extra:1.0.0-extra; do
    if has_tag "$HUB" "${pair#*:}"; then
      echo "$HUB:${pair#*:} is already kept."
      continue
    fi
    created=$(created_of "$HUB:${pair%:*}")
    case $created in
      2022-*) ;;
      *) die "$HUB:${pair%:*} was created $created, so it is not the 2022 image" ;;
    esac
    todo="$todo $pair"
  done
  for pair in $todo; do
    crane copy "$HUB:${pair%:*}" "$HUB:${pair#*:}"
  done
}

case ${1:-} in
  check) check ;;
  sign) sign ;;
  promote) promote ;;
  keep-2022) keep_2022 ;;
  *) die "usage: release.sh check|sign|promote|keep-2022" ;;
esac
