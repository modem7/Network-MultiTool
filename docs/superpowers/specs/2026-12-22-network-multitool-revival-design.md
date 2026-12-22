# Network-MultiTool revival: design

Date: 22 December 2026. Tracked in modem7/homelab#84, item 2 (with item 7, the hardened image pipeline).

## Intent

`modem7/network-multitool` has about 483,000 Docker Hub pulls and is still pulled daily, but it was last built in November 2022 on Alpine 3.17. Bring it back as an image that is easy to keep patched and that users can verify. The owner decided that nothing publishes without a release they tag.

Upstream (`wbitt/Network-MultiTool`) is maintained and publishes by hand, with no dependency bot. This image differs by having Renovate keep its pins current, signing what it publishes and keeping the old tag names working.

## Goals

- A current multi-arch image under the existing tags, with unchanged ports, settings and behaviour.
- Low-effort patching: Renovate for pins, and each release picks up current package fixes.
- Signed images with SBOM and provenance, tested and scanned in CI.
- A repo that meets the `modem7/DefaultRepo` standard, with accurate docs.

## Non-goals

- Wordle and the other archived images.
- An OpenShift variant (never published by this repo) or a Fedora variant.
- Keeping any tie to upstream.

New tools and an interface are wanted by the owner and are being designed separately; this document covers the base image and pipeline.

## Approaches

1. **Own rebuild (chosen by the owner).** One Dockerfile, two targets, own pipeline, written from scratch. More to maintain.
2. **Stay close to upstream.** Merge upstream `master`, add tags, signing and Renovate. Easy to re-sync, but mostly a copy.
3. **Retag upstream's image.** Least work, but no revamp.

## Image

- One `Dockerfile` with targets `minimal` and `extra` (`extra` builds `FROM minimal`). CI and docs always pass `--target`.
- Base `alpine:3.25.1`, pinned by digest. `apk upgrade --no-cache` runs before installing, so each build picks up package fixes.
- `minimal` packages: upstream's current minimal list (adds `openssh-client` and `rsync` to today's image).
- `extra` adds upstream's current extra list (adds `net-snmp-tools` and `samba-client` to today's `alpine-extra`). It now also contains everything in `minimal`, such as `tcptraceroute`.
- A package missing or renamed in Alpine 3.25 is replaced by its closest equivalent and noted in the README.
- Self-signed certificate generated at build time in `/certs/`, as today. It is a public test fixture and the README says so. Generating it at start-up was rejected: it would break anyone who replaces the entrypoint with `nginx` directly.
- The mounted-web-root check stays as in the 2022 image, not upstream's: it also skips writing when only `index.html` is mounted, so a user's file is never overwritten. The smoke test covers that case.
- No Docker `HEALTHCHECK`. Upstream has one, but it would mark containers unhealthy when the web root is mounted without an index page or the command is replaced, and auto-heal tools would restart them.
- OCI labels for source, licence, version and revision.
- Platforms: `linux/amd64`, `linux/arm64`, `linux/arm/v7`.

## Compatibility

| Contract | Behaviour |
|---|---|
| Ports | 80 and 443 by default; 80, 443, 1180, 11443 exposed |
| `HTTP_PORT`, `HTTPS_PORT` | Same names and effect |
| Entrypoint | `/docker/entrypoint.sh`, with `/docker-entrypoint.sh` as a symlink for `alpine-extra` users |
| Command | `nginx -g 'daemon off;'`; an argument replaces it |
| Web page | Same one-line text; not written when the web root is mounted |
| Certificates | `/certs/server.crt` and `/certs/server.key` |

Changes users can see:

- An invalid port, or two equal ports, now stops the container with a message. Today it produces a broken nginx configuration or odd rewrites.
- A port value is replaced only on the `listen` lines, not everywhere "80" or "443" appears.
- Tool versions jump about four years.

## Tags and registries

Images go to Docker Hub (`modem7/network-multitool`) and GHCR (`ghcr.io/modem7/network-multitool`). The first release is `2.0.0`, from git tag `v2.0.0`.

| Variant | Moving tags | Release tag |
|---|---|---|
| minimal | `latest`, `alpine-minimal`, `minimal`, `2`, `2.0` | `2.0.0` |
| extra | `alpine-extra`, `extra`, `2-extra`, `2.0-extra` | `2.0.0-extra` |

Before the first publish, the 2022 images are retagged on Docker Hub as `1.0.0` and `1.0.0-extra`, so anyone broken can pin the old one. A one-off, manually started Woodpecker pipeline copies the whole manifest lists.

## Pipeline

As in the owner's other image repos: GitHub Actions tests, Woodpecker publishes.

**GitHub Actions**, on pull request, push to `master` and git tag `v*`: ShellCheck, Hadolint; build both targets; smoke test on amd64 and arm64 runners; arm/v7 build and a start-up check under QEMU; Trivy vulnerability scan. Trivy fails a tag run on a fixable critical or high finding, and otherwise reports. Actions are pinned by commit SHA. Trivy secret scanning is off because of the test certificate key.

**Woodpecker** (`.woodpecker.yml`), on git tag `vX.Y.Z` only:

1. Wait for the GitHub Actions run of that commit; stop if it failed or never started.
2. Build all platforms with `plugin-docker-buildx`, with SBOM and provenance, and push the release tags only (`X.Y.Z`, `X.Y.Z-extra`).
3. Start-up check of the pushed images (the publish build is separate from the tested one).
4. Sign with cosign, using a key pair held in Woodpecker secrets; `cosign.pub` is committed. Keyless signing is not assumed, because Woodpecker support for it is unconfirmed; the builder may use it if it exists.
5. Copy the signed digests to the moving tags, so they only move after the checks pass.
6. Update the Docker Hub description (`docker-pushrm`) and notify Slack, as the other repos do.

Nothing publishes on a push to `master` or on a schedule. A release tag is never overwritten. Tagging is not atomic across tags or registries; re-running the pipeline repairs it.

## Tests

`tests/smoke-test.sh IMAGE VARIANT`, written fresh: nginx configuration, listed tools present, default and custom ports, invalid input, restart, mounted web root, both entrypoint paths. The test is written first and run against the 2022 image to show which contracts it already meets.

Local testing is limited: this PC has no Docker, and the worker offers `docker build`, `run`, `ps`, `logs` and `images` only. Builds and run checks go through the worker; the full smoke test and other architectures are proven in CI.

## Repository

- Apply the `DefaultRepo` baseline, keeping what is repo-specific.
- `.github/settings.yml`: `_extends: .github`, fixed topic typo (`mutitool`).
- `renovate.json`: `github>modem7/renovate-config`. Digest and patch updates automerge once CI passes; merging publishes nothing.
- `LICENSE`: MIT, `Copyright (c) 2026 modem7` only (owner's decision). This holds only if no existing file is carried over or adapted: the Dockerfile, entrypoint, nginx configuration, web page, README, tests and manifests are all written fresh from the contracts in this document.
- `README.md`: rewritten (what it is, tags, tools, usage, Kubernetes, verifying signatures, upgrading from the 2022 image).
- Add `kubernetes/multitool-daemonset.yaml`, written fresh.
- Remove `.drone.yml` and the old `CI.yml`.
- `AGENTS.md` (layout, commands, the compatibility contracts, release steps) and a `CLAUDE.md` that imports it. Using the image from an AI agent is part of the later toolkit design.
- The `alpine-extra` branch is deleted after the release, with the owner's agreement.

## What the owner does or approves

Already done (22 December 2026): unarchived, left the fork network, Actions enabled.

1. Activate the repo in Woodpecker and provide its secrets: `docker_username`, `docker_password`, `slack_hook`, a GitHub token that can write packages, and the cosign key and password (generated by the owner). Make the GHCR package public after the first push.
2. Approve the merge, the `1.0.0` retag and the `v2.0.0` tag.
3. Tag a new release when package or base updates are worth publishing.

## Done when

The repo is unarchived and meets the standard, CI is green on a pull request, `2.0.0` is published and verified (tags, platforms, signature, a running container), and the `network-multitool` part of item 2 in modem7/homelab#84 has a note. The item's box stays unticked until Wordle is done.
