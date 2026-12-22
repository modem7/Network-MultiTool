# Network-MultiTool revival: design

Date: 22 December 2026. Tracked in modem7/homelab#84, item 2 (with item 7, the hardened image pipeline).

## Intent

`modem7/network-multitool` has about 483,000 Docker Hub pulls and is still pulled daily, but it was last built in November 2022 on Alpine 3.17. Bring it back as an image that stays patched without hand work and that users can verify.

Upstream (`wbitt/Network-MultiTool`) is maintained and publishes by hand, with no dependency bot. This image differs by patching itself, signing what it publishes and keeping the old tag names working.

## Goals

- A current multi-arch image under the existing tags, with unchanged ports, settings and behaviour.
- Automatic patching: Renovate for pins, a weekly rebuild for package fixes.
- Signed images with SBOM and provenance, tested and scanned in CI.
- A repo that meets the `modem7/DefaultRepo` standard, with accurate docs.

## Non-goals

- Wordle and the other archived images.
- An OpenShift variant (never published by this repo) or a Fedora variant.
- Keeping upstream merges clean.
- Leaving GitHub's fork network.
- New tools beyond what upstream ships.

## Approaches

1. **Own rebuild (chosen by the owner).** One Dockerfile, two targets, own pipeline, borrowing upstream's entrypoint fixes and smoke test. More to maintain, and it diverges from upstream.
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

Before the first publish, the 2022 images are retagged on Docker Hub as `1.0.0` and `1.0.0-extra`, so anyone broken can pin the old one. A one-off, manually started workflow copies the whole manifest lists.

## Pipeline (GitHub Actions)

- **On pull request and push to `master`:** ShellCheck, Hadolint, actionlint; build both targets; smoke test on amd64 and arm64 runners; arm/v7 build and a start-up check under QEMU; Trivy vulnerability scan (reports, does not fail).
- **On git tag `vX.Y.Z`:** the same tests, then build all platforms and push with SBOM and provenance, sign with cosign (keyless, GitHub OIDC), update the Docker Hub description from the README. Trivy fails the release on a fixable critical or high finding.
- **Weekly (proposed, awaiting the owner):** build `master` without cache, test, scan, then publish the moving tags only. A release tag such as `2.0.0` is never overwritten.
- **Publish order:** build once, push by digest, test those digests, sign in each registry, apply tags last. A failure before tagging changes no tag. Tagging is not atomic across tags or registries; re-running the job repairs it.
- **Signatures:** releases are signed as the tag ref and weekly builds as `master`; the README's verify command accepts both.
- Actions pinned by commit SHA. Secret scanning is off in Trivy because of the test certificate key.

Publishing only happens from the release and weekly workflows, and only in `modem7/Network-MultiTool`.

## Tests

`tests/smoke-test.sh IMAGE VARIANT`, adapted from upstream (credited): nginx configuration, listed tools present, default and custom ports, invalid input, restart, mounted web root, both entrypoint paths. The healthcheck and OpenShift checks are dropped. The test is written first and run against the 2022 image to show which contracts it already meets.

Local testing is limited: this PC has no Docker, and the worker offers `docker build`, `run`, `ps`, `logs` and `images` only. Builds and run checks go through the worker; the full smoke test and other architectures are proven in CI.

## Repository

- Apply the `DefaultRepo` baseline, keeping what is repo-specific.
- `.github/settings.yml`: `_extends: .github`, fixed topic typo (`mutitool`).
- `renovate.json`: `github>modem7/renovate-config` plus `"forkProcessing": "enabled"`, because Renovate skips forks by default. Digest and patch updates automerge once CI passes (proposed, awaiting the owner).
- `LICENSE`: keep `Copyright (c) 2019 Praqma`, add `Copyright (c) 2026 modem7`.
- `README.md`: rewritten (what it is, tags, tools, usage, Kubernetes, verifying signatures, upgrading from the 2022 image, credits to Praqma and WBITT).
- Add `kubernetes/multitool-daemonset.yaml`, adapted from upstream.
- Remove `.drone.yml` and the old `CI.yml`.
- No `CLAUDE.md` or `AGENTS.md`.
- The `alpine-extra` branch is deleted after the release, with the owner's agreement.

## What the owner does or approves

1. Approve unarchiving the repo.
2. Enable Actions and scheduled workflows (GitHub disables them on forks).
3. Add the `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` secrets (the token needs read, write and delete scope to update the description), and make the GHCR package public after the first push.
4. Approve the merge, the `1.0.0` retag, the `v2.0.0` tag and, by approving this design, the unattended weekly publish.

GitHub disables scheduled workflows in a public repo after 60 days without repository activity. The weekly job re-enables its own workflow to reset that; the builder checks this works, and the README states the limit either way.

## Done when

The repo is unarchived and meets the standard, CI is green on a pull request, `2.0.0` is published and verified (tags, platforms, signature, a running container), and the `network-multitool` part of item 2 in modem7/homelab#84 has a note. The item's box stays unticked until Wordle is done.
