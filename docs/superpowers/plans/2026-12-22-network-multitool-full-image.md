# `full` image (2.1.0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish a `full` variant holding every troubleshooting tool, with `minimal` and `extra` unchanged.

**Architecture:** A third Dockerfile stage `FROM extra`. The release script, workflows and tests treat it as a third variant with the suffix `-full`.

**Tech Stack:** Alpine 3.25, POSIX sh, GitHub Actions, crane, cosign, syft.

**Spec:** `docs/superpowers/specs/2026-12-22-network-multitool-toolkit-design.md` (step 1 of its release order; `why` and MCP get their own plans).

## Global Constraints

- `minimal` and `extra`: same packages, behaviour and tags.
- Platforms: `linux/amd64`, `linux/arm64`, `linux/arm/v7`. A package missing on one is left out of all and noted in the README.
- `full` tags: `X.Y.Z-full`, `X.Y-full`, `X-full`, `full`. `latest` never points at it.
- A version tag is never rebuilt; a pre-release moves no tag.
- Always pass `--target` to `docker build`.
- No Docker on the development PC: build with `linux_run.py docker`; `tests/smoke-test.sh` runs in CI only.
- No AI attribution in commits or the PR.

## Review Focus

- `--cap-drop ALL` (Kubernetes `restricted`): `fping` and `mtr-packet` carry `cap_net_raw=ep`, so they fail to start. The README says which capability each needs.
- A new package that starts a service or takes a port: `full` must serve the same page on the same ports.
- Running as a non-root user: a command still runs.
- A release where only the `full` push or scan fails: no moving tag changes.
- A patch to an older minor: `full` follows the same tag rules as the others.

---

### Task 1: The `full` stage

**Files:**
- Modify: `Dockerfile`, `tests/smoke-test.sh`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces: build target `full`; `smoke-test.sh IMAGE full`.

- [ ] **Step 1: Extend the smoke test.** Accept `full` as a variant; run `tools-extra` for `extra` and `full`; for `full` add:

```sh
tools tools-full nft iptables conntrack iftop ipset wg ndisc6 rdisc6 chronyc nethogs arp-scan mdns-scan fping websocat dhcping avahi-browse strace ldns-dane http lsof ngrep nping step ldapsearch mosquitto_pub mosquitto_sub
```

- [ ] **Step 2: Add `full` to the `test`, `armv7` and `scan` matrices** in `ci.yml`. The other checks in the smoke test cover ports, page and non-root for `full` unchanged.

- [ ] **Step 3: Add the stage** `FROM extra AS full` with one `apk add --no-cache`:
`arp-scan avahi-tools chrony conntrack-tools dhcping fping httpie iftop ipset iptables ldns-tools lsof mdns-scan mosquitto-clients ndisc6 nethogs ngrep nftables nmap-nping openldap-clients step-cli strace websocat wireguard-tools-wg`.
`iputils-arping` and `iputils-tracepath` from the spec are left out: `iputils` in `minimal` already brings them. Licences of `lsof`, `ngrep` and `nmap-nping` were checked on 22 December 2026 and allow redistribution.

- [ ] **Step 4: Verify on the worker.**
Run: `py -3 ~/.agents/skills/linux-run/linux_run.py docker --src . -- build --target full -t nm:full .`, then in the same session model a second build that runs `command -v` for every name in Step 1.
Expected: build succeeds; no name is missing.

- [ ] **Step 5: Commit** `feat: add the full image`.

### Task 2: Release the third variant

**Files:**
- Modify: `tests/release-test.sh`, `scripts/release.sh`, `.github/workflows/release.yml`

**Interfaces:**
- Consumes: target `full`.
- Produces: `release.sh check|sign|promote` covering suffixes `""`, `-extra`, `-full`.

- [ ] **Step 1: Write the failing tests.**
  - New: `check refuses when only X.Y.Z-full exists` (publish `$GHCR 2.0.0-full`; expect `already exists`).
  - `promote` moves `full`, `2-full`, `2.0-full` from `2.0.0-full` in both registries.
  - `sign` counts: 6 `sign`, 6 `verify`, 18 `attest`, 18 `syft`.
  - Patch to an older minor, and numeric comparison: 6 `tag` lines each.
  - `check rejects 2.0.0-full` as a version.

- [ ] **Step 2: Run them.** Run `tests/release-test.sh` on the worker (Alpine image with `jq`). Expected: the new and changed cases FAIL, the rest PASS.

- [ ] **Step 3: Implement** in `release.sh`: add `-full` wherever `-extra` versions are checked, signed and moved; `full` moves with `latest` and `extra`. `require_kept` and `keep-2022` stay as they are (there is no 2022 `full`). Update the header comment.

- [ ] **Step 4: Run the tests.** Expected: all PASS; `shellcheck` clean.

- [ ] **Step 5: Update `release.yml`:** a third `build-push-action` step (`target: full`, tags `X.Y.Z-full` on both registries, same platforms, provenance and build args) before "Start the published images", and a third `nginx -t` line there.

- [ ] **Step 6: Commit** `ci: release the full image`.

### Task 3: Docs

**Files:**
- Modify: `README.md`, `AGENTS.md`

- [ ] **Step 1: README:** add the `full` row to "Images"; a "What is inside" column for `full`; a short section on capabilities (ordinary container, `NET_RAW`, `NET_ADMIN`, `--network host`) naming the tools in each, including that `fping` and `mtr` do not start without `NET_RAW`; say `full` is larger (about 140 MB more unpacked) and that `latest` does not include it.
- [ ] **Step 2: README presentation** (owner's request):
  - Badges under the title: CI and Release workflow status, latest version, Docker pulls, image size, licence.
  - A diagram of the three variants (`minimal` -> `extra` -> `full`) and what each adds, as a committed SVG in `docs/images/`. Not Mermaid: the README is also the Docker Hub description, which does not render it.
  - A short note that the 2026 rework was AI-assisted (Claude Code) and that nothing is released without the maintainer's approval.
  - Image and file links are absolute GitHub URLs, so they also work on Docker Hub.
  - Check every badge and image URL answers 200 after the merge.
- [ ] **Step 3: AGENTS.md:** three targets; add `full` to the commands; the failed-release note covers `X.Y.Z-full`.
- [ ] **Step 4: Commit** `docs: describe the full image`.

### Task 4: Pull request

- [ ] **Step 1:** Run the `docs-sync` agent, then push `toolkit-design` and open the PR (design, plan and code together).
- [ ] **Step 2:** Expected: every CI job passes, including `test full`, `armv7 full` and `scan full`.

After merge, the owner decides when to tag `v2.1.0`; verify tags, platforms and signatures as for 2.0.0.
