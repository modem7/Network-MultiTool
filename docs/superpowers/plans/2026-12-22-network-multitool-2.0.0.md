# Network-MultiTool 2.0.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A patched, signed, multi-arch `modem7/network-multitool` 2.0.0 that existing users can take without changing anything.

**Architecture:** One Dockerfile with `minimal` and `extra` targets and a small POSIX entrypoint. GitHub Actions lints, tests and scans; Woodpecker publishes on a `v*` tag.

**Tech Stack:** Alpine 3.25.1, nginx, POSIX sh, Docker buildx, GitHub Actions, Woodpecker, cosign, crane.

**Spec:** `docs/superpowers/specs/2026-12-22-network-multitool-revival-design.md`

## Global Constraints

- All code is written fresh. Do not copy or adapt any file from the old `master`, `alpine-extra` or upstream. Licence: MIT, `Copyright (c) 2026 modem7` only.
- Base `alpine:3.25.1` pinned by digest; `apk upgrade --no-cache` before `apk add --no-cache`.
- Platforms: `linux/amd64`, `linux/arm64`, `linux/arm/v7`.
- `EXPOSE 80 443 1180 11443`; `HTTP_PORT` (80), `HTTPS_PORT` (443).
- Entrypoint `/docker/entrypoint.sh`, symlinked from `/docker-entrypoint.sh`. `CMD ["/usr/sbin/nginx","-g","daemon off;"]`.
- Certificate `/certs/server.crt` and `/certs/server.key`, self-signed `CN=localhost`, made at build time.
- Page line, exactly: `WBITT Network MultiTool (with NGINX) - <hostname> - <ip> - HTTP: <http> , HTTPS: <https> . (Formerly praqma/network-multitool)`
- No `HEALTHCHECK`. Nothing publishes on a push to `master` or on a schedule.
- Branch `revamp`; every change reaches `master` through a PR with `--repo modem7/Network-MultiTool`. No AI attribution in commits or PRs.
- No Docker on this PC: build and spot-check with the `linux-run` skill. Check current docs (Context7) for plugin and cosign settings before writing them.

## Review Focus

1. Only `index.html` is mounted: the file is left unchanged.
2. The command is replaced (`docker run IMAGE sleep 30`): it runs, after the entrypoint.
3. No default route (`--network none`): the container starts and the IP reads `unknown`.
4. Ports swapped (`HTTP_PORT=443 HTTPS_PORT=80`): each protocol answers on its new port.
5. Restart with custom ports: still listening on them.

---

### Task 1: Smoke test and CI

**Files:** Create `tests/smoke-test.sh`, `.github/workflows/ci.yml`. Delete `.github/workflows/CI.yml`.

**Interfaces:** Produces `sh tests/smoke-test.sh IMAGE VARIANT` (`minimal`|`extra`; `PLATFORM` env optional). Prints `PASS <name>` or `FAIL <name>` per check, exits 1 if any failed (runs all checks).

- [ ] **Step 1: Write the test** with these named checks and assertions:
  - `nginx-config`: `nginx -t` succeeds after the entrypoint.
  - `page-default`: HTTP and HTTPS both return the page line, ending `HTTP: 80 , HTTPS: 443 . (Formerly praqma/network-multitool)`.
  - `ports-custom`: `1180`/`11443` answer; 80 does not.
  - `ports-swapped`: `HTTP_PORT=443 HTTPS_PORT=80` answer as swapped.
  - `ports-invalid`: each of `0`, `65536`, `080`, `abc` and two equal ports exits non-zero with a message naming the variable.
  - `restart`: `docker restart` with custom ports, then they still answer.
  - `mount-dir`, `mount-file`: a mounted directory, and a single mounted `index.html`, keep their contents.
  - `no-network`: with `--network none` it starts and logs ` - unknown - `.
  - `command-override`: `docker run IMAGE echo ok` prints `ok`.
  - `entrypoint-paths`: both entrypoint paths exist and are executable.
  - `certs`: both files exist; `openssl x509 -subject` shows `localhost`.
  - `tools-minimal`: `command -v` for `bash dig nslookup telnet curl ip ping jq mtr netstat nginx ssh openssl rsync tcpdump tcptraceroute wget ps`.
  - `tools-extra` (extra only): `ab ethtool git iperf3 lftp mysql nc snmpget nmap psql smbclient socat tshark`.
- [ ] **Step 2: Write `ci.yml`** (push to `master`, tags `v*`, pull requests): jobs `lint` (ShellCheck, Hadolint), `test` (matrix variant × `ubuntu-latest`, `ubuntu-24.04-arm`: build `--target`, smoke test), `armv7` (QEMU build and `nginx -t` per variant), `scan` (Trivy, `scanners: vuln`, `ignore-unfixed`, `CRITICAL,HIGH`, exit code 1 only on tags). Actions pinned by SHA with version comment.
- [ ] **Step 3: See it fail against the 2022 image.** Temporarily have `test` pull `modem7/network-multitool:latest` instead of building; push `revamp`, run, and read the log. Expected FAIL: `ports-swapped`, `ports-invalid`, `entrypoint-paths`, `tools-minimal` (ssh, rsync). Any other failure means the test or the contract is wrong: resolve before continuing. Then restore the build.
- [ ] **Step 4: Commit** `test: add smoke test and CI`.

### Task 2: Minimal image

**Files:** Replace `Dockerfile`, `entrypoint.sh`, `nginx.conf`, `index.html`; create `.dockerignore`.

**Interfaces:** Produces target `minimal`, build arg `VERSION`, `REVISION` (OCI labels).

- [ ] **Step 1: Write `Dockerfile` stage `minimal`.** Packages: `bash bind-tools busybox-extras curl iproute2 iputils jq mtr net-tools nginx openssh-client openssl perl-net-telnet procps rsync tcpdump tcptraceroute wget`. A name missing in 3.25 is replaced by its equivalent and noted in the README.
- [ ] **Step 2: Write `nginx.conf`:** logs to stdout/stderr, one `listen 80;` and one `listen 443 ssl;` server serving `/usr/share/nginx/html`.
- [ ] **Step 3: Write `entrypoint.sh`** (`#!/bin/sh`): validate ports (1-65535, no leading zero, not equal); skip writing the page when `mount` output contains `/usr/share/nginx/html` (matches a directory or single-file mount); rewrite both `listen` lines from their marked positions in one pass, so swaps and restarts work; end with `exec "$@"`.
- [ ] **Step 4: Build on the worker.** `linux_run.py docker --src . -- build --target minimal -t nm:minimal .` Expected: success. Spot-check with `docker run`: `nm:minimal nginx -t`, and `-e HTTP_PORT=443 -e HTTPS_PORT=80 nm:minimal grep listen /etc/nginx/nginx.conf`.
- [ ] **Step 5: Commit** `feat: rebuild the minimal image on Alpine 3.25`, push, and expect the `minimal` jobs green.

### Task 3: Extra image

**Files:** Modify `Dockerfile`.

**Interfaces:** Consumes stage `minimal`. Produces target `extra`.

- [ ] **Step 1: Add `FROM minimal AS extra`** installing `apache2-utils ethtool git iperf3 lftp mysql-client netcat-openbsd net-snmp-tools nmap nmap-scripts postgresql-client samba-client socat tshark`.
- [ ] **Step 2: Build on the worker** with `--target extra`. Expected: success.
- [ ] **Step 3: Commit** `feat: add the extra image`, push, expect all CI jobs green.

### Task 4: Publishing

**Files:** Create `.woodpecker.yml`, `scripts/wait-for-ci.sh`. Delete `.drone.yml`.

**Interfaces:** Consumes targets `minimal`, `extra`; tag `vX.Y.Z`. Secrets: `docker_username`, `docker_password`, `ghcr_token`, `github_token`, `slack_hook`, `cosign_key`, `cosign_password`. `cosign.pub` is added by the owner before the release.

- [ ] **Step 1: Copy `scripts/wait-for-ci.sh`** from `modem7/docker-borgmatic` (the owner's own script).
- [ ] **Step 2: Write `.woodpecker.yml`** following `modem7/docker-borgmatic`, on `event: tag` with `ref: refs/tags/v*`: `wait-for-ci`; buildx per target pushing only `X.Y.Z` / `X.Y.Z-extra` to Docker Hub and GHCR with SBOM and `provenance: mode=max`; a start-up check step per pushed image (`nginx -t`); `sign` (cosign, `--recursive`, by digest); `promote` (`crane copy` to `latest alpine-minimal minimal 2 2.0` and `alpine-extra extra 2-extra 2.0-extra`, derived from the tag); `docker-pushrm`; Slack notify. A pre-release tag (containing `-`) does not promote.
- [ ] **Step 3: Add the manual retag pipeline** (`event: manual`, only when variable `RETAG=true`): `crane copy` `latest` → `1.0.0` and `alpine-extra` → `1.0.0-extra`, failing if `1.0.0` already exists.
- [ ] **Step 4: Lint.** `woodpecker-cli lint` through the worker image `woodpeckerci/woodpecker-cli`. Expected: no errors.
- [ ] **Step 5: Commit** `ci: publish signed images from Woodpecker`.

### Task 5: Repository and docs

**Files:** Replace `README.md`, `LICENSE`, `renovate.json`, `.github/settings.yml`. Create `AGENTS.md`, `CLAUDE.md` (`@AGENTS.md`), `kubernetes/multitool-daemonset.yaml`, and the other `modem7/DefaultRepo` files.

- [ ] **Step 1: Copy the DefaultRepo baseline** (dot files, templates, CODEOWNERS, autoassign, CONTRIBUTING); set `.wakatime-project` to `Network-MultiTool`; keep `.desloppify/` ignored.
- [ ] **Step 2: `settings.yml`** (`_extends: .github`, full `repository:` block, `name: Network-MultiTool`, topic `multitool`), `renovate.json` (`github>modem7/renovate-config`, `:automergePatch`), `LICENSE`.
- [ ] **Step 3: README, AGENTS.md, daemonset** (`hostNetwork`, ports 1180/11443, `NET_ADMIN`, `NET_RAW`, image tag `2.0.0`), with the contents the spec lists. The verify command is `cosign verify --key cosign.pub modem7/network-multitool:2.0.0`.
- [ ] **Step 4: Check** with `repo-check` and `docs-lint` from `modem7/tooling` on the worker, then run the `docs-sync` agent. Expected: no findings.
- [ ] **Step 5: Commit** `docs: new README, agent notes and repo baseline`.

### Task 6: Pull request

- [ ] **Step 1: Review** the branch with `code-reviewer` and `shell-reviewer`; fix findings.
- [ ] **Step 2: Open the PR** against `modem7/Network-MultiTool` `master`; CI green.

## After the merge (each needs the owner's yes)

Owner adds secrets and `cosign.pub`, then: run the retag pipeline; tag `v2.0.0`; verify tags, platforms, signature and a running container; add the note to modem7/homelab#84; delete `alpine-extra`.
