# Notes for agents

A container image of network troubleshooting tools with a small nginx test server.

## Layout

| Path | What it is |
|---|---|
| `Dockerfile` | Three targets: `minimal`, `extra` on top of it, and `full` on top of `extra` |
| `docker-bake.hcl` | What a release builds and pushes: the three images, their platforms, tags and provenance |
| `cmd/why/`, `internal/why/` | The `why` command, in `full`. `internal/why/` uses the standard library only |
| `internal/mcpserver/` | `why mcp`, on the official Go MCP SDK |
| `internal/tui/` | The board of `why tui`, on Bubble Tea |
| `README.md`, `docs/*.md` | The README is also the Docker Hub page, so it stays short and links to `docs/` with full GitHub URLs |
| `entrypoint.sh` | POSIX sh: checks the ports, writes the page, sets the ports, runs the command |
| `nginx.conf` | The two `listen` lines end in markers the entrypoint rewrites |
| `tests/smoke-test.sh` | Behaviour every built image must have |
| `tests/release-test.sh` | `scripts/release.sh` against fake registry tools |
| `.github/workflows/ci.yml` | Lint, test and scan. Publishes nothing |
| `.github/workflows/release.yml` | Publishing, on a `v*` tag only; by hand it keeps the 2022 images |

## Checks

```bash
docker build --target minimal -t nm:minimal .
sh tests/smoke-test.sh nm:minimal minimal   # and the same for extra and full
sh tests/release-test.sh
test -z "$(gofmt -l cmd internal)"
go vet ./... && go test ./...    # on Linux
git ls-files -z '*.sh' | xargs -0 shellcheck
```

## Rules

- Existing users depend on the tags, ports 80 and 443, `HTTP_PORT`, `HTTPS_PORT`, mounting
  `/usr/share/nginx/html`, and the page line. Say what breaks before changing any of them.
- A new behaviour gets a check in `tests/` first.
- Changes go through a branch and pull request. Do not push to `master`.
- Only the owner pushes release tags.

## Releasing (owner)

Once, before the first release:

1. In the repository settings, create an environment named `release`. Under "Deployment branches and
   tags", allow the `master` branch and `v*` tags.
2. Add these secrets to that environment: `DOCKER_USERNAME`, `DOCKER_PASSWORD` (a Docker Hub access token
   with read, write and delete scope, which updating the description needs) and, if wanted, `SLACK_WEBHOOK`.
3. Run the Release workflow by hand on `master` (Actions, Release, "Run workflow"). It keeps the 2022
   images as `1.0.0` and `1.0.0-extra`.

Before each release, add its tags to the table in `README.md`. After it, move the version in
`docs/releases.md`.

Each release: push a tag `vX.Y.Z` on a `master` commit. After the first one, make the GHCR package
public.

Signing is keyless, so there is no signing key to create or store. The signer is the Release workflow
at the version's tag; `scripts/release.sh` verifies that before it moves any other tag.

Push one release tag at a time and let it finish: a third waiting run cancels the second.

If a release fails after pushing its images, delete the `X.Y.Z`, `X.Y.Z-extra` and `X.Y.Z-full` tags by hand and
run it again, or release the next version. A tag that already exists is never built again. A failed
description update does not fail the release.
