# Notes for agents

A container image of network troubleshooting tools with a small nginx test server.

## Layout

| Path | What it is |
|---|---|
| `Dockerfile` | Two targets: `minimal`, and `extra` built on top of it |
| `entrypoint.sh` | POSIX sh: checks the ports, writes the page, sets the ports, runs the command |
| `nginx.conf` | The two `listen` lines end in markers the entrypoint rewrites |
| `tests/smoke-test.sh` | Behaviour every built image must have |
| `tests/release-test.sh` | `scripts/release.sh` against fake registry tools |
| `.github/workflows/ci.yml` | Lint, test and scan. Publishes nothing |
| `.woodpecker/` | Publishing, on a `v*` tag only |

## Checks

```bash
docker build --target minimal -t nm:minimal .
sh tests/smoke-test.sh nm:minimal minimal
sh tests/release-test.sh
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

1. Activate the repository in Woodpecker and trust it for privileged steps (the buildx plugin needs it).
2. Add these secrets: `docker_username`, `docker_password` (must be able to edit the repository
   description), `ghcr_token` (`write:packages`), `github_token`, `cosign_key`, `cosign_password`,
   `slack_hook`. Allow them on `tag` events, and the two Docker ones on `manual`. Do not limit them
   to plugin images.
3. Run `cosign generate-key-pair`, store the private key and password as the secrets above, and commit
   `cosign.pub`.
4. Run a manual pipeline on `master` with the variable `RETAG=true`. It keeps the 2022 images.

Each release: push a tag `vX.Y.Z` on a `master` commit. After the first one, make the GHCR package public.

If a release fails after pushing its images, delete the `X.Y.Z` and `X.Y.Z-extra` tags by hand or
release the next version. A tag that already exists is never built again.
