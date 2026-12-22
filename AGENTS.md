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
