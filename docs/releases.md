# Checking a release

[Back to the README](../README.md)

Each release is signed keyless with [cosign](https://docs.sigstore.dev/) (verify with cosign 3 or
later) and carries an SBOM. This checks that the image was built by this repository's release workflow:

```bash
cosign verify \
  --certificate-identity https://github.com/modem7/Network-MultiTool/.github/workflows/release.yml@refs/tags/v2.5.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  modem7/network-multitool:2.5.0
```
