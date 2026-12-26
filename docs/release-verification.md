# Release verification

Release binaries are published with `SHA256SUMS`, detached Cosign signatures,
an SPDX SBOM, and GitHub build provenance. Container images are signed as well.

## Checksums

```sh
sha256sum -c SHA256SUMS
```

On Windows PowerShell:

```powershell
Get-FileHash .\teamvault-windows-amd64.exe -Algorithm SHA256
```

## Cosign

Verify a signature with the certificate identity and TeamVault repository as
the trusted issuer context:

```sh
cosign verify-blob teamvault-linux-amd64 \
  --signature teamvault-linux-amd64.sig \
  --certificate teamvault-linux-amd64.pem \
  --certificate-identity-regexp '^https://github.com/TimUx/TeamVault/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The same verification applies to `teamvault-desktop-*` and `tvcli-*` binaries
and to `SHA256SUMS`.
Take files, signatures and checksums from the GitHub release. Those offered by a
TeamVault server under `/downloads/` are only as trustworthy as that server.
Releases after v1.6.11 also contain a signed `SHA256SUMS.docker` with the
checksums of `docker-compose.yml` and `.env.example`, which the Docker installer
downloads. With `TEAMVAULT_VERIFY_SIGNATURE=1` it checks these signatures and
the one of the image.
The SPDX file describes the source and build dependencies included in the
release. GitHub's artifact-attestation UI can be used to verify the provenance
attached to `SHA256SUMS`.

## Container image

Images of releases after v1.6.11 are signed by the release workflow:

```sh
cosign verify ghcr.io/timux/teamvault:<version> \
  --certificate-identity-regexp '^https://github.com/TimUx/TeamVault/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
