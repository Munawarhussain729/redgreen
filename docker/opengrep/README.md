# redgreen-opengrep

redgreen's own opengrep image. opengrep ships release binaries but no
official container image, so we build a minimal one ourselves: the
release binary, pinned by version and SHA-256, on a `scratch` runtime
for linux/amd64 and linux/arm64. Stage 1 pulls it as
`ghcr.io/munawarhussain729/redgreen-opengrep:<version>`.

## How it works

The `opengrep_linux_*` release assets are statically linked executables
(opengrep 2.x no longer bundles a Python runtime). The Dockerfile
downloads the binary for the build arch, verifies its SHA-256 against
`checksums-<version>.txt`, and copies it into a scratch image with the
CA bundle. The entrypoint is the binary; it runs with a read-only root
and no shell.

## Bumping the version

1. Download the linux assets for the release and write the new
   checksum file:

   ```sh
   version=2.x.y
   cd docker/opengrep
   for asset in opengrep_linux_x86 opengrep_linux_aarch64; do
     curl -sLO "https://github.com/opengrep/opengrep/releases/download/v${version}/${asset}"
   done
   shasum -a 256 opengrep_linux_x86 opengrep_linux_aarch64 > checksums-${version}.txt
   rm opengrep_linux_*
   ```

   On Linux use `sha256sum` instead of `shasum -a 256`. Keep the
   `sha256sum -c` format: `<hash><two spaces><filename>`.

2. Bump `OPENGREP_VERSION` in the Dockerfile, delete the old
   `checksums-*.txt`, and update the image tag in
   `internal/stage1/tools.go`.

3. Build and smoke-test before tagging:

   ```sh
   docker buildx build --platform linux/amd64,linux/arm64 \
     --build-arg OPENGREP_VERSION=${version} \
     -t redgreen-opengrep:${version} docker/opengrep
   docker run --rm redgreen-opengrep:${version} --version
   ```

## Publishing

The `opengrep-image` workflow builds both arches and pushes to
`ghcr.io/munawarhussain729/redgreen-opengrep:<version>` on tags
`opengrep/v<version>` or on manual dispatch. After it publishes, pin the
new tag by index digest (`docker buildx imagetools inspect`) in
`internal/stage1/tools.go`.
