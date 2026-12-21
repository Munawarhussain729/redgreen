# redgreen-opengrep

redgreen's own opengrep image. opengrep ships release binaries but no
official container image, so we build a minimal one ourselves: the
release binary, pinned by version and SHA-256, on a `scratch` runtime
for linux/amd64 and linux/arm64. Stage 1 pulls it as
`ghcr.io/munawarhussain729/redgreen-opengrep:<version>`.

## How it works

The `opengrep_musllinux_*` release asset is a self-extracting bundle:
on first run it unpacks its payload (Python runtime, rules engine,
`opengrep-core`) to `$XDG_CACHE_HOME/opengrep/v<version>/` and execs it.
That exec needs a writable + executable filesystem, which the scanner
runtime deliberately does not have (read-only root, noexec tmpfs).

So the Dockerfile does the unpack at build time: download the binary
for the build arch, verify its SHA-256 against `checksums-<version>.txt`,
run `--version` once to extract, fix permissions, and copy the payload
into a scratch image alongside the musl loader, libz and the CA bundle.
The entrypoint is the unpacked `opengrep.bin` directly.

## Bumping the version

1. Download the musllinux assets for the release and write the new
   checksum file:

   ```sh
   version=1.x.y
   cd docker/opengrep
   for asset in opengrep_musllinux_x86 opengrep_musllinux_aarch64; do
     curl -sLO "https://github.com/opengrep/opengrep/releases/download/v${version}/${asset}"
   done
   shasum -a 256 opengrep_musllinux_* > checksums-${version}.txt
   rm opengrep_musllinux_*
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
`opengrep/v<version>` or on manual dispatch.
