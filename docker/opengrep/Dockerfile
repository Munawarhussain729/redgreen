# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# opengrep publishes release binaries but no container image. The
# release binary is a statically linked executable, so the runtime
# image is scratch: the binary, the CA bundle for HTTPS, nothing else.
# The binary is checksum-pinned against checksums-<version>.txt.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS fetch
ARG TARGETARCH
ARG OPENGREP_VERSION=2.3.0
WORKDIR /tmp/fetch
COPY checksums-${OPENGREP_VERSION}.txt checksums.txt
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) asset=opengrep_linux_x86 ;; \
        arm64) asset=opengrep_linux_aarch64 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    wget -q "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}"; \
    grep " ${asset}\$" checksums.txt | sha256sum -c -; \
    install -m 0755 "$asset" /opengrep

# Runtime: the static binary, and the CA bundle for any HTTPS it
# makes. No shell, no package manager.
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/Munawarhussain729/redgreen"
COPY --from=fetch /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=fetch /opengrep /opengrep
USER 65534
ENTRYPOINT ["/opengrep"]
