# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# opengrep publishes release binaries but no container image. The
# single-file binary is a self-extracting bundle: on first run it
# unpacks its payload to $XDG_CACHE_HOME/opengrep/v<version>/ and
# execs it. That exec fails under a read-only root + noexec tmpfs,
# so the unpack happens here at build time and the runtime image
# ships the payload read-only.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS fetch
ARG TARGETARCH
ARG OPENGREP_VERSION=1.33.1
WORKDIR /tmp/fetch
COPY checksums-${OPENGREP_VERSION}.txt checksums.txt
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) asset=opengrep_musllinux_x86 ;; \
        arm64) asset=opengrep_musllinux_aarch64 ;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    wget -q "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}"; \
    grep " ${asset}\$" checksums.txt | sha256sum -c -; \
    install -m 0755 "$asset" /usr/local/bin/opengrep; \
    XDG_CACHE_HOME=/opt/cache opengrep --version >/dev/null; \
    mv "/opt/cache/opengrep/v${OPENGREP_VERSION}" /opt/opengrep; \
    chmod -R a+rX /opt/opengrep; \
    chmod +x /opt/opengrep/opengrep.bin /opt/opengrep/semgrep/bin/opengrep-core

# Runtime: musl loader, libz (the one system lib the payload does not
# bundle), CA bundle + OpenSSL config (--config auto fetches the
# ruleset over HTTPS) and the unpacked payload. No shell, no package
# manager.
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/Munawarhussain729/redgreen"
COPY --from=fetch /lib/ld-musl-*.so.1 /lib/libc.musl-*.so.1 /lib/
COPY --from=fetch /usr/lib/libz.so.1* /usr/lib/
COPY --from=fetch /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=fetch /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf
COPY --from=fetch /opt/opengrep /opt/opengrep
USER 65534
ENTRYPOINT ["/opt/opengrep/opengrep.bin"]
