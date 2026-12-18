# The image ARGs have to be at the top, otherwise the docker daemon cannot validate
# the FROM statements and overall Dockerfile
#
# Argument for setting the build image
ARG BUILD_IMAGE=placeholder
# Argument for setting the runtime image
ARG RUNTIME_IMAGE=placeholder
# Select the patched Alpine stage explicitly; other runtimes remain unchanged.
ARG RUNTIME_STAGE=runtime-base
# Argument for setting the oauth2-proxy build version
ARG VERSION

# All builds should be done using the platform native to the build node to allow
#  cache sharing of the go mod download step.
# Go cross compilation is also faster than emulation the go compilation across
#  multiple platforms.
FROM --platform=${BUILDPLATFORM} ${BUILD_IMAGE} AS builder

# Copy sources
WORKDIR $GOPATH/src/github.com/oauth2-proxy/oauth2-proxy

# Fetch dependencies
COPY go.mod go.sum ./
RUN go mod download

# Now pull in our code
COPY . .

# Arguments go here so that the previous steps can be cached if no external sources
# have changed. These arguments are automatically set by the docker engine.
ARG TARGETPLATFORM
ARG BUILDPLATFORM

# Reload version argument
ARG VERSION

# Build binary.
# Set the cross compilation arguments based on the TARGETPLATFORM which is
#  automatically set by the docker engine.
RUN case ${TARGETPLATFORM} in \
         "linux/amd64")  GOARCH=amd64  ;; \
         # arm64 and arm64v8 are equivalent in go and do not require a goarm
         # https://github.com/golang/go/wiki/GoArm
         "linux/arm64" | "linux/arm/v8")  GOARCH=arm64  ;; \
         "linux/ppc64le")  GOARCH=ppc64le  ;; \
         "linux/s390x")  GOARCH=s390x  ;; \
         "linux/arm/v6") GOARCH=arm GOARM=6  ;; \
         "linux/arm/v7") GOARCH=arm GOARM=7 ;; \
    esac && \
    printf "Building OAuth2 Proxy for arch ${GOARCH}\n" && \
    GOARCH=${GOARCH} VERSION=${VERSION} make build

# Reload runtime image
ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE} AS runtime-base

# Exact stable-branch fixes for the BusyBox/OpenSSL/zlib scan findings.
# Keep APK signature verification enabled and use HTTPS repository transport.
FROM runtime-base AS alpine-runtime
ARG TARGETARCH
# r35 is required for the BusyBox security fixes on every architecture.
# Checked v3.24/main on 2026-12-18: x86_64/ppc64le/s390x publish r35;
# aarch64/armhf/armv7 still publish vulnerable r32 and must fail closed.
# Recheck all six indexes before updating; never fall back to vulnerable revisions.
RUN case "${TARGETARCH}" in \
        amd64|arm64|arm|ppc64le|s390x) busybox_version=1.37.0-r35 ;; \
        *) echo "Unsupported Alpine target architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    apk --no-cache --repositories-file /dev/null \
    --repository https://dl-cdn.alpinelinux.org/alpine/v3.24/main \
    add --upgrade \
    "busybox=${busybox_version}" \
    "busybox-binsh=${busybox_version}" \
    "ssl_client=${busybox_version}" \
    libcrypto3=3.5.10-r0 \
    libssl3=3.5.10-r0 \
    zlib=1.4-r0

# Copy binary to runtime image
FROM ${RUNTIME_STAGE} AS runtime
# Reload version
ARG VERSION

COPY --from=builder /go/src/github.com/oauth2-proxy/oauth2-proxy/oauth2-proxy /bin/oauth2-proxy

LABEL org.opencontainers.image.licenses=MIT \
      org.opencontainers.image.description="A reverse proxy that provides authentication with Google, Azure, OpenID Connect and many more identity providers." \
      org.opencontainers.image.documentation=https://oauth2-proxy.github.io/oauth2-proxy/ \
      org.opencontainers.image.source=https://github.com/oauth2-proxy/oauth2-proxy \
      org.opencontainers.image.url=https://quay.io/oauth2-proxy/oauth2-proxy \
      org.opencontainers.image.title=oauth2-proxy \
      org.opencontainers.image.version=${VERSION}

ENTRYPOINT ["/bin/oauth2-proxy"]
