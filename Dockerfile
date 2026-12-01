# The build stage runs on the platform of the builder and cross-compiles for the
# target platform, so images for other architectures don't need emulation.
FROM --platform=$BUILDPLATFORM golang:1-alpine AS build
# Time zone data doesn't depend on the architecture, it is copied to the image below.
RUN apk add --no-cache tzdata
WORKDIR /build
COPY . .
ARG TARGETOS
ARG TARGETARCH
# The source tree has no version information, the version can be set explicitly.
ARG MOX_VERSION=
RUN GOPROXY=off CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-X github.com/mjl-/mox/moxvar.versionOverride=$MOX_VERSION"

# Using latest may break at some point, but will hopefully be convenient most of the time.
FROM alpine:latest
WORKDIR /mox
COPY --from=build /build/mox /bin/mox
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo

# SMTP for incoming message delivery.
EXPOSE 25/tcp
# SMTP/submission with TLS.
EXPOSE 465/tcp
# SMTP/submission without initial TLS.
EXPOSE 587/tcp
# HTTP for internal account and admin pages.
EXPOSE 80/tcp
# HTTPS for ACME (Let's Encrypt), MTA-STS and autoconfig.
EXPOSE 443/tcp
# IMAP with TLS.
EXPOSE 993/tcp
# IMAP without initial TLS.
EXPOSE 143/tcp
# Prometheus metrics.
EXPOSE 8010/tcp

CMD ["/bin/mox", "serve"]
