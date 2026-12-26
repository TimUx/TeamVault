# TeamVault server — multi-stage, static Go binary (CGO_ENABLED=0, modernc sqlite).
# Unlock key is never baked into the image; mount via TEAMVAULT_MASTER_UNLOCK_KEY_FILE.
#
# Defaults: public golang + distroless (GitHub Actions / local Docker).
# Air-gapped: override GO_IMAGE and RUNTIME_IMAGE to mirrored registry tags.

ARG GO_IMAGE=go-default
ARG RUNTIME_IMAGE=runtime-default

# Pinned by digest, so that a build always starts from the same content.
# Dependabot renews tag and digest, but only sees images named directly in FROM.
# With GO_IMAGE or RUNTIME_IMAGE set, BuildKit does not pull the unused one.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go-default
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runtime-default

FROM ${GO_IMAGE} AS build
WORKDIR /src

ENV CGO_ENABLED=0
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB=sum.golang.org
ENV GOPROXY=${GOPROXY} GOSUMDB=${GOSUMDB}

COPY go.mod go.sum ./
COPY . .

# vendor/ is optional: internal clones may vendor for air-gap; GitHub uses the module proxy.
RUN if [ -f vendor/modules.txt ]; then \
      printf '%s\n' '-mod=vendor' > /tmp/goflags; \
    else \
      go mod download; \
      : > /tmp/goflags; \
    fi

FROM build AS test
RUN export GOFLAGS="$(cat /tmp/goflags)"; go test ./... && go vet ./...

FROM build AS clients
ARG VERSION=dev
ARG COMMIT=none
RUN export GOFLAGS="$(cat /tmp/goflags)" CGO_ENABLED=0 && \
    mkdir -p /out/downloads && \
    build_tvcli() { \
      goos="$1"; goarch="$2"; suffix="$3"; \
      name="tvcli-${goos}-${goarch}${suffix}"; \
      GOOS="$goos" GOARCH="$goarch" go build -trimpath \
        -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
        -o "/out/downloads/${name}" ./cmd/tvcli; \
    } && \
    build_tvcli linux amd64 "" && \
    build_tvcli linux arm64 "" && \
    build_tvcli windows amd64 ".exe" && \
    build_tvcli windows arm64 ".exe" && \
    for f in dist/teamvault-desktop-*; do [ -e "$f" ] && cp "$f" /out/downloads/; done; true

FROM build AS bin
ARG VERSION=dev
ARG COMMIT=none
# Releases bring the list that also covers the desktop app.
RUN export GOFLAGS="$(cat /tmp/goflags)"; \
    if [ -f dist/THIRD_PARTY_NOTICES.txt ]; then \
      cp dist/THIRD_PARTY_NOTICES.txt web/static/licenses.txt; \
    else \
      go run ./internal/tools/notices -out web/static/licenses.txt; \
    fi && \
    go build -trimpath \
    -ldflags="-s -w -X github.com/teamvault/teamvault/internal/buildinfo.Version=${VERSION} -X github.com/teamvault/teamvault/internal/buildinfo.Commit=${COMMIT}" \
    -o /out/teamvault ./cmd/teamvault

FROM ${RUNTIME_IMAGE}
# Creates both directories for the nonroot user; new volumes take that over.
WORKDIR /backups
WORKDIR /data

COPY --from=bin /out/teamvault /usr/local/bin/teamvault
COPY --from=clients /out/downloads /opt/teamvault/bundled-downloads
COPY --from=bin /src/LICENSE /src/web/static/licenses.txt /usr/share/doc/teamvault/
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/TimUx/TeamVault"

ENV TEAMVAULT_ADDR=:8080 \
    TEAMVAULT_DATA_DIR=/data \
    TEAMVAULT_MASTER_UNLOCK_KEY_FILE=/run/secrets/teamvault_unlock \
    TEAMVAULT_BUNDLED_DOWNLOADS=/opt/teamvault/bundled-downloads

EXPOSE 8080
VOLUME ["/data"]

USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD ["/usr/local/bin/teamvault", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/teamvault"]
