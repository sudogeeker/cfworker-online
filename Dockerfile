# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X github.com/sudogeeker/cfworker-online/internal/version.Version=${VERSION} -X github.com/sudogeeker/cfworker-online/internal/version.Commit=${COMMIT} -X github.com/sudogeeker/cfworker-online/internal/version.Date=${DATE}" \
    -o /out/cfworker-online ./cmd/cfworker-online

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="cfworker-online" \
      org.opencontainers.image.description="Single-binary Go egress gateway for Cloudflare Workers over cloudflared with NIC binding and RFC 8484 DoH" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/sudogeeker/cfworker-online"

COPY --from=builder /out/cfworker-online /usr/local/bin/cfworker-online
COPY config.example.yaml /etc/cfworker-online/config.example.yaml

EXPOSE 8788

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/cfworker-online", "healthcheck", "--url", "http://127.0.0.1:8788/healthz"]

ENTRYPOINT ["/usr/local/bin/cfworker-online"]
CMD ["run", "-c", "/etc/cfworker-online/config.yaml"]
