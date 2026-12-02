FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG NODELOOM_VERSION=dev

RUN ldflags="-s -w -X=pulse-relay/internal/version.Version=${NODELOOM_VERSION}" && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags "$ldflags" -o /out/nodeloom-server ./cmd/server && \
    mkdir -p /out/dist && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$ldflags" -o /out/dist/nodeloom-agent-linux-amd64 ./cmd/agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$ldflags" -o /out/dist/nodeloom-agent-linux-arm64 ./cmd/agent

FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app

COPY --from=builder /out/nodeloom-server /app/nodeloom-server
COPY --from=builder /out/dist /app/dist
ARG TARGETARCH
RUN /app/nodeloom-server --version && "/app/dist/nodeloom-agent-linux-${TARGETARCH}" --version

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/app/nodeloom-server"]
CMD ["-addr", ":8080", "-db", "/data/nodeloom.db"]
