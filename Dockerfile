FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags '-s -w' -o /out/nodeloom-server ./cmd/server && \
    mkdir -p /out/dist && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o /out/dist/nodeloom-agent-linux-amd64 ./cmd/agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags '-s -w' -o /out/dist/nodeloom-agent-linux-arm64 ./cmd/agent

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app

COPY --from=builder /out/nodeloom-server /app/nodeloom-server
COPY --from=builder /out/dist /app/dist

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/app/nodeloom-server"]
CMD ["-addr", ":8080", "-db", "/data/nodeloom.db"]
