# Multi-stage build of all AegisMesh binaries (Lite profile).
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/control-plane ./services/control-plane \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/decision-service ./services/decision-service \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/aegis-caddy ./cmd/aegis-caddy \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/demoapp ./lab/demoapp \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/attacker ./lab/attacker \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/eval ./lab/eval

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY deploy/policies /etc/aegismesh/policies
COPY adapters/caddy/Caddyfile.example /etc/caddy/Caddyfile
USER nonroot
