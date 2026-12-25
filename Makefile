export PATH := /opt/homebrew/bin:$(PATH)
BIN := .run/bin

.PHONY: build test vet e2e e2e-caddy clean
build:
	mkdir -p $(BIN)
	go build -o $(BIN)/ ./services/control-plane ./services/decision-service ./lab/demoapp ./lab/attacker ./lab/eval ./cmd/aegis-caddy
test:
	go test ./...
vet:
	go vet ./... && test -z "$$(gofmt -l .)"
e2e:
	tests/integration/run-lite.sh
e2e-caddy:
	GATEWAYS=caddy tests/integration/run-lite.sh
clean:
	rm -rf .run
