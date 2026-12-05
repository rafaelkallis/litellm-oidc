# litellm-oidc-companion build tooling

GO ?= go
BINARY := litellm-oidc-companion
DOCKER_IMAGE := litellm-oidc-companion
GOLANG_DOCKER_IMAGE := golang:1.26-alpine
GOLANGCI_LINT_VERSION := v2.1.6

.PHONY: build test fmt vet lint run docker-build docker-test compose-up compose-down clean

## build: compile the companion binary into bin/
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o bin/$(BINARY) ./cmd/companion

## test: run all unit tests
test:
	$(GO) test ./...

## fmt: format all Go files
fmt:
	gofmt -w .

## vet: run go vet over all packages
vet:
	$(GO) vet ./...

## lint: run golangci-lint if installed, otherwise skip gracefully
lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed; skipping (install https://golangci-lint.run)"; \
	fi

## run: run the companion locally against config.yaml
run: build
	./bin/$(BINARY) -config config.yaml

## docker-build: build the companion container image (distroless, non-root)
docker-build:
	docker build -t $(DOCKER_IMAGE):local .

## docker-test: run go test ./... inside a pinned golang image (preferred
## verification path when a local toolchain is missing or flaky)
docker-test:
	docker run --rm -t \
		-v "$$PWD":/src -w /src \
		-e GOCACHE=/tmp/gocache \
		-e GOFLAGS=-mod=mod \
		$(GOLANG_DOCKER_IMAGE) \
		sh -c "go test ./... && go vet ./... && go build ./..."

compose-up:
	docker compose -f docker-compose.yml up -d --build

compose-down:
	docker compose -f docker-compose.yml down

clean:
	rm -rf bin/ dist/
