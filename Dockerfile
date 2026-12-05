# Multi-stage build: pinned Go builder -> distroless static runtime.
FROM golang:1.26-alpine AS build

WORKDIR /src

# Cache module downloads separately from source.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY internal/ internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" \
    -o /out/litellm-oidc-companion ./cmd/companion

# Runtime: distroless static (nonroot), no shell, no package manager.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/litellm-oidc-companion /litellm-oidc-companion

# Configuration comes from a mounted ConfigMap; the service key from an env var.
EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/litellm-oidc-companion"]
CMD ["-config", "/etc/litellm-oidc/config.yaml"]
