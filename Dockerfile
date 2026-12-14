FROM golang:1.27-trixie AS build

# Supplied by the release workflow. Without them a build reports itself as dev,
# which is what a build outside a release is.
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /squid-auth-oidc

# debian:trixie-slim, not scratch: an init container needs cp to hand the
# helper to the Squid container. No ca-certificates: the helper runs in the
# Squid container and uses that container's trust store.
FROM debian:trixie-slim

RUN useradd --no-create-home --uid 10001 --user-group squid-auth-oidc

COPY --from=build /squid-auth-oidc /usr/local/libexec/squid-auth-oidc

USER squid-auth-oidc

ENTRYPOINT ["/usr/local/libexec/squid-auth-oidc"]
CMD ["-version"]
