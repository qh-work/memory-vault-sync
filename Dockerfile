# Optional local MCP host. Build from the source root. See docs/CONTAINER.md.
FROM golang:1.27.5-alpine3.25@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
ENV GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
# Builders behind a private HTTPS proxy may supply their own CA bundle for this step.
RUN --mount=type=secret,id=ca_bundle,target=/etc/ssl/certs/ca-certificates.crt \
    go mod download && go mod verify
COPY cmd/vault/ cmd/vault/
COPY internal/ internal/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.txt /out/licenses/
RUN go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/vault ./cmd/vault \
    && chmod 0555 /out/licenses && chmod 0444 /out/licenses/* \
    && mkdir -p /out/home/vault \
    && chmod 0700 /out/home/vault \
    && chown 65532:65532 /out/home/vault

FROM scratch
COPY --from=build /out/ /
ENV HOME=/home/vault
USER 65532:65532
WORKDIR /home/vault
ENTRYPOINT ["/vault"]
CMD ["mcp", "--profile", "container-notes", "--notes"]
