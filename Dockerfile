FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server \
    && mkdir /out/data

# The final image is the static binary and an empty data directory: no shell,
# package manager or libc to attack or to keep patched.
FROM scratch
# Owned by root and read-only, so the service user cannot alter its own code.
COPY --from=build --chown=0:0 --chmod=0555 /out/server /server
# The only writable path, private to the service user.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/data /data
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/server", "healthcheck"]
ENTRYPOINT ["/server"]
