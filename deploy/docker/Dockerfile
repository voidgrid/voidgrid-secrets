# syntax=docker/dockerfile:1

# Builds two images around one compiled voidgrid-secrets binary:
#
#   --target hardened   Docker Hardened Images' static base: no shell, no
#                       tools. The suggested one. Pulling the base needs
#                       `docker login dhi.io` (a free Docker account).
#   --target alpine     Alpine, with a shell, for troubleshooting.
#
# Both hold the same binary, user, paths and healthcheck, so one can be
# swapped for the other on the same data. The database is a single SQLite
# file (/data/voidgrid.db) opened by the app itself, so the app is the only
# process.

# The test toolchain, shared by the image build below and by
# scripts/test.sh (`make test`, which builds just this stage and runs the
# tests in it), so the two can't drift apart. gcc/musl-dev are needed only
# for `-race` (cgo); the SQLite driver is pure Go.
FROM golang:1.27-alpine AS testenv
RUN apk add --no-cache gcc musl-dev

# Tests gate the image: a failing `go vet`/`go test` here fails the whole
# build, before `go build` ever runs. The shipped binary still builds with
# CGO_ENABLED=0, so the cgo toolchain doesn't affect its portability.
FROM testenv AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go vet ./...
RUN go test -race ./...
# VERSION is stamped into the binary (internal/version); the release
# workflow passes the git tag.
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X github.com/voidgrid/voidgrid-secrets/internal/version.Version=${VERSION}" \
    -o /out/voidgrid-secrets ./cmd/voidgrid-secrets

# Directories the images start with. /data, /run/secrets and /export belong
# to UID 1000 so fresh named volumes mounted there inherit that ownership.
# Made here because the hardened base has no shell to run mkdir in.
RUN mkdir -p /rootfs/data /rootfs/secrets /rootfs/export /rootfs/tmp && \
    chmod 1777 /rootfs/tmp

FROM alpine:3.25 AS alpine
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates && \
    addgroup -g 1000 voidgrid && \
    adduser -D -H -u 1000 -G voidgrid voidgrid
COPY --from=builder /out/voidgrid-secrets /usr/local/bin/voidgrid-secrets
COPY --from=builder --chown=1000:1000 /rootfs/data /data
COPY --from=builder --chown=1000:1000 /rootfs/secrets /run/secrets
COPY --from=builder --chown=1000:1000 /rootfs/export /export
USER 1000:1000
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    VOIDGRID_LISTEN_ADDR=0.0.0.0:8780 \
    VOIDGRID_ROOT_KEY_PATH=/run/secrets/voidgrid-root-key \
    VOIDGRID_DB_PATH=/data/voidgrid.db
VOLUME ["/data"]
EXPOSE 8780
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/voidgrid-secrets", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/voidgrid-secrets"]

# Keep everything from USER down the same as in the alpine stage above.
FROM dhi.io/static:20250419-debian13@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c AS hardened
COPY --from=builder /out/voidgrid-secrets /usr/local/bin/voidgrid-secrets
COPY --from=builder /rootfs/tmp /tmp
COPY --from=builder --chown=1000:1000 /rootfs/data /data
COPY --from=builder --chown=1000:1000 /rootfs/secrets /run/secrets
COPY --from=builder --chown=1000:1000 /rootfs/export /export
USER 1000:1000
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    VOIDGRID_LISTEN_ADDR=0.0.0.0:8780 \
    VOIDGRID_ROOT_KEY_PATH=/run/secrets/voidgrid-root-key \
    VOIDGRID_DB_PATH=/data/voidgrid.db
VOLUME ["/data"]
EXPOSE 8780
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/voidgrid-secrets", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/voidgrid-secrets"]
