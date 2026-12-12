# syntax=docker/dockerfile:1

# saltlick builds to a single static binary. The SQLite driver is
# modernc.org/sqlite, which is pure Go, so CGO_ENABLED=0 holds and the runtime
# image needs no libc, no shell and no package manager.
# Both base images are pinned by digest; the tag is kept for the reader.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
# The release workflow passes the tag and commit; /v1/version reports them.
ARG RELEASE=dev
ARG REVISION=
RUN CGO_ENABLED=0 GOFLAGS=-trimpath go build \
      -ldflags="-s -w -X github.com/usareur-af/saltlick/internal/httpapi.Release=${RELEASE} -X github.com/usareur-af/saltlick/internal/httpapi.Revision=${REVISION}" \
      -o /out/saltlick ./cmd/saltlick

# The data directory is created here so the runtime image, which has no shell,
# does not have to.
RUN mkdir -p /out/data && chown -R 65532:65532 /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/saltlick /saltlick
COPY --from=build --chown=65532:65532 /out/data /data

# One SQLite file. Mount a volume here and the directory survives the container.
VOLUME ["/data"]
ENV SALTLICK_DB=/data/saltlick.db \
    SALTLICK_ADDR=:8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/saltlick"]
CMD ["serve"]
