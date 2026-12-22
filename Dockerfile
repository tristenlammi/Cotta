# Build: a single static binary with the frontend embedded.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cotta ./cmd/cotta \
 && mkdir /out/data

# Run: no shell, no package manager, non-root.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cotta /cotta
COPY --from=build --chown=nonroot:nonroot /out/data /data
# 8443 is the port to publish: HTTPS, unless COTTA_HTTPS=off. 8080 is plain
# HTTP for a tunnel on the same Docker network and the health check; don't
# publish it. COTTA_HTTPS_DETECTED is set so that Cotta doesn't look up the
# container's own name and address for its certificate.
ENV COTTA_DATA=/data COTTA_ADDR=:8443 COTTA_PLAIN_ADDR=:8080 COTTA_HTTPS_DETECTED=
VOLUME /data
EXPOSE 8443 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/cotta", "healthcheck"]
ENTRYPOINT ["/cotta"]
