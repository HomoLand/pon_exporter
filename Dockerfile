# syntax=docker/dockerfile:1
# Build context must include go.mod, go.sum, and main.go (go 1.26.0, golang.org/x/crypto v0.62.0, golang.org/x/sys v0.51.0).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/pon-exporter .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/HomoLand/pon_exporter" \
      org.opencontainers.image.description="Unified Prometheus exporter for PON ONT/ONU devices (8311 SFP+, Huawei WAP, ZTE BusyBox)" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/pon-exporter /pon-exporter
USER 65532:65532
EXPOSE 9810
ENTRYPOINT ["/pon-exporter"]
