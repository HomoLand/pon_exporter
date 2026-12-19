IMAGE ?= ghcr.io/homoland/pon_exporter:dev
PLATFORMS ?= linux/amd64,linux/arm64
LDFLAGS := -s -w

.PHONY: fmt vet test build build-all docker-buildx

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test -race -count=1 -v ./...

build:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="$(LDFLAGS)" -o dist/pon-exporter .

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -ldflags="$(LDFLAGS)" -o dist/pon-exporter-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -ldflags="$(LDFLAGS)" -o dist/pon-exporter-linux-arm64 .

docker-buildx:
	docker buildx build --platform $(PLATFORMS) -t $(IMAGE) .
