# Arpent — build et cross-compilation (CGO désactivé : binaires statiques).

BINARY   := arpent
PKG      := ./cmd/arpent
DIST     := dist
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
GOFLAGS  := -trimpath
PLATFORMS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/arm64
# Fenêtre native Wails (WebView2) : Windows uniquement, sans CGO ; Wails exige
# ces tags, sans eux l'exe retombe sur le navigateur (internal/desktop).
WINTAGS  := desktop,production

export CGO_ENABLED := 0

.PHONY: all build test vet fmt fmt-check build-all windows clean $(PLATFORMS)

all: fmt-check vet test build-all

## build : binaire pour la machine courante dans dist/
build:
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY) $(PKG)

test:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet -tags $(WINTAGS) ./...
	GOOS=windows GOARCH=arm64 go vet -tags $(WINTAGS) ./...

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Fichiers non formatés :"; echo "$$out"; exit 1; fi

## windows : exe Windows amd64 et arm64 (sur arm64, mode avancé Npcap indisponible)
windows: windows/amd64 windows/arm64

build-all: $(PLATFORMS)

$(PLATFORMS):
	$(eval OS := $(word 1,$(subst /, ,$@)))
	$(eval ARCH := $(word 2,$(subst /, ,$@)))
	GOOS=$(OS) GOARCH=$(ARCH) go build $(GOFLAGS) $(if $(filter windows,$(OS)),-tags $(WINTAGS),) -ldflags "$(LDFLAGS)" \
		-o $(DIST)/$(BINARY)-$(OS)-$(ARCH)$(if $(filter windows,$(OS)),.exe,) $(PKG)

clean:
	rm -rf $(DIST)
