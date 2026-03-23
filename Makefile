BINARY     := ausguck
MODULE     := github.com/swaruhiu/ausguck
CMD_DIR    := ./cmd/ausguck
SHIM_DIR   := ./cmd/shim
BUILD_DIR  := ./build
INSTALL_DIR := $(HOME)/.ausguck/shims

VERSION    := 0.1.0
LDFLAGS    := -ldflags "-X main.version=$(VERSION)"

.PHONY: all build install test clean fmt vet shims

all: build

## build: compile the ausguck binary into ./build/
build:
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD_DIR)
	@echo "Built: $(BUILD_DIR)/$(BINARY)"

## install: build and copy ausguck to ~/.ausguck/shims/, then compile shims
install: build
	@mkdir -p $(INSTALL_DIR)
	cp $(BUILD_DIR)/$(BINARY) $(INSTALL_DIR)/$(BINARY)
	@echo "Installed ausguck to $(INSTALL_DIR)/$(BINARY)"
	$(INSTALL_DIR)/$(BINARY) install

## shims: compile all shim binaries (requires ausguck to be installed)
shims:
	@for tool in curl wget git npm pnpm yarn pip pip3 poetry brew apt apt-get; do \
		echo "  compiling shim: $$tool"; \
		go build -ldflags "-X main.ToolName=$$tool" -o $(INSTALL_DIR)/$$tool $(SHIM_DIR); \
	done
	@echo "Shims compiled to $(INSTALL_DIR)"

## test: run all tests
test:
	go test ./...

## fmt: format all Go source files
fmt:
	gofmt -w .

## vet: run go vet
vet:
	go vet ./...

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## help: show this help
help:
	@grep -E '^## ' Makefile | sed 's/## /  /'
