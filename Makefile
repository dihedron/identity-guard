GO ?= go
CLANG ?= clang
BPFTOOL ?= bpftool
DESTDIR ?=
PREFIX ?= /usr/local
ARCH ?= $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
BPF_TARGET ?= bpfel

.PHONY: all test test-bpf vet clean install
all: build/metadata-guard build/guard.bpf.o

build:
	mkdir -p build

build/vmlinux.h: | build
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

build/guard.bpf.o: bpf/guard.bpf.c build/vmlinux.h
	$(CLANG) -O2 -g -target $(BPF_TARGET) -D__TARGET_ARCH_$(ARCH) -isystem build -Wall -Werror -c $< -o $@

build/metadata-guard: $(shell find cmd internal -name '*.go') go.mod | build
	CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -o $@ ./cmd/metadata-guard

test:
	$(GO) test ./...

test-bpf: build/guard.bpf.o
	MG_BPF_OBJECT="$(CURDIR)/build/guard.bpf.o" $(GO) test ./...

vet:
	$(GO) vet ./...

# Run as root; does not replace existing config.
install: all
	install -d -m 0755 $(DESTDIR)$(PREFIX)/sbin $(DESTDIR)$(PREFIX)/lib/metadata-guard $(DESTDIR)/etc/metadata-guard
	install -m 0755 build/metadata-guard $(DESTDIR)$(PREFIX)/sbin/metadata-guard
	install -m 0644 build/guard.bpf.o $(DESTDIR)$(PREFIX)/lib/metadata-guard/guard.bpf.o
	install -m 0644 examples/config.yaml $(DESTDIR)/etc/metadata-guard/config.example.yaml

clean:
	rm -rf build
