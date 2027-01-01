# Add custom targets below...

#
# compile is the default target; it builds the
# application for the default platform (linux/amd64)
#
.DEFAULT_GOAL := compile

# GOLANGCI_LINT_VERSION is the golangci-lint the lint target expects: the one
# CI runs
GOLANGCI_LINT_VERSION := 2.14

.PHONY: lint
lint: ## check that the code is clean (gofmt, go vet, golangci-lint); every build runs it first
	@echo "Checking the code..."
	@unformatted="$$(gofmt -l .)"; \
		if [ -n "$$unformatted" ]; then echo "not formatted with gofmt (run gofmt -w):" >&2; echo "$$unformatted" >&2; exit 1; fi
	@go vet ./...
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION).0" >&2; exit 1; }
	@golangci-lint version 2>/dev/null | grep -q "version $(GOLANGCI_LINT_VERSION)\." || echo "warning: golangci-lint is not v$(GOLANGCI_LINT_VERSION), which CI runs: its findings may differ" >&2
	@golangci-lint run ./...

# BPF_CLANG is the compiler of the policy. The same one gives the same bytes, and
# CI compares them with what is in Git: change it together with the object.
BPF_CLANG := silkeh/clang:20@sha256:10854c9a1b4b8fa550b7c2261d298d9d078f5b89aebd50e7576d8599419cbbfd
BPF_OBJECTS := internal/guard/guard.bpf.o internal/guard/programs.bpf.o

.PHONY: bpf
bpf: ## compile the policy in a container into internal/guard, where the program embeds it
	@$(CONTAINER) run --rm --user "$$(id -u):$$(id -g)" --network none -v "$(CURDIR)":/repo -w /repo $(BPF_CLANG) sh -ec '\
		for object in $(BPF_OBJECTS); do \
			clang -O2 -g -target bpfel -mcpu=v3 -ffile-prefix-map=/repo=. -isystem bpf/libbpf -Wall -Werror -c "bpf/$$(basename "$$object" .o).c" -o "$$object"; \
			llvm-strip -g "$$object"; \
		done'

.PHONY: check-bpf
check-bpf: bpf ## fail if the policy in Git is not what its source gives
	@git diff --exit-code --stat -- $(BPF_OBJECTS) || { echo "$(BPF_OBJECTS): not what bpf/ gives: run make bpf and commit it" >&2; exit 1; }

.PHONY: lab
lab: snapshot ## run the policy for real on virtual machines made for it and deleted afterwards (test/lab, needs LXD)
	@test/lab/lab.sh

.PHONY: lab-arm64
lab-arm64: ## run two suites of the lab on an emulated arm64 machine (needs Docker, slow)
	@test/lab/arm64.sh

.PHONY: compile
compile: lint go-dev ## build for the default linux/amd64 platform

.PHONY: test
test: ## run the tests with coverage and the race detector, as CI does (coverage.txt)
	@go test -race -count=1 ./... -coverpkg=./... -coverprofile=coverage.txt
	@go tool cover -func=coverage.txt | tail -1

.PHONY: snapshot
snapshot: lint go-snapshot ## build the archives and packages for Linux into dist/ (checksums signed if GPG_FINGERPRINT is set)

.PHONY: release
release: lint check-bpf ## build a release version (requires a valid tag and the signing key) and publish it
	@test -n "$(GPG_FINGERPRINT)" || { echo "a release must be signed: set GPG_FINGERPRINT" >&2; exit 1; }
	@DOCS_VERSION="$$(git describe --tags --exact-match)" docs/build.sh
	@$(MAKE) --no-print-directory go-release

.PHONY: docs
docs: ## build the identity-guard Manual as a PDF into build/docs
	@docs/build.sh

.PHONY: clean
clean: ## clean the binary directory
	@rm -rf dist build coverage.txt

# FUZZTIME is how long make fuzz runs each fuzz target
FUZZTIME ?= 30s

.PHONY: fuzz
fuzz: ## run every fuzz target for FUZZTIME each (default 30s); go test runs their seeds anyway
	@for pkg in $$(go list ./...); do \
		for target in $$(go test -list '^Fuzz' "$$pkg" | grep '^Fuzz'); do \
			echo "$$pkg $$target"; \
			go test "$$pkg" -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 10x || exit 1; \
		done; \
	done

# CONTAINER runs the secret scanners; podman works as well
CONTAINER ?= docker

# the scanners run at their latest release; CI pins its versions
# (.github/workflows/ci.yml), and "make scanners" shows when they fall behind:
# versions that differ disagree on findings
GITLEAKS_IMAGE := zricethezav/gitleaks:latest
TRUFFLEHOG_IMAGE := ghcr.io/trufflesecurity/trufflehog:latest

.PHONY: scanners
scanners: ## pull the latest secret scanners and compare their versions with CI's pins (run before every commit)
	@$(CONTAINER) pull -q $(GITLEAKS_IMAGE) >/dev/null
	@$(CONTAINER) pull -q $(TRUFFLEHOG_IMAGE) >/dev/null
	@echo "gitleaks:   latest $$($(CONTAINER) run --rm $(GITLEAKS_IMAGE) version | tr -d v), CI $$(sed -n 's/.*GITLEAKS_VERSION: *//p' .github/workflows/ci.yml)"
	@echo "TruffleHog: latest $$($(CONTAINER) run --rm $(TRUFFLEHOG_IMAGE) --version 2>&1 | awk '{print $$2}'), CI $$(sed -n 's/.*trufflehog@.*# *v//p' .github/workflows/ci.yml)"

.PHONY: secrets
secrets: scanners ## scan the history and the working tree for secrets with gitleaks and TruffleHog, as CI does (run before every commit)
	@echo "gitleaks: history..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(GITLEAKS_IMAGE) git /repo --config /repo/.gitleaks.toml --no-banner --redact
	@echo "gitleaks: working tree..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(GITLEAKS_IMAGE) dir /repo --config /repo/.gitleaks.toml --no-banner --redact
	@echo "TruffleHog: history..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(TRUFFLEHOG_IMAGE) git file:///repo --exclude-paths=/repo/.trufflehog-history-exclude --results=verified,unknown --fail --no-update
	@echo "TruffleHog: working tree..."
	@$(CONTAINER) run --rm -v "$(CURDIR)":/repo:ro $(TRUFFLEHOG_IMAGE) filesystem /repo --exclude-paths=/repo/.trufflehog-exclude --results=verified,unknown --fail --no-update

# govulncheck runs through "go run" so that it is always built with the
# current toolchain (a binary built with an older Go cannot read newer sources);
# "-scan module" flags every vulnerable module in go.mod, called or not, as
# CI's dependency review does (-C: module scans fail in a directory without
# Go files, such as the root)
.PHONY: vuln
vuln: ## check go.mod and the code for known vulnerabilities with govulncheck (run before every commit)
	@scripts/govulncheck.sh

