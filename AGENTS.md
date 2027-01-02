# AGENTS.md - Project Guidelines (identity-guard)

## Build, Test, and Lint Commands
* **Run Tests:** `go test -v ./...` (with coverage, as CI: `make test`)
* **Run Specific Test:** `go test -v ./internal/config -run TestInvalidConfig`
* **The policy in the kernel:** `make bpf` compiles `bpf/guard.bpf.c`, and `bpf/programs.bpf.c` that lists what the kernel has, in a container with a pinned clang, into `internal/guard/*.bpf.o`, which the program embeds. Commit both together: CI compiles it again and compares the bytes (`make check-bpf`)
* **Lab:** `make lab` runs the policy for real, on a virtual machine that it makes and deletes (`test/lab`, needs LXD). Run it after any change in `bpf/`, `internal/guard` or `internal/identity`. **Never run `service start` or the scripts of `test/lab` on a machine that somebody uses:** they change what the kernel allows
* **Manual:** `make docs` builds the PDF into `build/docs`
* **Lint:**** `make lint` (gofmt, go vet, golangci-lint with gosec); every build runs it first
* **Build Binary:** `make` (goreleaser, single target, into `dist/`)
* **Release:** `make release-[major|minor|patch]` depending on whether we are increasing the major, minor or revision level in semantic versioning (e.g. v1.2.3); the tag push runs the Release workflow
* **Before committing:** `make secrets` (gitleaks and TruffleHog, history and working tree) and `make vuln` (govulncheck)
* **Other arguments:** run `make help` to get a list of available command line switches.

## Spec-Driven Development (SDD) Workflow
1. **Never code blind:** All new features or non-trivial bug fixes must have an approved specification file in the `.specs/` directory before writing implementation code. Start from [identity-guard.md](.specs/identity-guard.md); what may come next is in [roadmap.md](.specs/roadmap.md).
2. **Plan first:** Always use Claude's `/plan` mode to review requirements against the codebase before editing files.
3. **Threat Model:** Whenever developing a complex solution, check that there is a Threat Model in the spec, ask for one otherwise, and take it into account when designing the solution itself and writing the code.
4. **Test-Driven Implementation:** Write unit or integration tests matching the acceptance criteria in the spec *before* writing the implementation code.
5. **Compliance Audit:** Before finishing a task, verify that the implementation matches the API contracts, data models, and edge cases defined in the active spec.
6. **No Secrets in Commits:** Before committing anything, check with all available local tools (e.g. gitleaks, trufflehog; `make secrets`) that no secrets are in the sources being committed. 
7. **No vulnerable dependencies in Commits:** Before committing, run govulncheck (`make vuln`) and check that there are no vulnerable dependencies in `go.mod`.
8. **No unneeded backward compatibility:** Backward compatibility is not necessary (and should be avoided if it complicates code, introduces warts or hinders comprehension of the design and the code) until a product's major version (e.g. v1.0.0) is released, and even then it may be worth evaluating costs and benefits of keeping the product backward-compatible versus bumping the product's major version. Always ask for the user's choice unless the decision is trivial.
9. **Fuzzy Testing and Benchmarking:** Propose fuzzy testing and benchmarking when reasonable; parsers (here: the configuration) always get a fuzz target. `make fuzz` runs them all.
10. **Lab Testing:** Whenever applicable, propose to set up a lab environment to cover complex integration scenarios; don't shy away from proposing more coverage scenarios, including lengthy stress tests and chaos monkey to check for correctness under random conditions (e.g. race conditions, malfunctions), whenever reasonable. For this project the lab is virtual machines (`make lab`), as each kernel decides for itself whether it accepts the policy.
11. **Up-to-date Documentation:** Always keep documentation up to date and aligned with the code and the product behaviour.
12. **Publish Documentation:** The README says what the program is and how to begin. The identity-guard Manual (`docs/manual.adoc`) has the parts setup, operation, and architecture and design: it is AsciiDoc set as a PDF by aldvs in the `oreilly` theme, without a logo (`make docs`), and attached to every release.
13. **Sane Commits:** before every commit, run `go test ./...` (and `make lint`), unless the commit changes no code and no test input (documentation only). Check that everything is still sane.
14. **Overnight Runs:** Any run that takes hours (soak and chaos runs, full lab rebuilds, release-run campaigns) is written up as a plan and run in an overnight, unattended session, never started in the middle of a working day: propose it, say how long it takes, and report the outcome in the morning.
15. **Hourly Checks:** Any soak, campaign or other lengthy test (more than about an hour) is checked every hour while it runs (a scheduled check, not an occasional glance): is it still running, are failures or errors growing, is the lab healthy (hosts reachable, disk). On a real product failure, evaluate whether to stop, fix and restart on the fixed code; failures of the lab or tooling are fixed in the lab. Report each check in a line.
16. **Coverage:** The target is 80% statement coverage. Reach it progressively: every piece of code a change touches or adds ends at 80% or more (Codecov enforces it on the patch); the rest is backlog, and the project figure only rises.
17. **Commit and PR names:** New commits and PR/MR titles use Conventional Commits.
18. **README on release:** Before tagging a release (`make release-*`), update README.md's Status section in the tagged tree: the version, a "New in X.Y.Z" list (with "Before upgrading" when a command or the configuration changed) and the known limits.
19. **Up-to-date dependencies:** Keep dependencies at their newest versions, and `main` at or ahead of Dependabot's PRs (merge or close them). A two-week cooldown after an upstream release is fine, but a release that fixes a security issue goes in at once. Update with `go get -u ./...` and `go mod tidy`, run govulncheck, and read the release notes for security fixes.
20. **Few dependencies:** the program runs as root. It has `github.com/cilium/ebpf`, `go.yaml.in/yaml/v3`, `github.com/jessevdk/go-flags` and `golang.org/x/sys` only. A new one needs the user's approval.

## Coding Style & Architecture Standards
* **Language/Framework:** Go (Golang), standard library first; propose additional libraries where applicable. No cgo: the release binaries are static.
* **Error Handling:** Never swallow errors. Wrap errors using `fmt.Errorf("context: %w", err)` and never panic on data the caller supplies (the configuration, an ELF file, an event of the kernel): return an error. Log errors where they occur using `log/slog`; a library takes its logger from the caller and keeps no global.
* **Comments:** Every function that is not trivial has a doc comment, private ones too: what it is for, what it refuses, and why it is done this way when another way looks simpler. It does not retell the code.
* **C for the kernel:** `bpf/guard.bpf.c` stays one file, short enough to be read in one sitting. What it cannot read, it refuses. A layout that changes there changes in `internal/guard` in the same commit.
* **Logging:** `log/slog` as text on the standard error, for the journal. Names and numbers of processes may be there, and never what goes over a connection.
* **Static text:** Scripts, configurations and units live in their own human-readable file.

## Project Structure Overview
* `bpf/` - The policy in the kernel, in C. `kernel.h` has the few types of the kernel that it uses, and `libbpf/` headers of others, unchanged.
* `cmd/identity-guard` - The binary.
* `internal/command` - The command line, with `go-flags`: `config check`, `service start`, `version`.
* `internal/config` - Reads the configuration strictly.
* `internal/identity` - Opens the files that the policy trusts, and verifies the programs.
* `internal/guard` - Loads the policy, fills its maps, attaches it, and reports the events of io_uring.
* `pkg/metadata` - The build metadata injected at link time.
* `docs` - The manual.
* `assets/logo` - The logo. `draw.py` draws all its files, and `docs/images/logo.png` for the manual: change it there, and not the files.
* `test/lab` - The lab: `lab.sh` makes the machines, `inside.sh` runs on them, `system.sh` has what differs between the systems, `arm64.sh` emulates a machine, and `policies.sh` (who reaches what, over TCP and UDP), `names.sh` (a DNS server at a protected address), `io-uring.sh`, `visibility.sh`, `persistence.sh`, `writes.sh` (nobody writes to an allowed program), `updates.sh` (a package updates an allowed program, with the packages of `probe-package.sh`) and `package.sh` are the suites. `openstack/` has the acceptance in a cloud: guests of a DevStack, with SPIRE (its `README.md`).
* `.specs/` - Specifications.
* `packaging/` - The unit, the example of the configuration, the script that makes the signing key, and its public half.
* `*.mk` - The build: `go.mk`, `help.mk` and `release.mk` are identical in sidera, raphael, veho and ligo (keep them in sync with those copies); `Makefile` and `custom.mk` hold this project's settings and targets. Run `make help`.

## Project Notes
* **Refuse when in doubt:** a start that cannot verify everything fails, and there is no weaker way to fall back to. The same holds in the kernel.
* **Nothing is weakened in silence:** a change that lets more through needs the specification changed and approved first.
* **Linux only:** x86-64 and arm64, little-endian.
* **License:** AGPL-3.0-only for the program. What we write in `bpf/` is `GPL-2.0-only OR AGPL-3.0-only`: the kernel asks for the first, and the program that embeds it for the second. Do not copy code there that is under the GPL 2 alone.
* **Reports never decide:** whatever fails on the way to the log, the answer of the policy stays the same.
* **No real metadata service in tests:** the listeners are on the loopback.

## Command line
The command line is built with `github.com/jessevdk/go-flags`, as `identity-guard <object> <verb>`: `config check` and `service start`. The exception is `version`, which prints a one-liner, `-v` the build in detail, and with `-u` asks GitHub for the latest release and says when it is newer.
