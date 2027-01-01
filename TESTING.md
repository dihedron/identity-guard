# Validation: direct TCP, socket reauthorization and io_uring modes

| Check | Result |
|---|---|
| Go 1.24.12: go test -count=1 -v ./... | PASS |
| Go: go vet ./... | PASS |
| CGO_ENABLED=0 Go loader build | PASS |
| clang 19.1.7: eBPF C compilation (bpfel, x86, -Wall -Werror) | PASS |
| Go Cilium ELF/map/program ABI test using compiled BPF object | PASS |
| Mode configuration, optional program/map selection and event layout tests | PASS |
| bash -n tests/integration.sh and tests/io-uring.sh | PASS |
| liburing C fixture compilation with -Wall -Wextra -Werror | PASS |
| Normal io_uring fixture baseline without BPF | BLOCKED: ring setup returns EPERM in workspace |
| Prior unprivileged loopback positive I/O test harness, without BPF | PASS (previous version) |
| Live kernel verifier, BPF program attachment, actual fs-verity, TCP enforcement and denied descriptor receipt/I/O | NOT RUN |
| Live io_uring mode and socket authorization integration suite | NOT RUN |

The eBPF object was compile-checked against a reference x86-64 BTF header
generated using bpftool 7.5.0 from Ubuntu 5.8.0-63-generic BTF, obtained from
the public aquasecurity/btfhub-archive. This is a compilation/ELF parsing
check only: the reference kernel version is not a stated supported deployment
target. Generate vmlinux.h on your intended Linux 6.1+ host with the project's
Makefile.

The seven-hook BPF object and map ABI passed the ELF test; compatible mode
prunes the two optional programs and their three maps before loading.
The previous positive harness run proves only that the operations worked
without BPF; negative enforcement assertions need the live VM test.

The workspace does not expose kernel BTF or BPF capability privileges, and
normal io_uring ring creation failed with EPERM even without the guard.
Successful compile and unit tests consequently do not establish kernel
verifier acceptance, io_uring compatibility or operational enforcement.
Run both provided integration scripts on a disposable, supported Linux VM
before deployment, installing liburing-dev, gcc and pkg-config for the
io_uring fixture. No real cloud instance metadata service was contacted.

The multi-destination TCP/UDP schema in docs is proposed only. It has not
been implemented or enforcement-tested.
