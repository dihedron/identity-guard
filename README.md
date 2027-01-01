# Metadata Guard — direct TCP

A small Go loader and Linux eBPF LSM policy for **direct TCP connections** to a
single configured IPv4 address (default 169.254.169.254). Access is based on
the calling process's verified executable and the Linux user running it.
The same policy is checked again when a process uses or receives a connected
socket; it is not merely a check of the process that originally connected.

No proxy, socket redirection, HTTP parsing, userspace listener, or cgroup
attachment. Allowed clients connect to the actual destination; denied clients
receive EPERM. The Go daemon only loads the policy and keeps its BPF links
and verified executable file descriptors alive.

## Configuration

```yaml
target:
  address: "169.254.169.254"
  port: 80  # use 0 to allow all TCP ports for authorized user/executable pairs
io_uring:
  mode: compatible
executables:
  a:
    path: "/opt/metadata-clients/a"
    sha256: "<64 hex characters from sha256sum>"
  b:
    path: "/opt/metadata-clients/b"
    sha256: "<64 hex characters from sha256sum>"
  c:
    path: "/opt/metadata-clients/c"
    sha256: "<64 hex characters from sha256sum>"
users:
  root: [a, b, c]
  developer: [c]
  admin: [b, c]
```

| User | a | b | c | Unlisted executable |
|---|---|---|---|---|
| root | allow | allow | allow | deny |
| developer | deny | deny | allow | deny |
| admin | deny | allow | allow | deny |
| other users | deny | deny | deny | deny |

Access is restricted to TCP on the configured port (80 by default) at the
configured IP. Other TCP ports at that IP are denied unless port is 0.
IPv4-mapped IPv6 destinations for the same IP are also checked. Explicit
non-TCP connect/send requests to the protected address are refused, but this
is not a packet firewall. Connections to unrelated addresses are untouched.
Usernames are resolved to host UIDs on activation; both real and effective
UID must equal the authorized UID. Root has no implicit policy exception.

The old version's proxy configuration is no longer accepted. Remove the
entire proxy section from any old YAML configuration.

**No HTTP method restrictions:** authorized applications can use any bytes,
including arbitrary HTTP methods or TLS, on the permitted TCP connection.

## io_uring compatibility

The optional setting is `io_uring: {mode: compatible}`. Omitting it has the
same effect.

| Mode | Additional io_uring behavior |
|---|---|
| compatible (default) | Does not load or attach the optional io_uring LSM programs. The five existing socket/file checks remain active. |
| audit | Observes new SQPOLL ring requests and explicit credential-personality override requests without adding denials. |
| strict | Refuses those two types of request with EPERM, host-wide. Ordinary rings and ordinary async submissions are not additionally restricted. |

Audit and strict load `lsm/uring_sqpoll` and `lsm/uring_override_creds`.
The first is consulted when creating new SQPOLL rings; the second when using
an explicit registered credential personality. Strict may therefore allow
personality registration but refuse its use, even when the requested identity
equals the current identity. The hooks apply to all processes and I/O types,
not just network operations or the protected IP. Applications relying on these
features may need to disable them or use compatible/audit mode.

Audit and strict report a bounded sample of events (up to 10 detailed logs per
5 seconds), with PID/TID, comm, host UID/EUID, requested UID/EUID for a
credential override, and action. The 64 KiB ring buffer can drop events;
summaries include cumulative request and dropped-event counts, plus the number
of log samples suppressed during the reporting interval.
These are diagnostic observations, not proof of the submitting executable.
They do not change the authorization decision. Requests denied by an earlier
LSM are not counted. Compatible mode has no additional io_uring telemetry.
Mode selection is frozen before attaching; changing it requires restart.
Audit/strict startup fails if the required hooks cannot be loaded and attached;
there is no silent fallback to compatible.

Strict is not a complete io_uring isolation policy. Existing SQPOLL rings,
queued requests, shared rings, worker/submitter identity differences and
specialized paths need separate consideration. It does not revoke existing
rings or cancel operations. Normal io_uring operations are intended to remain
usable subject to the existing socket/file checks; verify actual hook coverage
and authorization on the deployment kernel. No global io_uring sysctl is
changed by this daemon.

## Proposed multi-destination TCP/UDP model

See [docs/MULTI_DESTINATION.md](docs/MULTI_DESTINATION.md) and
[docs/multi-destination.proposed.yaml](docs/multi-destination.proposed.yaml)
for the proposed per-user, per-executable rules for multiple addresses and
separate TCP/UDP destination ports. This is a design for the next extension,
not a configuration accepted by this version.

## How it works

The loader:

1. Opens the root-owned YAML and resolves all users.
2. Opens each configured executable without following symlinks, requires
   fs-verity and checks the ordinary SHA-256 of that same open file.
3. Populates an eBPF hash map with (kernel device, inode, host UID) keys and
   an array map with the target address and port; freezes both maps.
4. Attaches BPF LSM programs; holds their links and the executable fds.
5. Sleeps until SIGINT or SIGTERM, then detaches.

The five hooks share the same destination/peer and identity check:

| LSM hook | Check |
|---|---|
| socket_connect | Requested connection destination |
| socket_sendmsg | Actual connected peer plus any explicit destination, including TCP Fast Open |
| socket_recvmsg | Actual connected peer, not the output address buffer |
| file_receive | Receiver's authorization before the kernel installs a connected socket descriptor (e.g. SCM_RIGHTS) |
| file_permission | Current caller's read/write permission on socket files, including VFS I/O paths that invoke this hook |

For an established protected socket, the peer is read from the kernel
sock_common destination address/port, including IPv4-mapped IPv6. Checking
the actual peer on send prevents an unrelated explicit address from hiding
the connected destination. The current executable and current host real and
effective UIDs are checked on each protected operation, not the original
socket creator's identity. No SO_PEERCRED or TCP payload parsing is used.

An approved process can hand off a socket to another approved process under
the same policy. An unapproved recipient of an already-connected socket is
denied at the file-receive hook. For SCM_RIGHTS the kernel may deliver the
Unix-domain message payload while truncating the ancillary descriptor list,
rather than returning EPERM from recvmsg. If a socket is inherited across
fork/exec, the descriptor itself may survive but protected reads and writes
are denied. Unconnected sockets can be transferred; their subsequent connect
and data operations are checked. Sockets connected before activation are
also checked when using the covered I/O paths.

The BPF programs return 0 for an allowed operation or -EPERM for a denied
operation, preserving an earlier LSM denial. The actual destination is never
rewritten. The running task's mm->exe_file identifies its executable inode.
The kernel does not hash files on each operation; the loader hashes once at
startup and fs-verity prevents later content modification. The file_permission
hook exits early for unrelated files and only interprets real sockfs socket
files; it nevertheless adds some per-I/O overhead across the host.

## Requirements

- Linux 6.1+ recommended; test on the target kernel.
- CONFIG_BPF_SYSCALL, CONFIG_DEBUG_INFO_BTF, CONFIG_BPF_LSM, CONFIG_SECURITY,
  BPF LSM active, securityfs mounted, root in the host initial user namespace
  with BPF/LSM attachment privileges.
- Go 1.23+, clang with BPF backend, bpftool, libbpf development headers,
  make and fsverity. The default BPF build is little-endian x86-64 or arm64.
- Executables on a filesystem supporting fs-verity, e.g. configured
  ext4, f2fs, or btrfs. No insecure hash-only fallback.
- Local accounts in /etc/passwd: the static Go build uses local user lookup.

No cgroup v2 mount is needed for this version.

Check the environment:

```bash
uname -r
test -r /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm  # must include bpf
```

If BPF LSM is unavailable, consult your distro's boot configuration; preserve
existing LSMs when adding bpf to the lsm= list. Reboot and check again.

On Debian/Ubuntu, example build dependencies (package names may vary):

```bash
sudo apt install clang llvm bpftool libbpf-dev make fsverity
# Install Go >= 1.23 using your distro or the official Go distribution.
make test
make vet
make
make test-bpf
sudo make install
```

The Makefile builds the C eBPF object using the running kernel's BTF and
compiles the static Go loader using github.com/cilium/ebpf.

## Install verified executables

Provide separately built trusted ELF clients, preferably minimal static
executables. Keep their containing directories and files root-owned and
not writable by group/others. Scripts, setuid/setgid files and symlinks are
intentionally rejected.

```bash
sudo install -d -o root -g root -m 0755 /opt/metadata-clients
sudo install -o root -g root -m 0755 ./a /opt/metadata-clients/a
sudo install -o root -g root -m 0755 ./b /opt/metadata-clients/b
sudo install -o root -g root -m 0755 ./c /opt/metadata-clients/c

for app in a b c; do
  sudo fsverity enable "/opt/metadata-clients/$app"
  sha256sum "/opt/metadata-clients/$app"
done

sudo install -m 0600 /etc/metadata-guard/config.example.yaml /etc/metadata-guard/config.yaml
sudoedit /etc/metadata-guard/config.yaml
sudo /usr/local/sbin/metadata-guard -check
```

Use the ordinary SHA-256 printed by sha256sum, not the fs-verity Merkle digest.
The loader requires a regular, single-linked file, and keeps its fd open so
the inode cannot be recycled. An identical copy at another inode is denied.

The configured path selects the verified inode at activation. A subsequent
rename, new hard link, or bind mount of that same inode remains equivalent;
a replacement file at the path is not automatically authorized. Keep
directories trusted and restart after trusted executable or policy updates.

## Run

```bash
sudo /usr/local/sbin/metadata-guard \
  -config /etc/metadata-guard/config.yaml \
  -bpf-object /usr/local/lib/metadata-guard/guard.bpf.o
```

Wait for the "enforcing" log. Clients connect directly with their normal
TCP or HTTP libraries. There is no request to the target made by the loader.

For systemd, review deploy/metadata-guard.service:

```bash
sudo install -m 0644 deploy/metadata-guard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now metadata-guard
sudo journalctl -u metadata-guard -f
```

Configuration checks and partial-attachment failures abort activation.
The service uses unpinned BPF links: stopping or crashing the loader removes
enforcement. Restart for config changes; there is no live reload. Use a
separate persistent policy if you require protection during downtime, boot,
or failed startup.

## Tests

```bash
make test
make vet
make test-bpf
# Only on a disposable root Linux VM with fs-verity and BPF LSM:
make
sudo -E bash tests/integration.sh
# Optional io_uring test fixture requires liburing-dev, gcc and pkg-config:
sudo -E bash tests/io-uring.sh
```

Unit tests validate the YAML, UID matrix, SHA-256 mismatch, binary map layouts,
and compilation object's ELF/maps/programs. The integration script creates
fs-verity ELF fixtures, starts three loopback TCP listeners, tests the UID and
executable matrix, verifies exact EPERM errors and direct peer addresses,
checks an unlisted copy, explicit TCP Fast Open and IPv4-mapped IPv6,
checks other TCP ports, and tests the all-ports option. Echo listeners
exercise read/write, sendmsg/recvmsg, sendfile and splice both normally and
after fd inheritance/exec. It tests allowed and forbidden SCM_RIGHTS handoffs,
changed UID with the same executable, root with an unlisted executable,
unrelated destinations, and IPv4-mapped sockets when available. It never uses
the real metadata endpoint. The io_uring fixture separately checks baseline
ring functionality, normal and forced-async/fixed-file TCP I/O, inherited
sockets, optional SQPOLL support and credential-personality behavior in all
three modes. Run it on a disposable VM with the optional BPF LSM hooks.

## Security scope

- This is a connection- and I/O-time policy for the **covered kernel LSM
  hooks**, not a comprehensive data-flow or revocation mechanism. It does not
  forcibly close established sockets, cancel in-flight operations, or prevent
  an unauthorized holder from closing/shutting down an inherited descriptor.
  Ordinary reads/writes and explicit message operations are checked, and
  the file_permission hook adds coverage of VFS read/write paths such as
  sendfile/splice when they invoke it. Validate behavior on your actual
  kernel, including specialized I/O paths (e.g. io_uring, sockmap or in-kernel
  networking); comprehensive mediation of every such path is not established.
  Quiesce clients before activation.
- The allowlist identifies a file inode and host UID, not all code executing
  inside an application. Use dedicated trusted ELF clients, protect their
  dependencies and prevent code injection, ptrace, and confused-deputy/relay
  behavior. Do not approve general shells/interpreters unless intended.
- Not a general firewall: alternate IPs, other relays, network forwarding,
  packet/raw sockets, NAT destinations changed after the hook, and
  delegation/relay paths not invoking the covered LSM hooks are outside
  the protection guarantee. Use complementary
  network controls and restrict CAP_NET_RAW/CAP_NET_ADMIN/CAP_BPF and other
  administrative privileges.
- Root with administrative capabilities can intentionally disable/modify the
  filter and trusted files or network; the policy checks ordinary root socket
  calls, not a hostile root administrator.
- A port allowlist does not restrict HTTP method or content; GET, POST, PUT
  and other traffic are allowed over a permitted connection, subject only
  to the remote service.
- The BPF links are not pinned to bpffs; an outage releases enforcement.

## References

- Linux BPF LSM: https://docs.kernel.org/bpf/prog_lsm.html
- Linux socket implementation and sockfs: https://github.com/torvalds/linux/blob/master/net/socket.c
- Linux descriptor receive enforcement: https://github.com/torvalds/linux/blob/master/fs/file.c
- Linux fs-verity: https://docs.kernel.org/filesystems/fsverity.html
- Cilium ebpf Go link API: https://pkg.go.dev/github.com/cilium/ebpf/link
