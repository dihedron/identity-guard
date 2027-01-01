# Proposed next policy model: per-user, per-executable IP/protocol/port grants

- **Status:** Proposed. It came with the imported code and is not built
- **Related specs:** `identity-guard.md`

This is a design, not an implemented schema. The current loader still accepts
the single IPv4 TCP `target` configuration in `packaging/config.example.yaml`. The
proposed multi-destination YAML is in multi-destination.yaml. The
io_uring mode selection is already implemented, independently of this design.

## Schema and semantics

- `executables`: the existing named, fs-verity-verified path and SHA-256
  definitions. Paths select immutable executable inodes at activation.
- `destinations`: named endpoint groups. Each group has one or more exact IP
  addresses and separate `tcp` and/or `udp` destination port lists. Each
  listed address gets each listed port for that protocol. Separate groups
  permit different ports for different addresses, or different transports
  on the same address.
- `users`: map each username to a map of executable aliases to lists of
  destination group aliases. Grants are the union of the selected groups.
  An omitted user, executable, protocol or port is not a grant. No root
  exception. Keep real/effective host UID checks and executable verification.
- `network.outside`: `allow` by default, preserving the original scoped
  protection. The protected set is the union of every configured destination
  group's addresses, even groups that currently have no grants. Any direct
  TCP/UDP operation targeting a protected address needs a matching grant,
  regardless of its port. In `deny` mode, direct TCP/UDP to other IPs is denied
  too. Neither option implies raw/packet socket firewalling.
- Exact ports are 1–65535. Optionally use a sole value 0 for all destination
  ports of that protocol (matching the old wildcard convention); mixing 0
  with other ports is invalid. No port ranges or DNS hostnames initially.
  Protocols never imply one another: UDP/53 is distinct from TCP/53.
- Support exact IPv4 and IPv6 destinations (native IPv6 is new functionality).
  Normalize IPv4-mapped IPv6 into IPv4 so aliases cannot evade the same rule.
  Initially reject scoped IPv6 addresses unless interface/scope is explicitly
  represented in policy. For link-local IPv6, the scope must be considered.
- Fail startup on malformed addresses/protocols/ports, missing or unknown
  aliases, duplicate YAML keys, unresolved usernames, ambiguous identities,
  invalid hashes, or expansion exceeding configured map capacity. No partial
  activation or silent policy degradation.

For example, the proposed YAML gives developer's c access to both DNS servers
over UDP port 53, but refuses TCP port 53, UDP port 54, and TCP/80 to metadata.
Admin's b may use TCP/53 and TCP/443 or 8443 on their respective destinations;
admin cannot run a against any protected address. Root may run a, b and c,
but each has distinct endpoint permissions.

## Kernel policy representation

Compile the named grants in Go into frozen, deduplicated BPF maps:

- Protected IPs: (address family, canonical 16-byte address).
- Allowed tuples: (executable device, executable inode, host UID, address
  family, canonical 16-byte address, IP protocol, destination port).
- Configuration: outside behavior, with io_uring mode handled independently.

Use a separate lookup for the exact port and then the explicit port-0 wildcard.
Use defined padding and byte order shared by C and Go and validate ABI sizes.
Resolve user IDs and verify executables as in the current loader. Bound expanded
rule count before allocating/populating maps. Match the current caller rather
than the original socket creator; preserve earlier LSM errors. For unrelated
addresses the scoped mode permits traffic without needing an executable lookup.
For protected addresses a missing identity or grant is a denial.

## Direct TCP and UDP enforcement

No proxy, socket redirection, SO_PEERCRED, or application protocol parsing.

| Operation | Proposed checks |
|---|---|
| TCP connect | Requested destination IP and port with TCP protocol |
| TCP send/receive | Authorize actual connected peer; also check explicit destination for TCP Fast Open |
| UDP connect | Authorize the requested default destination; handle AF_UNSPEC disconnect separately |
| Unconnected UDP sendto/sendmsg | Check each datagram's explicit destination IP and port |
| Connected UDP send/write | Check the explicit per-datagram destination if given, otherwise the connected peer |
| Connected socket fd receipt | Reauthorize actual connected peer using recipient's executable and UID |
| File/VFS I/O | Reauthorize connected peers on covered read/write paths; design UDP hooks so an explicit destination cannot be mistaken for the default peer |

Use the existing BPF LSM socket hooks as the basis. UDP has no handshake, and
a connected UDP socket can still send to a different address using sendto.
Checking only connect or only the stored peer would not enforce UDP egress.
UDP-aware handling must ensure explicit-destination sends are checked against
that destination; if a hook cannot distinguish such operations, resolve that
hook interaction and verify against the target kernel before claiming coverage.
Unconnected UDP sockets cannot be assigned a known peer at descriptor transfer;
authorize the later send. Connected UDP receive operations can be checked
against the connected peer. Unconnected UDP receive source is not known at
socket_recvmsg authorization time and is not covered by this outbound ACL.

Cover IPv4-mapped IPv6 paths, sendmmsg, TCP Fast Open, fd inheritance/transfer,
and ordinary and async io_uring socket operations in integration tests.
Test both successful and denied IP/port/protocol/UID/executable combinations,
including UDP sends overriding a previously connected default destination.
Existing global io_uring audit/strict options remain independent of endpoint
rules. Raw/packet sockets, in-kernel relays, NAT changes after the hook,
privileged tampering and pre-existing in-flight operations require separate
controls. No guarantee of complete egress mediation across specialized I/O
paths without target-kernel verification.

## Migration

Translate old target.address and target.port into one TCP-only group, give
that group to every currently allowed user/executable pair, and use outside:
allow. Reject mixed legacy and new schema rather than choosing an implicit
precedence. This preserves current ordinary TCP behavior; keep the prior
protected-address refusal of unsupported explicit protocols in scoped mode.
