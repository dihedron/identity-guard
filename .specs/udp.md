# Names and time over UDP

- **Status:** Later, after 0.1.0. Not needed on OpenStack, which has its DNS at other addresses as a rule
- **Related specs:** [roadmap.md](roadmap.md), [destinations.md](destinations.md), [identity-guard.md](identity-guard.md)

## 1. Goal

On some clouds the address of the metadata service has other services, too, which every machine needs:

| Cloud | DNS at `169.254.169.254` | Time at `169.254.169.254` |
| --- | --- | --- |
| Google Cloud | Yes ([documentation](https://docs.cloud.google.com/compute/docs/internal-dns)) | Yes, as `metadata.google.internal`, according to others than Google |
| Oracle Cloud | Yes ([documentation](https://www.oracle.com/in/cloud/networking/virtual-cloud-network/faq/)) | Yes ([documentation](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/configuringntpservice.htm)) |

Both use UDP, which is refused today at a protected address. So a machine there loses its names and its time when the policy is enforced. After this stage it keeps them, and the credentials stay closed.

A grant for each program is not enough. Where `systemd-resolved` runs, it alone asks for names. Elsewhere each program does so itself, and all of them would need a grant.

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | A destination has `udp` beside `tcp`, in the same form: a list of ports, or `any`. At least one of the two is there | The place that [destinations.md](destinations.md) kept for it |
| 2 | `everyone: true` opens a destination to every user and program | Names and time are for all, and no secret. It is written in the file and shows in `config check`, so nobody opens something by accident |
| 3 | `everyone` with the word `any` is an error | It would be an address that is not protected, which one gets by leaving it out |
| 4 | Nothing is open unless the configuration says so, on no cloud | What is open can be read in the file. The manual has the lines for Google Cloud and Oracle Cloud, ready to copy |
| 5 | Everything but TCP and UDP stays refused to everybody, `ping` too | Nobody needs it there |

## 3. The configuration

```yaml
destinations:
  metadata:
    addresses: [169.254.169.254]
    tcp: [80]
  names-and-time:
    addresses: [169.254.169.254]
    tcp: [53] # long answers of DNS
    udp: [53, 123]
    everyone: true
users:
  root:
    agent: [metadata]
```

- The same address with the same port twice is an error within `tcp` and within `udp`, and not across them.
- A destination that is open to everyone has no grants: one that names it is an error, as it would promise a limit that is not there.
- `config check` gets a column `UDP`, and `(everyone)` in the place of the user.
- The port of an open destination counts as one grant each, for the limit of 16384.

## 4. In the kernel

| Map | What changes |
| --- | --- |
| `allowed` | The four bytes of zero in the key become the protocol: 6 for TCP, 17 for UDP. An entry with the inode, device and user 0 is for everyone: no program has the inode 0 |
| `refusals` | The four bytes of zero in the key become the protocol |

The decision at a protected address is then:

1. TCP (a stream) or UDP (datagrams)? If neither, refused.
2. Is this port open to everyone with this protocol? Then it goes on, and nobody asks who acts.
3. The user and the program, and their grant for this protocol and port, as today.

The hooks are the same. They already see the address that is given with a datagram, and the peer of a socket that is connected.

In the log, a refusal gets the field `protocol` (`tcp`, `udp`, or the number of another one). The reason `not TCP` becomes `protocol`.

## 5. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| `everyone` is given to the port of the metadata service | `config check` shows it, and the service warns at its start of each destination that is open | Whoever writes the configuration decides |
| Somebody uses the open DNS or time to get at credentials | Only these ports are open. They answer names and time | Names of the internal network can be looked up by all, as they can today |
| Data leaves the machine hidden in DNS queries | Nothing | As with any DNS server. A rule about it belongs there |
| A socket with a datagram that waits is passed on to another process | The peer is checked if the socket is connected | If it is not, the kernel does not tell this hook where a datagram came from. So do not give a UDP grant for something secret; the manual says so |
| A cloud puts a secret on UDP one day | Ports that are not in the configuration stay closed | |

## 6. Tests

- Without the kernel: the configuration with each of its errors (and the fuzz target), the grants written out, the table, and the layouts.
- In the lab, over IPv4 and IPv6, with connected sockets and single datagrams: a port for everyone, one with a grant, one that nobody has; the same port over TCP and over UDP with different answers; `ping`; io_uring.
- In the lab, a real DNS server at a protected address: every user can look up a name, with `systemd-resolved` and without it, and nobody without a grant reaches TCP port 80 at the same address.
- The cost of a query, with and without the policy.
- What is new or changed is covered to 80%, with the lab.

On a machine of Google Cloud or Oracle Cloud nothing is tried: the acceptance before 0.1.0 is on an OpenStack. The manual says so.
