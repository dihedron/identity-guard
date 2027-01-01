# Names and time over UDP

- **Status:** Approved, 2027-01-01, as stage 4b: it is in 0.1.0, and is built before the acceptance. OpenStack has its DNS at other addresses as a rule, and does not need it
- **Related specs:** [roadmap.md](roadmap.md), [policies.md](policies.md), [acceptance.md](acceptance.md)

Written before the configuration had its four lists ([policies.md](policies.md)), and adapted to them: what was `everyone: true` is a policy for any process of any user.

## 1. Goal

On some clouds the address of the metadata service has other services, too, which every machine needs:

| Cloud | DNS at `169.254.169.254` | Time at `169.254.169.254` |
| --- | --- | --- |
| Google Cloud | Yes ([documentation](https://docs.cloud.google.com/compute/docs/internal-dns)) | Yes, as `metadata.google.internal`, according to others than Google |
| Oracle Cloud | Yes ([documentation](https://www.oracle.com/in/cloud/networking/virtual-cloud-network/faq/)) | Yes ([documentation](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/configuringntpservice.htm)) |

Both use UDP, which is refused today at a protected address. So a machine there loses its names and its time when the policy is enforced. After this stage it keeps them, and the credentials stay closed.

A policy for each program is not enough. Where `systemd-resolved` runs, it alone asks for names. Elsewhere each program does so itself, and all of them would need a policy.

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | `proto` is `tcp` or `udp`. Each line of a destination has one of them | The place that [policies.md](policies.md) kept for it |
| 2 | A policy with `process: any` and `user: any` opens a destination to everyone, as today for TCP | Names and time are for all, and no secret. It shows in `config check` and as a warning at each start, so nobody opens something by accident |
| 3 | Such a policy is an error for a destination with `ports: any`, with UDP as with TCP | It would leave the address without protection for this protocol |
| 4 | Nothing is open unless the configuration says so, on no cloud | What is open can be read in the file. The manual has the lines for Google Cloud and Oracle Cloud, ready to copy |
| 5 | Everything but TCP and UDP stays refused to everybody, `ping` too | Nobody needs it there |

## 3. The configuration

```yaml
destinations:
  metadata:
    - {proto: tcp, address: 169.254.169.254, ports: [80]}
  names-and-time:
    - {proto: udp, address: 169.254.169.254, ports: [53, 123]}
    - {proto: tcp, address: 169.254.169.254, ports: [53]} # long answers of DNS
policies:
  - {process: agent, user: root, destination: metadata, action: allow}
  - {process: any, user: any, destination: names-and-time, action: allow}
```

- The same address with the same port twice is an error within `tcp` and within `udp`, and not across them. So is `any` beside a list.
- `policy show` gets a column `PROTO`. `config check` has one already.

## 4. In the kernel

The key of `policies` has the protocol already: 6 for TCP, and now 17 for UDP. The key of `refusals` gets it, too.

The decision at a protected address is then:

1. TCP (a stream) or UDP (datagrams)? If neither, refused.
2. The user, the program, and the policies for this protocol, address and port, as today.

The hooks are the same. They already see the address that is given with a datagram, and the peer of a socket that is connected.

In the log, a refusal gets the field `protocol` (`tcp`, `udp`, or the number of another one). The reason `not TCP` becomes `protocol`.

## 5. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| Everyone is allowed to reach the port of the metadata service | `config check` shows it, and the service warns of each such policy at its start | Whoever writes the configuration decides |
| Somebody uses the open DNS or time to get at credentials | Only these ports are open. They answer names and time | Names of the internal network can be looked up by all, as they can today |
| Data leaves the machine hidden in DNS queries | Nothing | As with any DNS server. A rule about it belongs there |
| A socket on which an answer waits is passed on to another process | The peer is checked if the socket is connected | If it is not, this hook does not learn where a datagram came from. So a policy for UDP is not for secrets; the manual says so |
| A cloud puts a secret on UDP one day | Ports that are not in the configuration stay closed | |

## 6. Tests

- Without the kernel: the configuration with each of its errors (and the fuzz target), the policies written out, the table, and the layouts.
- In the lab, over IPv4 and IPv6, with connected sockets and single datagrams: a port for everyone, one with a policy for a program, one that nobody has; the same port over TCP and over UDP with different answers; `ping`; io_uring.
- In the lab, a real DNS server at a protected address: every user can look up a name, with `systemd-resolved` and without it, and nobody without a policy reaches TCP port 80 at the same address.
- The cost of a query, with and without the policy.
- What is new or changed is covered to 80%, with the lab.

On a machine of Google Cloud or Oracle Cloud nothing is tried: the acceptance before 0.1.0 is on an OpenStack. The manual says so.
