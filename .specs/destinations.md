# Stage 2: cover every address

- **Status:** Approved and built, 2027-01-01 (stage 2). The configuration (sections 2 and 3) and the map of grants (section 4) have changed since: [policies.md](policies.md)
- **Related specs:** [roadmap.md](roadmap.md), [identity-guard.md](identity-guard.md), [visibility.md](visibility.md)

It takes the place of the design for several destinations that came with the imported code, which is in the history of Git. UDP is left for later, as is the rule for all other addresses that it had: identity-guard is not a firewall.

## 1. Goal

A cloud can have its metadata service at more than one address, in IPv4 and in IPv6, and next to it others that deserve the same care, such as the one that gives out credentials for containers. All of them are protected, and a grant says which of them a user may reach with which program.

Only TCP gets grants. Anything else to a protected address is refused, as today.

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | `destinations` with names takes the place of `target`. A configuration with `target` is an error that says what to write instead | One way to say it. There is no release yet, so nothing has to go on working |
| 2 | A grant is a user, a program and a destination | The agent of the cloud needs the metadata, and not the credentials for containers |
| 3 | An address is protected if any destination has it, also one that nobody has a grant for | This is how one closes an address to everybody |
| 4 | Ports are in a list named `tcp`, and the word `any` stands for all | The list of UDP can come beside it later. Today's `0` is easy to misread |
| 5 | A link-local address (`fe80::`) is protected on every interface | OpenStack has the service there. A grant for one interface only would need a name that can change |
| 6 | There is no default any more: the configuration names its destinations | What is protected can be read in the file, and not in the manual |

## 3. The configuration

```yaml
mode: enforce
destinations:
  metadata:
    addresses: [169.254.169.254, "fd00:ec2::254"]
    tcp: [80]
  containers:
    addresses: [169.254.170.2]
    tcp: [80]
executables:
  agent: {path: /opt/metadata-clients/agent, sha256: "..."}
  tool: {path: /opt/metadata-clients/tool, sha256: "..."}
users:
  root:
    agent: [metadata]
    tool: [metadata, containers]
  deploy:
    tool: [containers]
```

- Addresses are of one machine: no networks, no names, no zones (`%eth0`). An IPv4 address in the form of IPv6 (`::ffff:a.b.c.d`) is an error that names the IPv4 address to write.
- An address can be in several destinations, with other ports. The grants add up. The same address with the same port twice is an error, and so is `any` beside another entry for the address.
- Every program has a grant, as today. A destination without one is fine (decision 3), and the start mentions it in the log.
- At most 256 addresses, and 16384 grants after they are written out (a user, a program, an address and a port). The start fails beyond that.

## 4. In the kernel

| Map | Key | Value |
| --- | --- | --- |
| `protected` | The address, 16 bytes; IPv4 as `::ffff:a.b.c.d` | 1 |
| `allowed` | inode (8), device (4), UID (4), address (16), port (4), 4 bytes of zero | 1: granted. An entry with port 0 is there for each user, program and address: with 1 it means any port, and with 2 that the ports have entries of their own |
| `settings` | 0 | Whether it only observes |

- The address of a socket is brought into the one form of `protected` first, so that an IPv4 address and its form in IPv6 are the same.
- An address that is not in `protected` ends the matter, before anybody asks who acts. Traffic that has nothing to do with the policy pays for one look into a small table.
- For a protected one: TCP, then the user and the program, then the entry with port 0, and after it, if it says so, the one with this port.
- The hooks, the checks at each read and write, and the answer when something cannot be read stay as they are.
- Refusals have the 16 bytes, too. The reason `port` is given if this user may reach this address with this program at another port, and `no grant` otherwise.

All three are frozen before the policy is attached.

## 5. Threat model

| Threat | What is done |
| --- | --- |
| The service has an address that nobody thought of | The manual lists those of the large clouds, and how to ask the machine for its routes. A firewall beside it stays a good idea |
| One address is written in another form | One form in the kernel, and tests with the others that the kernel takes |
| A typing mistake opens or closes too much | Unknown names, doubles and an unused program are errors. `config check` prints the whole table: who, with what, to where |
| The address also has another service, over UDP: Google Cloud and Oracle Cloud have their DNS server there | It is refused, which cuts the machine off from DNS. The manual and the example say so, and `observe` shows it. Found while building this stage; the roadmap has UDP |
| A service on the machine itself, at a protected address, answers a program that uses this address for its own end | It is refused, as the peer of its connection is a protected address. It needs a grant with `any` port. The manual says so. Found in the lab |
| A router or a gateway on the way takes an address of its own and translates it | Not seen here, as the program asks for another address. It is named in the manual |

## 6. Tests

- Without the kernel: the configuration with each of its errors (and the fuzz target), the grants written out, the table of `config check`, and the layouts.
- In the lab: the suite for TCP over IPv4 and IPv6, with two destinations, and for each pair of a user and a program whether it reaches each address and port; a link-local address on two interfaces; connections that are passed on, `sendfile`, `splice`, Fast Open and io_uring over IPv6; the reasons and addresses in the log.
- The lab measures what a connection to another address costs with and without the policy. More than five per cent needs a reason.
  Measured on 2027-01-01: 62 µs without and 67 µs with it on Debian 13 (7%), 70 and 74 µs on Ubuntu 24.04 (6%). The reason: it is the worst case, a connection on the loopback for a single byte, with both ends on the machine, so that each connection, read and write is checked on both sides. It is about 4 µs for all of that. Between machines a connection takes far longer, and the share shrinks with it. The run before the release measures ordinary load.
- What is new or changed is covered to 80%. The parts that only root can try count through the lab, which writes its coverage too.

## 7. What changes for a user

`target` becomes `destinations`, and the list of programs of a user becomes a table of programs and destinations. The manual shows the two side by side.
