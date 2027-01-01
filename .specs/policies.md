# Stage 2b: the configuration in four lists

- **Status:** Approved and built, 2027-01-01 (stage 2b)
- **Related specs:** [roadmap.md](roadmap.md), [destinations.md](destinations.md), [udp.md](udp.md)

It takes the place of section 3 of [destinations.md](destinations.md). There is no release yet, so the format of today is not read any more.

## 1. Goal

The configuration says four things, each in one place: where, who, with what, and the policies that bring them together. Today the rules are hidden in the table of users.

A policy is one of these rules. All of them together, with the addresses, are the policy set.

```yaml
mode: enforce

destinations:
  metadata:
    - {proto: tcp, address: 169.254.169.254, ports: [80]}
    - {proto: tcp, address: "fe80::a9fe:a9fe", ports: [80]}

users:
  spire: {name: spire}
  backup: {uid: 998}

processes:
  openstack-plugin:
    path: /opt/spire/plugins/openstack-agent-plugin
    sha256: "..."

policies:
  - {process: openstack-plugin, user: spire, destination: metadata, action: allow}
```

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | An address that is in `destinations` is closed to everyone, and policies open it. All other addresses stay as they are | This is what the program is for, and no firewall. It does not change |
| 2 | A user is a `name` in `/etc/passwd` or a `uid`, one of the two | A number also works for the users of a directory service, and early at boot |
| 3 | `any` stands for every user or every process in a policy, and for every port in a destination. It is a word of its own: nothing can be named so | A dedicated account with many programs, or a program that everybody may use, takes one line |
| 4 | `action` is `allow` or `deny`, and always written. `deny` wins over `allow`, and the order of the lines does not count | A file that means the same in any order is easier to check. Without an `any`, `deny` is never needed: what no policy allows is refused |
| 5 | A `deny` for a named process is an error if an `allow` for `process: any` covers the same user and destination | It would promise what it cannot keep: a copy of the program is another file, and `any` lets it through. A `deny` for a user has no such gap |
| 6 | A destination that is open to any user with any process may not have `ports: any` | That is an address without protection, which one gets by leaving it out |
| 7 | `proto` is `tcp`, and nothing else for now | UDP can come later without another change of the format. Then `any` and `any` is what [udp.md](udp.md) calls `everyone` |

## 3. Rules

- An unknown field or name, a name that comes twice, the same policy twice, and a user, process or destination that is not complete are errors.
- Two users with the same number are an error.
- A process or user without a policy is an error. A destination without one is closed to everyone, and the start says so in the log.
- The same protocol, address and port twice is an error, in one destination or in two. So is `any` beside a list for the same address.
- The address itself has the rules of today: one machine, no name, no zone, no IPv4 in the form of IPv6.
- At most 256 addresses, and 16384 entries in the kernel after the policies are written out.
- The start warns of each `allow` with `any`, in the log.

`config check` prints the policies, sorted, with `any` and the action, and the destinations that nobody reaches.

## 4. In the kernel

The map `allowed` becomes `policies`. In its key, the inode and device 0 stand for any process, the UID 4294967295 for any user, and the value says allow or deny. Neither number can be a real one: the kernel has no such file, and refuses that UID.

At a protected address it looks for the four combinations of this or any process with this or any user. One that denies is the end; else one that allows lets through; else it is refused. Traffic to other addresses does not get this far, and costs what it costs today.

The real and the effective user have to be the same, as today, unless the policy is for any user. With two different ones, a `deny` for either of them counts. If the kernel cannot tell who asks, the answer is no.

The log has a new reason, `denied`, for a refusal that a `deny` made.

## 5. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| `any` opens more than was meant | It is always written out, `config check` shows it, and the log warns at each start | `process: any` allows every script and shell of that user |
| A `deny` seems to close what it does not | Decision 5 | |
| A UID is given to another account later | Nothing for `uid`. A `name` is looked up at each start | Use `name` where there is one |

## 6. Tests

- Without the kernel: each rule of section 3, the policies written out, `deny` against `allow` in every order, the table, the layouts, and the fuzz target.
- In the lab: the matrix of users, programs, addresses and ports of today in the new format, with `any` and `deny` added. The expected answers come from a small model in the test, which reads the same configuration.
