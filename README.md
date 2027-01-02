<p align="center"><img src="assets/logo/identity-guard-tile-navy.svg" width="128" height="128" alt="identity-guard: a shield, light outside and dark inside; three lines reach it, and one gets through as an arrow"></p>

# identity-guard

Lets only chosen users, running chosen programs, reach chosen addresses from a Linux machine.

Some addresses are meant for one program, but every process on the machine can connect to them. A firewall knows addresses and ports, and perhaps users, but not which program asks. identity-guard does: you name the addresses, and for each of them who may reach it, with which program. To everybody else the kernel answers "operation not permitted".

| What you protect | Who gets through, for example |
| --- | --- |
| The metadata service of a cloud, `169.254.169.254`, which often gives out credentials | The agent that proves the identity of the machine with it, such as the plugin of SPIRE |
| A server for secrets, such as OpenBao or Vault | Its agent, and no other program of the same user |
| A database | The application, and not a shell on the same machine |
| The port for administration of a service on the machine itself, with `local: true` | The tool that belongs to it |

This configuration does the first two:

```yaml
destinations:
  metadata:
    - {proto: tcp, address: 169.254.169.254, ports: [80]}
  secrets:
    - {proto: tcp, address: 10.0.0.20, ports: [8200]}
users:
  spire: {name: spire}
  bao: {name: openbao}
processes:
  openstack-plugin:
    path: /opt/spire/plugins/openstack-agent-plugin
    sha256: "<from sha256sum>"
  bao-agent:
    path: /opt/openbao/bao
    sha256: "<from sha256sum>"
policies:
  - {process: openstack-plugin, user: spire, destination: metadata, action: allow}
  - {process: bao-agent, user: bao, destination: secrets, action: allow}
```

Only the agent plugin of SPIRE reaches the metadata service, and only when the user `spire` runs it. Nobody else does: not `root`, and not `spire` with `curl`. The same holds for the server for secrets. All addresses that are not in `destinations` stay as they are: it is not a firewall that closes everything by default.

It decides on the machine that it runs on, about connections that begin there. It does not protect a server from other machines. Destinations are single addresses, 256 at most, and neither names nor networks.

There is no proxy: an allowed program talks to the real service. The decision is made in the kernel (eBPF programs at its security hooks) at each connection, and again at each read and write, so a connection that is passed on to another process is of no use to it. The policies stay in force when the service stops, fails or is upgraded, and at boot they are there before the network is. As long as they are in force, nobody can write into the programs that they allow.

## Status

Version 0.1.0, the first release and a preview. Until 1.0.0 its configuration and its commands may change between releases.

New in 0.1.0:

- **Policies** in the kernel for single addresses, over IPv4 and IPv6, with TCP and UDP: which user gets through, with which program.
- **They stay in force** when the service stops, fails or is upgraded, and are there at boot before the network is.
- **The programs with a policy cannot be written** while the policies are in force, and the package of a program can bring its new checksum with an update.
- **`mode: observe`**, which refuses nothing and logs what would be refused.
- **Packages** for Linux, `.deb` and `.rpm`, for amd64 and arm64.

It was tried on these systems, on virtual machines of their own (`make lab`) and as guests of an OpenStack:


| System | Kernel | What to know |
| --- | --- | --- |
| Debian 13 | 6.12 | |
| Ubuntu 26.04 | 7.0 | |
| Ubuntu 24.04 | 6.8 | Needs a boot parameter for `bpf` |
| Enterprise Linux 10 (Rocky Linux) | 6.12 | SELinux stays enforcing |
| Enterprise Linux 9 (AlmaLinux) | 5.14 | Tried without SELinux |
| Enterprise Linux 8 (Rocky Linux) | 4.18 | Tried without SELinux. No modes for io_uring, which this kernel does not have |

On arm64 a part of the tests runs, on an emulated Debian 13 (`make lab-arm64`).

In the OpenStack, the plugin of SPIRE Agent got the identity of the machine from the real metadata service, `cloud-init` worked without a policy, and everybody else was refused. For almost nine hours three guests ran under load while the service was killed, packages were upgraded and machines were restarted, 791 times in all: nobody without a policy got through. In that run the allowed programs were those of the test; the plugin of SPIRE was under the same faults for 45 minutes. [What was tried](.specs/acceptance.md) has the details.

Known limits:

- Policies are for TCP and UDP. Everything else to a protected address is refused, `ping` too. Google Cloud and Oracle Cloud have their DNS and their time at the address of the metadata service: the manual has the lines that keep them open. This was not tried on these clouds.
- It does not hold back an administrator of the machine, and it is not a firewall. The manual says what it does not cover.

## Install

It needs Linux 6.1 or later, or Enterprise Linux 8 or 9, with `bpf` among the active security modules (`cat /sys/kernel/security/lsm`; Ubuntu 24.04 needs a boot parameter for it, which the manual has). The programs that get access have to be on ext4 or XFS.

Download the package for your system, `checksums.txt` and `checksums.txt.asc` from the [releases](https://github.com/dihedron/identity-guard/releases), check them, and install:

```bash
curl -fsSLO https://raw.githubusercontent.com/dihedron/identity-guard/main/packaging/signing-key.asc
gpg --import signing-key.asc
gpg --verify checksums.txt.asc checksums.txt
sha256sum --check --ignore-missing checksums.txt
sudo apt install ./identity-guard_0.1.0_linux_amd64.deb      # or: sudo dnf install ./identity-guard_0.1.0_linux_amd64.rpm
```

`make snapshot` builds the packages from the source, into `dist/`. It needs Go, goreleaser and golangci-lint.

## Use

```bash
# the program, of root, and its sum for the configuration. Take one that is linked statically
sudo install -D -o root -g root -m 0755 agent /opt/identity-guard/agent
sha256sum /opt/identity-guard/agent   # a package can bring it: see "Updates by a package" in the manual

# the policies
sudo install -m 0600 /etc/identity-guard/config.example.yaml /etc/identity-guard/config.yaml
sudoedit /etc/identity-guard/config.yaml
sudo identity-guard config check
sudo systemctl enable --now identity-guard
```

Begin with `mode: observe` in the configuration. Nothing is refused then, and the log says what would be:

```
level=WARN msg="would be refused" user=root uid=0 program=/usr/bin/curl pid=4211 target=169.254.169.254:80 reason="no policy" count=1
```

If you protect the metadata service: the agent of your cloud may have a reason to ask, and then needs a policy. `cloud-init` needs none: see the manual for images of machines. When the log has nothing left that should get through, take `mode: observe` out and restart the service.

| Command | What it does |
| --- | --- |
| `identity-guard config check [-c FILE]` | Checks the configuration, the users and the programs, and loads nothing |
| `identity-guard service start [-c FILE]` | Puts the policies into force, and reports refusals. They stay when it stops |
| `identity-guard policy show` | What is in force now, as the kernel has it |
| `identity-guard policy remove` | Takes the policies out of the kernel: what they protect is open then |
| `identity-guard version [-v] [-u]` | The version; `-v` shows the build, `-u` asks GitHub for a newer release |

The [manual](docs/manual.adoc) has the configuration in full, the modes for io_uring, and how it works.

## Develop

`make help` lists the targets, and [AGENTS.md](AGENTS.md) has the rules of the project. `make lab` tries it on virtual machines made for that: do not run the tests of `test/lab` on your own.

## License

The program is under the [AGPL-3.0](LICENSE). The part that runs in the kernel, in `bpf/`, is under the AGPL-3.0 or the [GPL-2.0](bpf/LICENSE.GPL-2.0), as you choose; `bpf/libbpf` has headers of libbpf under the BSD-2-Clause.
