# Stage 4: more systems, and an easier setup

- **Status:** Built, approved 2027-01-01. The module of section 5 is in the library, sidera-module-library. [write-protection.md](write-protection.md) took the place of fs-verity: the disk of section 2, decision 4, `process seal` and step 3 of the module are gone
- **Related specs:** [roadmap.md](roadmap.md), [policies.md](policies.md), [persistence.md](persistence.md)

## 1. Goal

The program is tried on every system that we say it supports, and a person who sets it up needs no tool that the system does not have. A mistake that weakens a policy without a word, a program that loads libraries nobody verified, becomes an error.

## 2. Systems

| System | Kernel | Tried before this was written, 2027-01-01 |
| --- | --- | --- |
| Debian 13, Ubuntu 24.04 | 6.12, 6.8 | All suites pass (stage 3). Ubuntu 24.04 needs the boot parameter for `bpf` |
| Ubuntu 26.04 | 7.0 | `bpf` is active without a parameter; the disk is ext4. The program not yet |
| Enterprise Linux 9 | 5.14 | The rpm installs; an allowed program gets through and another is refused; the same after a restart. SELinux was off |
| Enterprise Linux 10 | 6.12 | The same, with SELinux enforcing and no denial in its log |
| arm64 | | Nothing yet: we only build for it |

### The disk of Enterprise Linux

Rocky Linux 10 has XFS in its cloud image, as Enterprise Linux does by default, and XFS has no fs-verity in these kernels. The programs that get access need another file system there. A small one in a file is enough, and was tried, restarts included:

```bash
truncate -s 64M /var/lib/metadata-clients.img
mkfs.ext4 -b 4096 -O verity /var/lib/metadata-clients.img
echo '/var/lib/metadata-clients.img /opt/metadata-clients ext4 loop,nodev,nosuid 0 2' >> /etc/fstab
```

`-b 4096` matters: for a small disk `mkfs.ext4` takes 1 KiB, and then a file cannot be sealed. Only root can write to the image, and root is outside of what we protect from.

## 3. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | The lab runs all suites on five systems: those of section 2 on x86-64 | What is not tried is not supported |
| 2 | No SELinux policy of our own. The service runs as `unconfined_service_t`, as any service from a package without one | It works with SELinux enforcing. A policy of our own is more to maintain on two versions, and protects from little: the service loads programs into the kernel |
| 3 | arm64 is tried on an emulated machine, in a container with QEMU, with the suites for policies and persistence only | We have no such machine. An emulated one is slow, so the long suites stay on x86-64. It is tried first, before the rest of this stage is built. If it does not work, 0.1.0 says that arm64 is built and not tried |
| 4 | A new command, `identity-guard process seal FILE` | The tool `fsverity` is not in the standard repositories of Enterprise Linux. Ours also says what is wrong: the file system, its block size, the owner of a directory |
| 5 | A program that loads shared libraries is an error, unless its line in `processes` says `dynamic: true` | Its libraries are not verified, and today only a sentence in the manual says so |
| 6 | A module in sidera's library sets it all up | It is the work of section 5, which is long by hand |

## 4. In the program

### `process seal`

```text
$ identity-guard process seal /opt/metadata-clients/agent
agent: {path: /opt/metadata-clients/agent, sha256: "3f0c…"}
```

It makes the same checks as the start does, seals the file, and prints the line for `processes`. A file that is sealed already is no error. It cannot be undone: a sealed file can only be replaced.

### `dynamic`

```yaml
processes:
  agent: {path: /opt/metadata-clients/agent, sha256: "..."}
  curl: {path: /opt/metadata-clients/curl, sha256: "...", dynamic: true}
```

A program loads shared libraries if its ELF header names an interpreter. Without `dynamic: true`, `config check` and a change fail, and name the word. At boot the program loses its policies, as in decision 5 of [persistence.md](persistence.md). With it, the start logs a warning. `dynamic: true` for a program that loads none is an error, so that the word never stays behind by mistake.

## 5. The module `identity-guard` of sidera's library

It has its own pull request there, and follows the rules of the library. It takes the configuration as data, and:

1. installs the package, from an address with its checksum or from a local file;
2. looks whether `bpf` is active. If not, it adds the parameter for the boot loader and restarts the machine, but only if the course allows a restart;
3. makes the file system of section 2, if the one of the programs has no fs-verity;
4. copies the programs there, seals them and writes their sums into the configuration;
5. checks the configuration, and only then starts the service. `mode` is `observe`, unless the course says `enforce`;
6. has an upgrade, an uninstall that leaves the configuration, and a course for the status.

## 6. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| The libraries or the environment of an allowed program change what it does | Decision 5 | Whoever writes `dynamic: true` accepts it |
| The file system in a file is replaced | The file and its directory belong to root. Each program is verified at the start, after the file system is mounted | Root, as before |
| The file system in a file is not there at boot | The programs lose their policies, and the address stays closed | The legitimate programs wait until somebody corrects it |
| `process seal` is called on the wrong file | It refuses what the start would refuse | A sealed file can only be replaced |
| The module downloads another package | Its checksum is in the course | |
| The module cuts off the machine | `observe` is the default | Somebody who writes `enforce` without having watched first |

## 7. Tests

- Without the kernel: programs with and without an interpreter, static ones that can be loaded anywhere (static PIE), broken ELF headers as a fuzz target, and the messages of `process seal` for each refusal.
- In the lab, on the five systems, from the package: all suites. On Enterprise Linux with XFS and the file system of section 2, SELinux enforcing, and no denial in its log.
- arm64: section 3.
- The module: installed twice without a change the second time, upgraded and removed, on the same five systems.

## 8. Not in this stage

AppArmor and SELinux policies, packages for Alpine, and a repository of packages.
