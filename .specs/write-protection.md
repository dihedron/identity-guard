# Stage 4c: programs that nobody can write, and Enterprise Linux 8

- **Status:** Approved and built, 2027-01-01. The checks on the DevStack and the night are still to be repeated
- **Related specs:** [roadmap.md](roadmap.md), [persistence.md](persistence.md), [systems.md](systems.md), [acceptance.md](acceptance.md)

## 1. Goal

A policy holds for a program with a known checksum, so the file must not change after the checksum was computed. Today fs-verity sees to that, and it is the hardest part of the setup: it needs ext4 with a feature switched on, a second file system on Enterprise Linux 9 and 10, and it does not exist at all on version 8.

After this stage identity-guard refuses writes to these files itself. There is nothing to prepare on the disk, the setup is the same everywhere, and a clone of Enterprise Linux 8 is supported.

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | The policy set refuses to open the file of a process for writing, and to truncate it, to everybody, `root` included | The checksum stays true for as long as the policy set is in force. It is pinned, so that holds without the service too |
| 2 | This replaces fs-verity. There is no second mode | Two modes would be two setups, two manuals and twice the tests. A file that is sealed already works as any other |
| 3 | The checksum is not computed at each request | 6.6 ms for a program of 15 MB, where a connection takes about 0.1 ms. The kernel would have to ask the service, so nobody would get through without it. And the file could change between the check and the use |
| 4 | `process seal` is removed. `sha256sum` gives the sum, and `config check` says what else is wrong with a file | Nothing is left for it to do |
| 5 | Programs may be on ext4 and XFS, and nowhere else | These two are tried. They have a device number that the kernel and `stat` agree on, and a generation for each inode. btrfs has neither, and a file on the network can be changed by another machine |
| 6 | In `observe` a write is let through, and reported | `observe` refuses nothing. The checksum is computed again when the mode changes |
| 7 | Rocky Linux 8 is the sixth system of the lab, and stands for Enterprise Linux 8 | It is maintained until 2029. CentOS Linux 8 ended in 2021 and CentOS Stream 8 in 2024 |
| 8 | It goes into 0.1.0 | It takes away a command and a part of the setup, which nobody should have to learn first and then give up |

## 3. The order at a start

1. Each program is opened and checked as today: the path, the owner, the mode, the kind of file, and the file system.
2. The new policy set is loaded with these files in a new map, `programs`, and its two hooks for writing are attached. From here on nobody can begin to write.
3. The start asks the kernel for a read lease on each file, and gives it back. The kernel refuses it while anybody has the file open, or mapped, for writing. For an instant this is also so while it refuses somebody to open the file, so the start asks again for up to a second: as nobody can begin to write any more, one moment without a writer is enough.
4. The checksums are computed and compared.
5. The policies are written, all maps are frozen, and the hooks for connections are attached.

The old policy set protects its files until the new one is complete, as in [persistence.md](persistence.md).

| If step 3 or 4 fails for a program | |
| --- | --- |
| At a change | The new policy set is removed, and the old one stays |
| At boot, with nothing in force | The program loses its policies, and its file is taken out of `programs`, so that it can be repaired. The rest of decision 5 of [persistence.md](persistence.md) holds as well |

`config check` loads nothing. What it says about a checksum is true at that moment only.

## 4. In the kernel

| Hook | What it refuses |
| --- | --- |
| `file_open` | To open a file in `programs` for writing, or with the flag that empties it |
| `path_truncate` | To truncate one by its path |

- The key is that of a process in a policy: device, inode and generation. So it counts whatever path, link or mount leads to the file.
- A file that is opened for reading only costs one comparison. The map is asked only about those opened for writing.
- A refusal gives `EPERM`, and a line in the log that names the program and the user that tried, and the file. They are counted as the others are.
- A file may be renamed, deleted or replaced. The new file is another inode, and has no policy.

### Enterprise Linux 8

Its kernel is a 4.18 with the eBPF of a much later one. Tried on Rocky Linux 8.10, kernel 4.18.0-553:

| | |
| --- | --- |
| `bpf` | Active without a boot parameter |
| The package and the service | Install and start. systemd 239 warns about three settings that it does not know, and goes on |
| Refusals, over TCP and UDP | Work |
| What a policy allows | Is refused. The protocol of a socket is a field of 8 bits inside a larger number there, and we read the whole. It has to be read as the kernel at hand has it |
| The mount of a file | `statx` does not say it. With decision 5 nobody needs it any more |
| The two hooks of this stage | They are there, with the same arguments as in Linux 7.0 |
| io_uring | Not in this kernel, so `audit` and `strict` do not start, as the manual says |

## 5. What changes for who uses it

- No file system to make, no `tune2fs`, and nothing to seal.
- A program can stay where its package put it, such as `/usr/bin`, if only root can change the directory. The rules for scripts, setuid, hard links and shared libraries stay.
- An update by `apt` or `dnf` works, because these put a new file in the place of the old one. As today, the new one has no policy until its sum is in the configuration and the service was started again.
- To write into the file itself, as `cp` over an existing file does, fails with `EPERM`. The manual says so, and that `mv` works.
- `policy remove` and the removal of the package end the protection, too.
- The module in sidera's library no longer makes a file system and no longer seals. It copies the programs to `/opt/identity-guard` instead of `/opt/metadata-clients`, as the metadata service is only one example.

## 6. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| The file of a program is changed while its policy is in force | Section 4 | Root can take the policies away, as before |
| Somebody had it open before the start | Step 3 | |
| It changes between the checksum and the policy | The writes are refused before the checksum is computed | |
| It changes while the machine is off, or after `policy remove` | The checksum is computed again at each start, before there is a network | |
| The disk is written past the file system | Nothing. fs-verity would have noticed it when the file is read | Only root can do it, and we do not protect from root. This is what we give up |
| The inode goes to another file | The generation, as before | |
| Somebody uses the protection to block an update | Only root writes the configuration, and a file can always be replaced | |
| A mistake in the two hooks disturbs the whole machine, as every file is opened through them | They look only at files opened for writing, and refuse only what is in `programs`. If something cannot be read, the file is let through, which is the opposite of the rule for connections | A write that could not be recognised. The checksum finds it at the next start |
| Shared libraries of a program with `dynamic: true` | Nothing, as before | Whoever writes the word accepts it |

## 7. Tests

- Without the kernel: the order of section 3 with a failure at each step, at a change and at boot; the file systems that are refused; a file that somebody has open or mapped for writing; the layout of the new map.
- In the lab, on the six systems, from the package, with the programs on the file system that the distribution has:
  - a program of the configuration is written in the usual ways, as root and as another user, with the service running, stopped and killed, during a change, and after a restart of the machine. Its content is the same each time;
  - the same in `observe`, where the write gets through and is in the log;
  - the package manager updates a program in `/usr/bin`. The new file has no policy, and gets it with the new sum;
  - a wrong sum at boot: the address stays closed, and the file can be repaired;
  - other files are written as before, and the cost of opening a file is measured, for reading and for writing, with and without the policies.
- arm64, emulated: the same suites as before, and this one.
- On the DevStack, all checks of [acceptance.md](acceptance.md) on six systems. Check 5, the machine from an image, is made on Rocky Linux 8 as well.
- The night of eight hours is repeated in full. Rocky Linux 8 takes the place of AlmaLinux 9 as the system with the oldest kernel, beside Ubuntu 26.04 and Debian 13. Attempts to write to the allowed program are added to the load, and none may get through.

## 8. Not in this stage

Protection of shared libraries, other file systems, and Enterprise Linux 7, whose kernel has no eBPF hooks for security.
