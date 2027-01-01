# Stage 3: no gaps

- **Status:** Approved and built, 2027-01-01 (stage 3). What needs an OpenStack is part of the acceptance before 0.1.0
- **Related specs:** [roadmap.md](roadmap.md), [policies.md](policies.md), [visibility.md](visibility.md)

## 1. Goal

Today a protected address is open to everyone at four moments: at boot until the service runs, while it restarts, after it fails, and after somebody stops it. After this stage it is closed at all of them, and only `policy remove`, removing the package or a parameter at boot opens it.

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | The policy set is pinned in the file system of eBPF, `/sys/fs/bpf/identity-guard`. It stays in force without the process, until the machine restarts | The kernel has this for the purpose. Nothing is left after a restart, so a wrong policy set never outlives one by itself |
| 2 | A change puts the whole new policy set into force beside the old one, and then takes the old one away | The kernel asks both, and one refusal is enough. So there is never a moment without protection. For a fraction of a second a program needs a policy in both. An upgrade of identity-guard is the same case |
| 3 | `systemctl stop` leaves the policy set in force, and the log says so | Otherwise every restart and every failure is a gap |
| 4 | If a change is wrong in any way, the old policy set stays as it is | As with `config check`: all or nothing |
| 5 | If nothing is in force yet, as at boot, a process or user that cannot be verified loses its policies, and all the rest goes into force. If one of them was a `deny`, nobody is allowed to reach its destination: to leave out a `deny` would open something | The usual case is a program that was updated without its new sum. Today this opens the address to everybody |
| 6 | If the configuration itself cannot be read at boot, the last one that was good is used. It is kept in `/var/lib/identity-guard` | A typing mistake must not open the address at the next restart |
| 7 | The service starts before the network does | Nobody can ask before there is a network |

## 3. Commands

| Command | |
| --- | --- |
| `identity-guard service start` | Puts the configuration into force, and then reports refusals until it is stopped |
| `identity-guard policy show` | What is in force now, read from the kernel and not from the file: since when, the mode, the addresses, the policies, and how many refusals. It says if the file has changed since |
| `identity-guard policy remove` | Takes the policy set out of the kernel. The service must be stopped first |

`systemctl restart identity-guard` is how one changes the policy set, as today, now without a gap.

## 4. A file is known for longer

Today the service keeps each program open, so that its inode cannot go to another file. Without the process nobody does. So the key of a policy also gets the generation of the inode, a number that the file system changes whenever it uses an inode again. If a program is deleted or replaced, its policy ends with it.

This needs a file system that has such numbers. ext4 and f2fs do, and they are the ones with fs-verity that we support. The start fails on another one.

## 5. At boot

| Who | When |
| --- | --- |
| `local-fs.target` | The programs and the configuration can be read |
| identity-guard | `Before=network-pre.target`, and before both stages of `cloud-init` that look for data |
| The network, `cloud-init`, everything else | After it |

### cloud-init

It asks the metadata service when the machine starts for the first time, and it is a script in Python. A policy for its interpreter would be one for every script that root runs. So it gets none:

| Case | What to do |
| --- | --- |
| identity-guard is installed on a machine that runs, by `cloud-init` or by hand | Nothing: `cloud-init` has had its data |
| The machine starts again | Nothing, as far as we know: for a machine that it knows by its number, `cloud-init` uses what it kept. Tried on an OpenStack with Ubuntu 24.04, before this was built: no request to the service, after a soft and a hard restart |
| identity-guard is in the image, and the machine starts for the first time | Give the machine a configuration drive (`openstack server create --config-drive true`), from which `cloud-init` reads without the network |
| The same, without such a drive | A unit of systemd, `identity-guard-first-boot`, that comes with the package and is off by default: the policy set waits for `cloud-init` at the first start only. Until then the address is open, and the log says so |

What `cloud-init` leaves on the disk, and what is on the drive, is for root to read. The token for SPIRE on the drive is from the moment when the machine was made, and is not renewed. The plugin reads the service, as today.

## 6. The way out

A wrong policy set can only concern the addresses in the configuration. It can still hurt, if somebody writes the address of the DNS server or of the machine itself. In this order:

1. `mode: observe` first, as today.
2. `identity-guard policy remove`.
3. If one cannot log in: the parameter `identity_guard=off` for the kernel, in the menu at boot. The service does not start then. This needs the console of the machine, as any repair of this kind.
4. Removing the package takes the policy set away. An upgrade does not.

The start refuses an address that the machine itself has, unless its line in `destinations` also says `local: true`. At boot the machine does not have its addresses yet, so only `config check` and a change see it. That is the mistake that could lock somebody out.

Each of the four is tried in the lab.

## 7. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| Somebody makes the service fail, to open the address | The policy set does not depend on the process | |
| Somebody who is not root changes or removes what is pinned | The directory belongs to root, with mode 0700 | Root can do it. It is no protection from root, as before |
| A deleted program leaves its inode to another file | Section 4 | |
| The service stops in the middle of a change | The old policy set is in force until the new one is complete. What is left of an unfinished one only refuses more, and the next start removes it | |
| The program is updated and its sum is not | The policy ends, the address stays closed, and the log has an error | The legitimate program waits until somebody corrects it. This is the price |
| The copy of the last good configuration is out of date | It is used only if the real one cannot be read, with an error in the log | A policy that was just taken away may be there again until somebody corrects the file |
| Nobody listens while the service is stopped | The kernel goes on counting, and the next start reports it | The details of the single refusals, if there are very many |
| A machine cannot be reached because of the policy set | Section 6 | The console is needed for the last way |

## 8. Tests

- Without the kernel: the order of a change with a kernel that fails at each step, the last good configuration, verification with one process that is wrong, and `policy show`.
- In the lab, while one program without a policy and one with it ask without a pause: fifty restarts, fifty times `kill -9`, changes of the configuration, an upgrade of the package, and a stop during a change. The first must never get through, and the second must never fail.
- In the lab, at boot: a unit that runs as soon as there is a network finds the address closed. The same with a wrong sum, and with a file that cannot be read.
- A program that is replaced while the service is stopped: neither the new file nor any other has the policy.
- The ways out of section 6.
- On an OpenStack (DevStack): `cloud-init` at the first start and after a restart, with and without a drive, and the agent plugin of SPIRE.

Tried first, on the oldest kernel that we support (Enterprise Linux 9, 5.14): the hooks can be pinned, two policy sets can be in force together, and when the last one is removed the address is open after an instant.
