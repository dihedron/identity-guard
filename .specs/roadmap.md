# Roadmap

- **Status:** Done: 0.1.0 is released, 2027-01-02. Everything in the stages goes into one release, 0.1.0. Each stage gets a specification of its own, which is approved before it is built
- **Related specs:** [identity-guard.md](identity-guard.md), [visibility.md](visibility.md), [destinations.md](destinations.md), [policies.md](policies.md), [persistence.md](persistence.md), [systems.md](systems.md), [udp.md](udp.md)

| Stage | Goal | What is in it |
| --- | --- | --- |
| 1 | See what it does | [visibility.md](visibility.md): refusals in the log, a mode that only observes, the compiled policy inside the program, systemd knows when the policy is in force, and an error on file systems where a grant would never match |
| 2 | Cover every address | IPv6, and grants for a user, a program, a destination and a port. TCP only. The configuration changes, and the old one is not read any more ([destinations.md](destinations.md)) |
| 2b | A clearer configuration | Four lists: destinations, users, processes, and policies that allow or deny, with the word `any` ([policies.md](policies.md)) |
| 3 | No gaps | ([persistence.md](persistence.md)) The policy stays in the kernel when the service stops, fails or starts again. A change goes into force without a gap. It is there before the network is, at boot. `policy show` and `policy remove` |
| 4 | More systems, and an easier setup | ([systems.md](systems.md)) Ubuntu 26.04, Enterprise Linux 9 and 10 and arm64 in the lab. Programs that load shared libraries are refused, unless the configuration allows it. A module of sidera's library that installs it, seals the programs and writes the configuration |
| 4b | Names and time | ([udp.md](udp.md)) Policies for UDP, for the clouds that have DNS and time at the address of the metadata service |
| 4c | Nothing to prepare on the disk | ([write-protection.md](write-protection.md)) identity-guard refuses writes to the programs itself, in place of fs-verity, and Enterprise Linux 8 |
| 4d | Updates by packages | ([packaged-sums.md](packaged-sums.md)) The package of a program brings its new checksum |
| 5 | Release 0.1.0 | ([acceptance.md](acceptance.md)) The whole in a real lab, as below, and then the release |
| Later | | Metrics for Prometheus |

## What it is for

First of all an OpenStack: on each virtual machine the metadata service is closed to everyone, `root` included, except to a few programs that have a reason to ask, such as the agent plugin of SPIRE with its own user. More general features are welcome where they cost little, and do not come before this.

## Why in this order

- Stage 1 comes first because nobody can tell today which programs need a grant, until they stop working.
- Stage 2 comes before stage 3 because every change to the tables needs a way to upgrade them once the policy outlives the service.
- Enterprise Linux 9 was tried during stage 1, as its kernel 5.14 is older than the 6.1 that we ask for. Its kernel has all the hooks, `bpf` is active without a boot parameter, and the rpm works on Rocky Linux 9. The design need not change. Still to try in stage 4: SELinux on version 9, which was off on that machine, and io_uring, which the distribution has switched off.

## Before 0.1.0 is released

- All suites pass on every system of stage 4, from the packages and not from a build on the machine.
- Against a real metadata service, on virtual machines of an OpenStack: the agent works with its policy, over IPv4 and IPv6, `cloud-init` works without one, and everything else is refused.
- The machines are restarted, the service is killed and the packages are upgraded and removed while programs keep asking. No refused program gets through in any of these moments, except after a removal.
- A run of a night with load and such faults: no refusal missing, no memory growing, and the cost for other network traffic measured.

## The main risk

From stage 3 on, a policy that is wrong does not go away with the service. There has to be a way out that is tested, at boot too. The specification of stage 3 has a threat model of its own.

Each stage also raises the coverage of the tests, towards 80%.
