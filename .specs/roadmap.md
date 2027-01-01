# Roadmap

- **Status:** Approved, 2027-01-01. Each release gets a specification of its own, which is approved before it is built
- **Related specs:** [identity-guard.md](identity-guard.md), [visibility.md](visibility.md), [multi-destination.md](multi-destination.md)

| Release | Goal | What is in it |
| --- | --- | --- |
| 0.1.0 | See what it does | [visibility.md](visibility.md): refusals in the log, a mode that only observes, the compiled policy inside the program, systemd knows when the policy is in force, and an error on file systems where a grant would never match |
| 0.2.0 | Cover every address | IPv6, and grants for a user, a program, a destination and a port. TCP only. The configuration changes, and the old one is not read any more ([multi-destination.md](multi-destination.md), without UDP) |
| 0.3.0 | No gaps | The policy stays in the kernel when the service stops, fails or starts again. A change goes into force without a gap. It is there before the network is, at boot. `policy show` and `policy remove` |
| 0.4.0 | More systems, and an easier setup | Ubuntu 26.04, Enterprise Linux 9 and 10 and arm64 in the lab. Programs that load shared libraries are refused, unless the configuration allows it. A module of sidera's library that installs it, seals the programs and writes the configuration |
| Later | | UDP, metrics for Prometheus |

## Why in this order

- 0.1.0 comes first because nobody can tell today which programs need a grant, until they stop working.
- 0.2.0 comes before 0.3.0 because every change to the tables needs a way to upgrade them once the policy outlives the service.
- Enterprise Linux 9 has the kernel 5.14, which is older than the 6.1 that we ask for. It is tried in the lab during 0.1.0, as the result may change the design.

## The main risk

From 0.3.0 on, a policy that is wrong does not go away with the service. There has to be a way out that is tested, at boot too. The specification of 0.3.0 has a threat model of its own.

Each release also raises the coverage of the tests, towards 80%.
