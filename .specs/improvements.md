# What to build next

- **Status:** Proposed, 2027-01-01. Nothing of it is built
- **Related specs:** [identity-guard.md](identity-guard.md), [multi-destination.md](multi-destination.md)

In the order in which I would do them. Each gets its details, and its threat model where the policy changes, before it is built.

| # | Item | Why |
| --- | --- | --- |
| 1 | **Report refusals.** Who was refused, with which program, in the log and as counters | Today a refused program gets `EPERM`, and nobody else learns of it. An attack and a forgotten grant both stay unseen |
| 2 | **A mode that only observes** the whole policy: what would be refused is reported, and let through | To find the programs that need a grant before the first day in force. `cloud-init` and the agent of the cloud are the usual ones |
| 3 | **Several addresses, and IPv6** ([multi-destination.md](multi-destination.md), without UDP at first) | AWS and OpenStack have the service at an IPv6 address too, which is open today |
| 4 | **Protection that outlives the process.** The policy is pinned in the kernel's BPF file system, and a restart takes it over; a command takes it away | Today every restart and every crash opens the door, and so does the time before the start |
| 5 | **systemd knows when the policy is in force** (`Type=notify`), and the unit has less rights | `Type=simple` says "started" before the policy is there, so what comes after it may be too early |
| 6 | **The compiled policy inside the program** | One file less to protect and to keep at the same version |
| 7 | **The same device number as the kernel, or a refusal at the start,** on file systems where the two differ, such as btrfs | There a grant is accepted and never matches: everything is refused, without a word |
| 8 | **Stronger identity of programs:** for a start, refuse ELF files that load libraries, unless the configuration allows it | The README asks for static programs, and nothing checks it |
| 9 | **More systems in the lab:** Ubuntu 26.04, Enterprise Linux 9 and 10, and arm64 | The program is for them too |
| 10 | **A module of sidera's library** that installs it, switches on fs-verity and writes the configuration | The steps by hand are many, and some need a restart |
