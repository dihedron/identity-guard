# Stage 1: see what it does

- **Status:** Approved and built, 2027-01-01
- **Related specs:** [roadmap.md](roadmap.md), [identity-guard.md](identity-guard.md)

## 1. Goal

Whoever runs identity-guard learns from the log who is refused, and can learn it before anybody is refused. The rules about who gets in do not change.

Not here: more addresses (stage 2), and a policy that outlives the service (stage 3).

## 2. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | `mode: enforce` or `mode: observe`, for the whole policy. The default is `enforce` | A guard that only watches has to be somebody's choice |
| 2 | With `observe`, `io_uring.mode: strict` is an error | One of the two would not mean what it says |
| 3 | The same refusal is reported at once, and then with the summary of each minute, with its count. One program of one user gets at most ten lines a time, and all together a hundred | A program that tries in a loop must not hide the others, nor fill the journal |
| 4 | The compiled policy is committed to Git and embedded in the program. The option `--bpf-object` goes away | The two always match, and one file less has to be protected. `go build` works without clang |
| 5 | The types of the kernel come from a short header that we write, with the few fields that we use, and no longer from the kernel of the machine that builds | The same source gives the same object everywhere, and CI can prove it |
| 6 | `bpf/guard.bpf.c` is under `GPL-2.0-only OR AGPL-3.0-only` | It becomes part of the program, and the GPL 2 alone does not go together with the AGPL 3. Only the author can decide this |

## 3. Refusals in the log

```
level=WARN msg=refused user=www-data uid=33 program=/usr/bin/curl pid=4211 target=169.254.169.254:80 reason="no policy" count=1
```

| Field | Where it comes from |
| --- | --- |
| `uid`, and `euid` if it differs | The kernel. `user` is the name in `/etc/passwd`, if there is one |
| `program` | `/proc/PID/exe`, if it is still the file that the kernel refused (the same device and inode). Otherwise the name of the file as the kernel has it, without a directory |
| `pid` | The process of the first refusal in this report |
| `target` | The address and port that were asked for, or those of the peer |
| `count` | How many since the last report of the same refusal |

Refusals are the same if the program, both users, the target and the reason are.

| Reason | |
| --- | --- |
| `no policy` | This user may not use this program here |
| `port` | Another port than the one of the configuration |
| `not TCP` | |
| `real and effective user differ` | |
| `not known` | The kernel could not read what the decision needs |

Each minute in which something was refused ends with a line that has the totals: refusals, and reports that were lost because there were too many.

In the kernel a table with a fixed size holds the refusals of late, and a ring buffer takes the reports to the program. When either is full, reports are lost and counted. **The decision never depends on them.**

What is allowed is not reported, and costs nothing more than today.

## 4. The mode that observes

- What would be refused is let through, and reported as `msg="would be refused"`, with the fields of section 3.
- The checks at the start are the same: a wrong checksum is an error here too.
- The start says, as a warning, that nothing is refused.
- A refusal of another security module stands, as always.

The manual gets a chapter for it: observe for some days and one restart of the machine, write policies for what is right, then enforce.

## 5. The policy inside the program

- `make bpf` compiles it in a container with a pinned version of clang, and writes `internal/guard/guard.bpf.o`, without debugging sections.
- CI compiles it again and fails if the bytes differ from what is committed. Nobody has to trust a binary in Git.
- The packages no longer have `/usr/lib/identity-guard/guard.bpf.o`.
- It is the same object on x86-64 and arm64.

## 6. systemd

- `Type=notify`: the program says `READY=1` when the policy is attached. Units that come `After=identity-guard.service` then find it in force.
- The unit drops the rights that it does not need. The lab finds the smallest set of capabilities that works; reading `/proc/PID/exe` needs `CAP_SYS_PTRACE`.

## 7. File systems where a grant never matches

On btrfs, `stat` gives the device number of a subvolume, and the kernel's own number is another one. A grant is accepted today and never matches, so the program is refused without a word.

The start compares the number of `stat` with the one that `/proc/self/mountinfo` has for the same mount, and refuses the program if they differ. To take the number of `mountinfo` instead would be wrong: inode numbers are unique in one subvolume only, so another file could have the same pair.

The README and the manual stop naming btrfs as a choice.

## 8. Threat model

| Threat | What is done |
| --- | --- |
| A process floods the log | A limit for the lines of one program and of all, tables and buffer of a fixed size, and a count of what was lost |
| A process hides its refusal behind a flood of others | Reports can be lost, and the total says so. The refusal itself stands |
| A program or a user has a name that forges lines of the log | `log/slog` quotes it. The program is named by the kernel or by `/proc`, never by the name that a process gives itself |
| `/proc/PID/exe` is another program by now | Its device and inode are compared with those that were refused |
| `observe` is forgotten, and nothing is protected | A warning at the start, and different words in every report |
| A different policy is committed as a binary | CI compiles it from the source and compares the bytes |
| The log tells too much | Users, programs and the target are in it; never what goes over the connection |

## 9. Tests

- Without the kernel: the configuration, the reports from bytes (with a fuzz target), the grouping, the name of the program, `mountinfo`, the message to systemd.
- In the lab, on Debian 13 and Ubuntu 24.04:
  - both suites as they are;
  - each reason of section 3, with the right user, program and count;
  - `observe`: everything that the suites expect to be refused gets through, and is reported;
  - a flood: the journal stays small, the total is right, and refusals stay refusals;
  - the deb from its installation to a refusal in the journal, and a unit that starts after it;
  - a program on btrfs is refused at the start.
- Enterprise Linux 9 once, by hand, to learn whether the hooks are there. The result goes into the roadmap.
- The code that is new or changed is covered to 80%.

## 10. What changes for a user

`--bpf-object` is gone, and `mode` is new. A configuration of today goes on working.
