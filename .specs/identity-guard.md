# identity-guard: who may reach the metadata service

- **Status:** Written on 2027-01-01 from the imported code, which had no specification. It says what the program does, not what it should do. Wishes are in [roadmap.md](roadmap.md)
- **Related specs:** [destinations.md](destinations.md)

## 1. Goal

A cloud machine finds its configuration, and often credentials, at a fixed address: `169.254.169.254`. Every process on the machine can ask there. identity-guard lets in only the processes of chosen users that run chosen programs.

It is made for OpenStack first: there the agent plugin of SPIRE reads the token that proves which machine it is from the metadata service, and no other program should be able to. The same works for any other address that only a few programs may reach.

All addresses that the configuration does not name stay as they are. It is not a firewall that closes everything by default.

The kernel decides, in LSM hooks that eBPF programs attach to. There is no proxy, no redirection and no look at the content: an allowed program talks to the real service, and a refused one gets `EPERM`.

Not here: a general firewall, rules about HTTP methods or paths, and protection against an administrator of the machine.

## 2. The policy

| Rule | |
| --- | --- |
| Destination | Addresses of IPv4 and IPv6, and the TCP ports for those with a grant: a list, or any |
| Grant | A user, a program and a destination. What is not granted is refused, and an address of a destination without grants is closed to everybody |
| User | The real and the effective UID of the process are both that of the user. `root` has no exception |
| Program | The file that the process runs, known by its device and inode |
| Another port at a protected address | Refused to everybody |
| Anything but TCP at a protected address, where a hook sees the address | Refused to everybody |
| Other addresses | Not touched |
| An address as IPv4 in IPv6 (`::ffff:a.b.c.d`) | The same as the address |
| A link-local address | Protected on every interface |

The check is made of the process that acts, at each operation. Who opened the connection does not count: a connection that is passed on is checked again in the hands of who gets it.

## 3. The configuration

YAML, one document. An unknown field, a field that comes twice or a second document is an error.

| Field | Default | Rule |
| --- | --- | --- |
| `mode` | `enforce` | `enforce`, or `observe`, which refuses nothing ([visibility.md](visibility.md)); not with `strict` of io_uring |
| `destinations.NAME.addresses` | | Of one machine each; no zone, and no IPv4 in IPv6 |
| `destinations.NAME.tcp` | | Ports from 1 to 65535, or `any`. No address has the same port twice |
| `io_uring.mode` | `compatible` | `compatible`, `audit` or `strict` (section 6) |
| `executables.NAME.path` | | Absolute and clean; no path twice |
| `executables.NAME.sha256` | | 64 hexadecimal digits |
| `users.NAME.PROGRAM` | | A list of names from `destinations`, none twice, at least one |

- Every executable is granted to somebody.
- At most 256 addresses, and 16384 grants, counted for each user, program, address and port.
- `target`, which was once the only destination, is an error that says what to write.
- Two users with the same UID are refused.
- Users are looked up in `/etc/passwd`, once, at the start: the program is static and asks no directory service.

## 4. What is verified at the start

Everything is verified before anything is loaded; one failure stops the start.

1. The configuration and each program are opened without following a symbolic link. They, and every directory above them, belong to root, and neither group nor others can write them.
2. A program is a regular ELF file, executable, with one link and without setuid or setgid.
3. fs-verity is on for it, so that its content cannot change any more.
4. Its SHA-256 is that of the configuration.
5. `stat` gives the device number that the kernel has for its mount. btrfs does not, and is refused.

The files stay open while the policy is in force, so that no other file can get their inodes.

## 5. In the kernel

| Hook | What it checks |
| --- | --- |
| `socket_connect` | The address asked for |
| `socket_sendmsg` | The peer of the connection, and the address given with the message (TCP Fast Open) |
| `socket_recvmsg` | The peer of the connection |
| `file_receive` | The peer, when a process gets a socket from another one |
| `file_permission` | The peer, at each read and write of a socket as a file (`sendfile`, `splice`) |

- A refusal of another LSM before this one stands.
- If the kernel cannot read what the decision needs, the operation is refused.
- The maps with the policy are frozen before the programs are attached.
- The programs are not pinned: the policy ends with the process.

| Map | Key | Value |
| --- | --- | --- |
| `settings` | 0 | Whether it only observes |
| `protected`, `allowed` | | The addresses and the grants ([destinations.md](destinations.md)) |
| `refusals`, `refused`, `refusal_events` | | For the log only ([visibility.md](visibility.md)) |

`internal/guard` has the same layouts in Go. `TestMapABI` and `TestObjectABI` compare them.

## 6. io_uring

Plain io_uring goes through the hooks of section 5. Two of its features let the kernel work for a process in another way: polling by a thread of the kernel (SQPOLL), and credentials that were registered before.

| Mode | New SQPOLL rings, and use of registered credentials, on the whole host |
| --- | --- |
| `compatible` | Not looked at: the two extra programs are not loaded |
| `audit` | Reported |
| `strict` | Refused, and reported |

Of the reports at most ten in five seconds are in the log, and the counters are complete. `audit` and `strict` do not start on a kernel without the hooks.

## 7. The command line

| Command | |
| --- | --- |
| `identity-guard config check [--config FILE]` | Sections 3 and 4, and nothing is loaded. As root |
| `identity-guard service start [--config FILE]` | The same, then the policy is in force until `SIGINT` or `SIGTERM` |
| `identity-guard version [-v] [-u]` | As in the other programs of this family |

The status is 0 for success, 1 for a failure and 3 for a wrong command line.

## 8. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| A program of any user asks for the credentials of the machine, for example after a flaw in a web application | No grant, no connection | Programs that have a grant |
| A granted program is replaced or changed | Inode, fs-verity, SHA-256, and directories of root | What the program loads at run time: use static programs |
| A connection is passed on to another process | The process that uses it is checked | Data that a granted program passes on |
| A granted program is made to do somebody else's work | Nothing | Grants only for small programs made for the purpose, never for a shell or an interpreter |
| The service is stopped or fails | systemd starts it again | No protection meanwhile, nor before it starts |
| The machine has the service at another address too | The manual lists those of the large clouds | An address that is not in the configuration |
| An administrator of the machine | Nothing | Root can take the policy away |
| Ways in the kernel that pass by these hooks | The lab tries those of sections 5 and 6 | Others; a firewall beside it is no luxury |

## 9. Tests

- `make test`: the configuration, the checksum, the reports, and that the compiled policy has the programs, maps and layouts that the loader expects.
- `make check-bpf`: the compiled policy is what its source gives.
- `make lab`: on a virtual machine, users and programs against listeners on its own addresses, of IPv4 and IPv6: connections, Fast Open, reads and writes, `sendfile`, `splice`, sockets that are inherited or passed on, IPv4 in IPv6, all ports; and the three modes of io_uring.

The imported code says that its tests were never run on a live kernel. They were on 2027-01-01, unchanged, on Debian 13 with the kernel 6.12: both suites passed.

## 10. What changed with the import

The code was imported as `metadata-guard`. The checks are as they were, and so were the policy and the configuration until the stages of the roadmap. New are the command line (section 7), the log in `log/slog`, the path `/usr/bin` and the packages.
