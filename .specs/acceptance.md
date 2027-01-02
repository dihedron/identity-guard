# Stage 5: the test in a real OpenStack, and release 0.1.0

- **Status:** Approved, 2027-01-01. Comes after UDP ([udp.md](udp.md))
- **Related specs:** [roadmap.md](roadmap.md), [persistence.md](persistence.md), [systems.md](systems.md)

## 1. Goal

The lab so far has an address where nobody listens, and a client of our own. Before 0.1.0 is released, identity-guard does its work against a real metadata service, with the program that it was made for: the agent plugin of SPIRE. It holds for a night under load and faults.

## 2. The lab

| Part | Where |
| --- | --- |
| OpenStack | The DevStack that is the reference for `sidera-openstack-plugin`: release 2026.2, with OVN, a private network with IPv4 and IPv6, 8 processors and 16 GiB |
| SPIRE Server and `openstack-spire-issuer` | One more virtual machine of LXD, beside the DevStack |
| Guests | Virtual machines of the DevStack: Debian 13, Ubuntu 24.04 and 26.04, AlmaLinux 9, Rocky Linux 10, each from the cloud image of its distribution |
| In each guest | SPIRE Agent with its own user `spire` and the released `openstack-agent-plugin` 0.1.1, and identity-guard from its package, set up by the module `identity-guard` of sidera's library |

The DevStack has room for about three guests of 1.5 GiB at a time, so the five run in two groups.

Nova has to be told where the issuer is. That changes the configuration of the DevStack (the `vendordata` settings of Nova, and a user for them in Keystone). A snapshot is taken first. At the end the settings and the user are removed, and the snapshot is deleted only after the DevStack was seen to work as before. The machine itself is never deleted.

The scripts are in `test/lab/openstack/`, and create and delete only what carries their own name.

## 3. What has to hold

On each of the five systems, unless the line says otherwise:

| | Check |
| --- | --- |
| 1 | In `observe`, the log names the programs that ask, the plugin among them, and nothing is refused |
| 2 | In `enforce`, SPIRE Agent gets its identity through the plugin: at its first start, and again after its data is removed |
| 3 | `root`, `spire` with another program, and another user with the plugin are refused, each with a line in the log |
| 4 | The same over IPv6, at `fe80::a9fe:a9fe`. If this OpenStack does not answer there, the refusals are still checked, and the manual says what was not tried |
| 5 | A new machine from an image with identity-guard in it: with a configuration drive, where the address is closed from the beginning, and without one, with `identity-guard-first-boot`. Both times `cloud-init` ends without an error and the SSH key is there. On Ubuntu 26.04 and AlmaLinux 9 |
| 6 | After a soft and a hard restart `cloud-init` ends without an error, has no policy, and is not in the log as refused |
| 7 | An upgrade of the package leaves the policy in force. After the removal everybody gets through, and nothing is left |
| 8 | Other traffic works: names, time, the repositories of the distribution, SSH |
| 9 | Over UDP the metadata address is refused to everybody, as nobody has a policy for it there. In a second configuration a DNS server of the lab is a protected address: everyone looks up names there with UDP, and the other ports are refused |

### What came out

On 2027-01-01 all nine checks passed on the five systems, the fifth on AlmaLinux 9 and Ubuntu 26.04, with commit `3e7dd22`.

- The metadata service of this DevStack answers over IPv6 too, so check 4 is complete.
- For check 9 the protected DNS server was `1.1.1.1`, and not one of the lab.
- In check 3 the other users had a copy of our client, and not of the plugin. For identity-guard both are programs with a policy.
- A short rehearsal of the night found a fault that no other test had seen. The service did not notice that the old policies were gone, because the question needed a right that it does not have, and so each change took five seconds more and logged an error. The suites had started it as `root` with all rights. It is fixed, the suite of the package looks for errors in the log now, and all checks were repeated after that.
- While the DevStack copied images its disk was busy for minutes. Some checks gave up waiting then, and passed when nothing ran beside them.

On 2027-01-02 the checks were repeated with the program of the release, which refuses writes and takes sums from packages, and with Rocky Linux 8 as a sixth system.

- **All functional checks passed** on Debian 13, Ubuntu 24.04, Rocky Linux 8 and 10, and AlmaLinux 9. New machines from an image passed on AlmaLinux 9 with a configuration drive and without, and on Rocky Linux 8 with one.
- **The plugin of SPIRE Agent from a package** (`package.sh`) passed on Debian 13 and Rocky Linux 10: it was updated while the agent ran, by a package that knows identity-guard and by one that does not.
- **Not repeated when 0.1.0 was tagged:** Ubuntu 26.04, and the image without a drive on Rocky Linux 8. The disk of the DevStack was full, with the copies that Nova keeps of deleted images. Ubuntu 26.04 had passed everything the day before with `3e7dd22`, and was one of the guests of the night. The image on Rocky Linux 8 is new here. All suites of `make lab` had passed with the program of the release on all six systems.
- **Two suites of `make lab` failed in a later run** on the same busy disk, `package` on Debian 13 and `updates` on Rocky Linux 8. In a repetition `dpkg` stood still for up to 132 seconds before any script of the package ran, and the suites have a limit of 300 seconds. The suite `package` then passed 18 times out of 18.

## 4. The night

Eight hours on three guests: Rocky Linux 8 with the oldest kernel, Ubuntu 26.04 with the newest, and Debian 13. It is checked every hour.

- **Load.** The allowed program and the refused ones ask all the time, over IPv4 and IPv6, with TCP and with UDP, while other connections are opened and closed beside them. One more program tries all the time to write to an allowed one, and the program of a package asks with the sum that its package brings.
- **Faults,** at random moments and from a seed that is in the log: the service is killed, stopped and started; the configuration is changed to another good one and to a broken one; the package is installed again; the package of the other program brings a new version, with scripts that know identity-guard and without; the guest is restarted softly and hard; the metadata service of the DevStack is stopped for a minute.

It has passed if:

- no program that has no policy ever got an answer or a connection;
- nobody ever wrote to an allowed program;
- the allowed program was never refused. That the metadata service does not answer is counted apart, as it is not a refusal;
- the memory of the service and of its tables in the kernel does not grow from the second hour to the last;
- the service is in force at the end, and the log has no error that the faults do not explain.

The cost for other traffic is measured before and after, not during the load: the time to open a connection, with and without the policy.

A failure of the product stops the night. It is fixed and the night is repeated in full. A failure of the lab is repaired, and the time lost is added.

### What came out

On 2027-01-02 the guard made no mistake, but one thing was not tested, so this is not yet the night that the section asks for. Product: commit `fb40ecf`.

- **Two parts.** The faults ran from 00:57 to 07:16 and from 07:21 to 09:51, about 8 hours and 50 minutes. In the five minutes between them the load went on without faults: the daily update of Ubuntu held the lock of `dpkg`, and the package could not be installed. That update is switched off on the guests now.
- **Result.** 791 faults: 257 on Rocky Linux 8, 262 on Ubuntu 26.04, 272 on Debian 13. The programs without a policy asked about 35 million times and never got through. About 5.2 million attempts to write to an allowed program were refused. The allowed programs of the test were never refused. Neither the memory of the service nor its tables grew.
- **Cost for other traffic** (median of a connection or an exchange, measured after the load, with and without the guard): TCP 104.8 and 99.4 µs on Rocky Linux 8, 116.8 and 105.4 on Ubuntu, 93.4 and 91.1 on Debian; UDP 25.4 and 21.2, 24.4 and 21.6, 27.8 and 25.2.
- **Not tested: the plugin of SPIRE Agent as an allowed program.** The agent ran copies of the plugin at other paths than the one of the policy. The guard refused them all night, as it has to. The judge did not look at the agent, and said that all was well. Now the agent runs the plugin of the policy and proves who it is every ten minutes, and the judge fails if it is refused or never gets an identity.
- **One silence, explained.** In the pause the update of `systemd` on Ubuntu restarted the program that tries to write, twice within 20 seconds. It writes a line each minute, so one line is missing.
- **Earlier tries of the same night** stopped because of the lab: a script removed its own route at its second run; Nova did not answer while the disk of the host was busy; a program was started some milliseconds before its new sum was in force over UDP; wrong answers of an earlier try were counted again.

After the correction a run of 45 minutes, with the pauses between the faults six times shorter, passed on the same guests: 268 faults, no wrong answer, and SPIRE Agent got its identity 49 times and was never refused.

## 5. Threat model

| What can go wrong | What is done |
| --- | --- |
| The test passes because nothing asked | Each check first shows that the same request gets through without the policy. The night counts requests, and fails if a guest made none in a minute when it was up |
| The night hides a short gap behind a restart | The refused programs ask from a unit that starts before the network, as in `test/lab/boot.sh`, and write down every answer |
| The lab damages the DevStack | The snapshot, and names of our own for all that is created |
| Passwords of the lab get into Git or the log | They are made at each run, and stay in a folder that Git ignores. `make secrets` runs before each commit |
| Tokens of the metadata service get into the log | The clients write down the status of an answer, never its text |

## 6. The release

When sections 3 and 4 have passed:

1. The README and the manual say what was tried, and where.
2. Tag 0.1.0. The workflow builds, signs and publishes it.
3. The published packages are verified with the public key and installed on one guest.
4. The module in the library is released after that, as 0.22.0, tried once with the published package.

## 7. Decisions

1. The DevStack is changed for the time of the test, with a snapshot, and put back.
2. SPIRE Server and the issuer share one machine. Their own project tests them apart and doubled.
3. The checks of section 3 run on all five systems, the night on three.
4. The night lasts eight hours.
5. If this OpenStack has no metadata service over IPv6, 0.1.0 is released all the same, and says so.
6. UDP is built before it, and is part of it.
