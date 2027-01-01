# Stage 4d: programs that a package updates

- **Status:** Proposed, 2027-01-01. Nothing of it is built
- **Related specs:** [roadmap.md](roadmap.md), [policies.md](policies.md), [persistence.md](persistence.md), [write-protection.md](write-protection.md)

## 1. Goal

When a package brings a new version of an allowed program, its checksum is another one, and the program is refused until somebody corrects the configuration. So each update needs two people, or two steps, at the same moment.

After this stage the package of the program brings the new checksum itself, and identity-guard takes it over. The administrator decides once which program of which package may do what. Nobody edits the configuration at an update, and no package does.

## 2. How it looks

The administrator writes the word `packaged` in the place of the sum:

```yaml
processes:
  agent: {path: /usr/bin/agent, sha256: packaged}
```

The package of the program has one more file, in the format of `sha256sum`:

```text
# /usr/lib/identity-guard/sums.d/agent
3f0c…  /usr/bin/agent
```

That is all. It can be made when the package is built: `sha256sum usr/bin/agent | sed 's|  |  /|'`.

## 3. Decisions

| # | Decision | Why |
| --- | --- | --- |
| 1 | The package only says what the sum of a path is. Which path may do what, and whether a program may load shared libraries, is in the configuration of the administrator | A package cannot give itself access. Its file has no effect unless the configuration says `packaged` for this path |
| 2 | `packaged` has to be written for each process. A sum in the configuration stays as strict as it is | Nobody gets the weaker check without having asked for it |
| 3 | The format is that of `sha256sum` | Every build can make it, and the names in the configuration do not have to be known to who makes the package |
| 4 | If two files have different sums for a path, the process is wrong, as with a wrong sum | To guess which one is right would be to accept both |
| 5 | systemd watches the directory, with a path unit, and then restarts the service | It works the same for deb and rpm, and for files that come without a package. Triggers of the package managers do not: the tool that builds our packages has none for rpm |
| 6 | The database of the package manager is not asked | rpm has the SHA-256 of each file there, and dpkg only MD5 |
| 7 | It goes into 0.1.0 | Without it every update of an allowed program is work by hand |

## 4. What happens at an update

1. The package manager replaces the program and the file in `sums.d`. The new program is another file, so it is refused. A process that still runs the old one keeps its policy.
2. `identity-guard-sums.path` sees the change and starts `identity-guard-sums.service`.
3. That one runs `identity-guard config check` until it succeeds, for a minute at most, as the package manager may still be at work. Then it does `systemctl try-restart identity-guard`.
4. The new policies come into force beside the old ones, without a gap, as at any change.

If the check does not succeed within the minute, the old policies stay, the new program stays refused, and the unit has failed, with the reason in the log.

A service that is stopped is not started. At boot nothing is special: the service reads the sums that are there.

The new program is refused for some seconds. If the package restarts its own service, that one should not ask too early. One line in its script after the installation, before its own restart, waits until the new sum is in force:

```sh
systemctl start identity-guard-sums.service 2>/dev/null || true
```

Without identity-guard on the machine the line does nothing, and neither does the file in `sums.d`.

## 5. Details

- `identity-guard-sums.path` belongs to our package, and is active whenever the service is. Nobody has to enable it.
- The files in `sums.d` and the directories above them have to belong to root, and nobody else may write them, as with the configuration. Names that begin with a dot, and those that package managers use meanwhile (`.dpkg-new`, `.dpkg-tmp`, and a name of rpm that ends in `;` and digits), are left out.
- They are read only if the configuration says `packaged` somewhere. A line that is not one of `sha256sum` is an error for each process with `packaged`, and for no other.
- `policy show` says that something has changed since if the sums have, too, and not only the configuration.
- `config check` prints an error that names the path, and the directory in which its sum is missing.
- The sum has to be that of the file as the package installs it. Tools that build packages may strip a program after the build, which changes it: compute the sum after that. The manual shows how for `debhelper`, `rpmbuild` and nFPM.
- The module of sidera's library takes `packaged` with `path`, as it stands for a sum.

## 6. Threat model

| Threat | What is done | What remains |
| --- | --- | --- |
| A package gives itself access | Decision 1 | |
| A package brings the sum of a program of another one | If both have one and they differ, there is no policy. All the files are in the log of the change | A package installed by root can do anything on the machine, and can replace the program as well |
| Something that runs as root replaces the program and writes a new sum | Nothing. This is what `packaged` gives up against a sum in the configuration, which has to be changed in a file that only the administrator has a reason to touch | The manual says so, and when to prefer which |
| A source of packages is taken over | The signatures of the package manager, which are not our part | The program in the package would get the access, as would any program from there that root runs |
| The package manager is interrupted between the two files | The check fails, and the old policies stay | The program is refused until the package is installed in full |
| Somebody fills the directory with files, or with big ones | Only root can. At most 1024 files of 64 KiB are read | |
| The service is restarted again and again | Several changes at one time are one restart, and the check comes first, so a wrong sum never stops the service | |

## 7. Tests

- Without the kernel: the format, with a fuzz target; no sum, one, two that are the same and two that differ; the names that are left out; owners and modes; a configuration without `packaged`, where the directory is not read; `policy show` after a change of a sum.
- In the lab, on the six systems, with a small deb or rpm made there, which has a program, its sum and a service of its own:
  - installed, updated, updated with a wrong sum, and removed. After the good update the program gets through without any command, and its own service was never refused when its script has the line of section 4;
  - another program is refused all the time, and an allowed one of the configuration is never refused;
  - an update while our service is stopped, and a restart of the machine after it;
  - the package manager killed in the middle.
- On the DevStack: the plugin of SPIRE comes as a package and is updated while the agent runs.
- The night: an update of a packaged program is one more of its faults.

## 8. Not in this stage

Signatures of the files in `sums.d`, which would need keys on each machine, and several sums for one path.
