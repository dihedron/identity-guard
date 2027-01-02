"""Judges the logs of the night, which night-check.sh has fetched.

  python3 night.py FOLDER GUEST...

It ends with 1 if something of section 4 of .specs/acceptance.md is not as it has to be.
"""
import collections
import pathlib
import statistics
import sys

SLACK = 150  # seconds after a restart until all programs have written a line again


def read_faults(path):
    """The faults of each guest as (kind, begin, end). One that runs has no end yet."""
    faults, open_ = collections.defaultdict(list), {}
    for line in path.read_text().splitlines():
        when, guest, kind, what = line.split()[:4]
        if what == "begin":
            open_[guest, kind] = float(when)
        elif (guest, kind) in open_:
            faults[guest].append((kind, open_.pop((guest, kind)), float(when)))
    for (guest, kind), begin in open_.items():
        faults[guest].append((kind, begin, float("inf")))
    return faults


def read_lines(path, begin):
    """The lines of a minute of each target, and those with a wrong answer, since the night began."""
    minutes, wrong = collections.defaultdict(list), []
    for line in path.read_text(errors="replace").splitlines():
        words = line.strip("\0").split()
        if words[:1] == ["WRONG"]:
            if int(words[1]) >= begin:
                wrong.append(line)
        elif len(words) == 5 and words[0].isdigit() and int(words[0]) >= begin:
            minutes[words[1]].append((int(words[0]), *map(int, words[2:])))
    return minutes, wrong


def silences(minutes, restarts):
    """The times without a line that no restart explains."""
    times = [m[0] for m in minutes]
    return [(a, b) for a, b in zip(times, times[1:])
            if b - a > 75 and not any(begin < b and a < end + SLACK for _, begin, end in restarts)]


def grown(memory, begin):
    """What grew by more than a tenth between the second hour and the last one."""
    last = memory[-1][0]
    if last - begin < 3 * 3600:
        return []
    second = [m for m in memory if 3600 <= m[0] - begin < 7200]
    end = [m for m in memory if last - m[0] < 3600]
    return [f"{name}: {a:.0f}, then {b:.0f}" for name, i in (("the service, KiB", 1), ("tables, bytes", 3), ("things in the kernel", 4))
            if (a := statistics.median(m[i] for m in second)) * 1.1 < (b := statistics.median(m[i] for m in end))]


def judge(folder, guest, faults, begin):
    """Prints what a guest did, and returns what is wrong."""
    bad = []
    mine = faults[guest]
    restarts = [f for f in mine if f[0] in ("soft", "hard")]
    print(f"{guest}: {len(mine)} faults: " + ", ".join(f"{n} {k}" for k, n in sorted(collections.Counter(f[0] for f in mine).items())))
    logs = sorted((folder / guest).glob("night-*.log"))
    asking = [p for p in logs if p.stem not in ("night-listen", "night-memory")]
    if len(asking) != 8:
        bad.append(f"{len(asking)} logs of programs that ask, not 8")
    updates = [f for f in mine if f[0] in ("update", "sums")]  # they restart one program
    for path in asking:
        minutes, wrong = read_lines(path, begin)
        bad += [f"{path.stem}: {line}" for line in wrong[:5]]
        if not minutes:
            bad.append(f"{path.stem}: asked nothing")
        total = [sum(m[i] for lines in minutes.values() for m in lines) for i in (1, 2, 3)]
        print(f"  {path.stem:22} connected {total[0]:9} refused {total[1]:9} no answer {total[2]:7}  wrong {len(wrong)}")
        for target, lines in minutes.items():
            bad += [f"{path.stem} {target}: silent from {a} to {b}" for a, b in silences(lines, restarts + updates * (path.stem == "night-packaged"))]
            if "denied" not in path.stem and sum(m[1] for m in lines) < sum(m[3] for m in lines):
                bad.append(f"{path.stem} {target}: mostly without an answer")
    memory = [tuple(map(int, line.split())) for line in (folder / guest / "night-memory.log").read_text(errors="replace").replace("\0", "").splitlines() if len(line.split()) == 5]
    memory = [m for m in memory if m[0] >= begin]
    if not memory:
        bad.append("no measure of the memory")
    else:
        for name, i in (("service KiB", 1), ("tables bytes", 3), ("things", 4)):
            values = [m[i] for m in memory]
            print(f"  {name:22} first {values[0]}, median {statistics.median(values):.0f}, highest {max(values)}, last {values[-1]}")
        bad += [f"grew: {g}" for g in grown(memory, begin)]
    # a broken configuration is an error in the log; everything else is not explained
    for line in (folder / guest / "errors").read_text(errors="replace").splitlines():
        when = float(line.split()[0])
        if when >= begin and not any(k in ("broken", "kill") and b - 2 <= when <= e + 5 for k, b, e in mine):
            bad.append(f"in the log: {line[:200]}")
    # SPIRE Agent, whose plugin has a policy: it is never refused, and it did get its identity
    agent = [line for line in (folder / guest / "agent").read_text(errors="replace").splitlines() if float(line.split()[0]) >= begin]
    refused = [line for line in agent if "not permitted" in line]
    print(f"  {'SPIRE Agent':22} identities {len(agent) - len(refused)}, refused {len(refused)}")
    bad += [f"SPIRE Agent was refused: {line[:200]}" for line in refused[:5]]
    if len(agent) == len(refused):
        bad.append("SPIRE Agent never got an identity")
    cost = collections.defaultdict(list)
    for line in (folder / guest / "cost").read_text().splitlines():
        name, proto, value = line.split()
        cost[proto, name].append(int(value))
    for (proto, name), values in sorted(cost.items()):
        print(f"  {proto} {name:18} {statistics.median(values) / 1000:.1f} µs")
    return bad


def main(folder, *guests):
    folder = pathlib.Path(folder)
    faults = read_faults(folder / "faults")
    begin = next(b for k, b, _ in faults["all"] if k == "night")
    failed = (folder / "stop").exists()
    if failed:
        print("it stopped:", (folder / "stop").read_text().strip())
    for guest in guests:
        for line in judge(folder, guest, faults, begin):
            failed = True
            print("  FAILED", line)
    print("failed" if failed else "as it has to be")
    return failed


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
