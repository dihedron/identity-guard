"""Shows that the judge of the night fails for each thing that it has to find.

  python3 test/lab/openstack/night_test.py
"""
import contextlib
import io
import pathlib
import tempfile

import night

BEGIN, END = 1_000_000, 1_000_000 + 8 * 3600
LANES = ("allowed", "open", "denied-root", "denied-nobody", "denied-spire", "denied-probe", "denied-write", "packaged")


def judged(change=lambda folder: None):
    """What the judge says of a good night of eight hours, after a change to its logs."""
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        (folder / "g").mkdir()
        (folder / "faults").write_text(f"{BEGIN} all night begin seed=1\n{BEGIN + 9000} g hard begin\n{BEGIN + 9100} g hard end\n"
                                       f"{BEGIN + 5000} g update begin\n{BEGIN + 5003} g update end\n"
                                       f"{BEGIN + 12000} g broken begin\n{BEGIN + 12030} g broken end\n{END} all night end\n")
        times = [t for t in range(BEGIN + 60, END, 60) if not BEGIN + 9000 < t < BEGIN + 9200]
        for lane in LANES:
            counts = "0 590 0" if "denied" in lane else "580 0 10"
            (folder / f"g/night-{lane}.log").write_text("".join(f"{t} tcp,127.0.0.2:18080 {counts}\n" for t in times
                                                                if lane != "packaged" or not BEGIN + 5000 < t < BEGIN + 5100))
        (folder / "g/night-memory.log").write_text("".join(f"{t} 20000 50 4000000 40\n" for t in times))
        (folder / "g/errors").write_text(f"{BEGIN + 12010}.5 g identity-guard: level=ERROR the last good one is used\n")
        (folder / "g/agent").write_text(f"{BEGIN - 50}.1 g spire-agent: operation not permitted\n{BEGIN + 600}.5 g spire-agent: Node attestation was successful\n")
        (folder / "g/cost").write_text("with-before tcp 50000\n")
        change(folder)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            failed = night.main(folder, "g")
        return failed, out.getvalue()


def add(name, line):
    def change(folder):
        with open(folder / name, "a") as f:
            f.write(line + "\n")
    return change


def edit(name, keep):
    def change(folder):
        path = folder / name
        path.write_text("".join(new + "\n" for line in path.read_text().splitlines() if (new := keep(line))))
    return change


failed, out = judged()
assert not failed, out
late = BEGIN + 7 * 3600
for want, change in {
    "WRONG": add("g/night-denied-root.log", f"WRONG {BEGIN + 70} tcp,127.0.0.2:18080 connected"),
    "silent": edit("g/night-open.log", lambda l: l if not BEGIN + 3000 < int(l.split()[0]) < BEGIN + 3200 else ""),
    "mostly without an answer": edit("g/night-allowed.log", lambda l: l.replace("580 0 10", "10 0 580")),
    "asked nothing": edit("g/night-denied-spire.log", lambda l: ""),
    "not 8": lambda folder: (folder / "g/night-open.log").unlink(),
    "grew: tables": edit("g/night-memory.log", lambda l: l.replace("4000000", "5000000") if int(l.split()[0]) > late else l),
    "no measure": edit("g/night-memory.log", lambda l: ""),
    "in the log": add("g/errors", f"{BEGIN + 20000}.1 g identity-guard: level=ERROR something"),
    "SPIRE Agent was refused": add("g/agent", f"{BEGIN + 700}.1 g spire-agent: connect: operation not permitted"),
    "never got an identity": edit("g/agent", lambda l: l if "not permitted" in l else ""),
    "it stopped": add("stop", "1 g: not active after kill"),
}.items():
    failed, out = judged(change)
    assert failed, want
    assert want in out, (want, out)
print("the judge finds what it has to find")
