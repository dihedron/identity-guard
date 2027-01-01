"""Says what each user may reach with each program, from the configuration alone.

Prints a line for each: the verdict, the user, the program, and an address and port.
It is a second opinion on the kernel: it shares no code with identity-guard.

    python3 model.py CONFIG
"""
import ipaddress
import itertools
import sys

import yaml

USERS = ["root", "nobody", "daemon"]
PROGRAMS = ["a", "b", "c", "unlisted"]
PLACES = [
    *(f"127.0.0.{n}" for n in range(1, 8)),
    *(f"[::ffff:127.0.0.{n}]" for n in (2, 3, 5)),
    "[::1]", "[fd00:6967::2]", "[fd00:6967::3]",
    "[fe80::a9fe:a9fe%ig0]", "[fe80::a9fe:a9fe%ig1]",
]
PORTS = [18079, 18080]


def plain(address):
    """The address without its interface, and IPv4 in its own form."""
    ip = ipaddress.ip_address(address.strip("[]").split("%")[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def verdict(config, user, program, address, port):
    places = [(name, place["ports"]) for name, all_places in config["destinations"].items()
              for place in all_places if plain(place["address"]) == plain(address)]
    if not places:
        return "allowed"
    actions = {p["action"] for p in config["policies"] for name, ports in places
               if p["destination"] == name
               and p["user"] in ("any", user) and p["process"] in ("any", program)
               and (ports == "any" or port in ports)}
    return "allowed" if actions == {"allow"} else "denied"


with open(sys.argv[1]) as f:
    config = yaml.safe_load(f)
for case in itertools.product(USERS, PROGRAMS, PLACES, PORTS):
    user, program, address, port = case
    print(verdict(config, *case), user, program, f"{address}:{port}")
