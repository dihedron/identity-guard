# The acceptance in a cloud

These scripts do what [.specs/acceptance.md](../../../.specs/acceptance.md) asks for: guests
of a real OpenStack, in which SPIRE Agent proves who it is with a token from the metadata
service, and identity-guard lets only the agent plugin of openstack-spiffe ask for it.

They need LXD with a virtual machine `devstack` in the project `devstack`, which the recipe
`devstack` of sidera's module library makes. They change the configuration of its Nova, and
add users, a network and images, all called `identity-guard`. **Take a snapshot first**;
`up.sh` refuses to start without it:

```sh
lxc --project devstack snapshot devstack before-identity-guard
```

## What they need in `build/openstack`

git ignores the folder. It gets the keys and passwords of the lab too.

| File | What it is |
| --- | --- |
| `packages/` | `openstack-spire-issuer`, `openstack-server-plugin` and `openstack-agent-plugin` of openstack-spiffe, as `.deb` and `.rpm`, and the archive `spire-VERSION-linux-amd64-musl.tar.gz` of SPIRE. Check the signatures and the checksums of both |
| `spire.version` | the version of SPIRE, without `v` |
| `images/` | the cloud images of the distributions, in the format qcow2: `debian-13.qcow2`, `ubuntu-26.04.img`, `alma-9.qcow2`, `rocky-8.qcow2`, `rocky-10.qcow2`. Ubuntu 24.04 is an image that the DevStack has |

`make snapshot` makes the packages of identity-guard in `dist/`, and `test/lab/lab.sh` the
program `build/client`.

## The order

```sh
test/lab/openstack/up.sh                              # the issuer, SPIRE Server, Nova
test/lab/openstack/guest.sh alma9 alma-9 drive        # a guest with a configuration drive
export SIDERA=/usr/bin/sidera LIBRARY=/path/to/sidera-module-library
test/lab/openstack/check.sh alma9                     # checks 1 to 4 and 6 to 9
test/lab/openstack/image.sh alma9                     # check 5: an image of the guest
test/lab/openstack/delete.sh alma9
test/lab/openstack/down.sh                            # everything away, Nova as it was
```

A guest has 2 GiB of memory: three at a time are enough for a DevStack with 16 GiB.
`guard.sh` installs identity-guard with the module of sidera's library, and the policies of
`metadata.yaml` or `names.yaml`.
