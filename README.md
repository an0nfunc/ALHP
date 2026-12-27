<div align="center">

<img src="assets/logo.svg" alt="ALHP logo" width="96" height="96">

# ALHP

Buildbot for Arch Linux repos with x86-64 feature levels, `-O3` and LTO

[![Builds up to date](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.alhp.dev%2Fstats&query=%24.latest&label=builds%20up%20to%20date&style=flat-square&color=success)](https://status.alhp.dev)
[![Builds in the queue](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.alhp.dev%2Fstats&query=%24.queued&label=in%20the%20queue&style=flat-square&color=informational)](https://status.alhp.dev)
[![Package status](https://img.shields.io/badge/package-status-informational?style=flat-square)](https://status.alhp.dev)
[![License: GPL](https://img.shields.io/badge/license-GPL-blue?style=flat-square)](https://somegit.dev/ALHP/ALHP.GO/src/branch/main/LICENSE)
[![Liberapay patrons](https://img.shields.io/liberapay/patrons/anonfunc.svg?logo=liberapay&style=flat-square)](https://liberapay.com/anonfunc/)
[![Sponsored by ITSH](https://img.shields.io/badge/sponsored%20by-ITSH-informational?style=flat-square)](https://itsh.dev)

[Quick start](#quick-start) · [How it works](#how-it-works) · [FAQ](#faq) · [Matrix](#matrix) ·
[Development](#development) · [Donations](#donations)

</div>

ALHP rebuilds the packages in Arch's `core`, `extra` and `multilib` for three
[x86-64 feature levels](https://en.wikipedia.org/wiki/X86-64#Microarchitecture_levels). Packages ALHP doesn't have come
from Arch.

| Level       | Adds, among others    | First Intel CPUs     | First AMD CPUs   |
|-------------|-----------------------|----------------------|------------------|
| `x86-64-v2` | SSE4.2, SSSE3, POPCNT | Nehalem (2008)\*     | Bulldozer (2011) |
| `x86-64-v3` | AVX2, BMI2, FMA       | Haswell (2013)\*     | Excavator (2015) |
| `x86-64-v4` | AVX-512               | Skylake-X (2017)\*\* | Zen 4 (2022)     |

\* Not the Pentium, Celeron and Atom models, they got it years later.\
\*\* Xeon and Core X only. Of the regular Core CPUs, mainly the 11th generation and some of the 10th have it, the 12th
dropped it again.

The table is only a rough guide, so always run the check below.

## Quick start

### 1. Check your system for support

> [!CAUTION]
> Check that your CPU supports the level before you enable its repos. If it doesn't, your system may no longer boot,
> and you will have to downgrade every package you upgraded.

```bash
/lib/ld-linux-x86-64.so.2 --help
```

Example output for a CPU that supports up to `x86-64-v3`:

```
Subdirectories of glibc-hwcaps directories, in priority order:
  x86-64-v4
  x86-64-v3 (supported, searched)
  x86-64-v2 (supported, searched)
```

### 2. Install keyring & mirrorlist

Install [alhp-keyring](https://aur.archlinux.org/packages/alhp-keyring/) (the signing keys) and
[alhp-mirrorlist](https://aur.archlinux.org/packages/alhp-mirrorlist/) (the mirrors) from the **AUR**, for example with
`yay`:

```bash
yay -S alhp-keyring alhp-mirrorlist
```

### 3. Choose a mirror (optional)

ALHP's CDN is selected by default. To change that, comment mirrors in or out in `/etc/pacman.d/alhp-mirrorlist`.

> [!NOTE]
> `cdn.alhp.dev` and `alhp.dev` are run by ALHP itself. If you have problems with a mirror, open an issue at
> [the mirrorlist repo](https://somegit.dev/ALHP/alhp-mirrorlist).

### 4. Modify pacman.conf

Add the ALHP repos to `/etc/pacman.conf`, each one **above** the Arch repo it belongs to. For `x86-64-v3`:

```ini
[core-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist

[core]
Include = /etc/pacman.d/mirrorlist

[extra-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

# only if you use multilib
[multilib-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist

[multilib]
Include = /etc/pacman.d/mirrorlist
```

For another level, replace `x86-64-v3` everywhere.

> [!TIP]
> **Hide duplicate search results:** add `Usage = Sync Install Upgrade` to the ALHP repos. This leaves out `Search`, so
> `pacman -Ss` lists each package once, from the Arch repos, while installs and upgrades still come from ALHP.

> [!TIP]
> **Fall back to a lower level:** put the ALHP repos of a lower level below yours. A package missing from your level,
> e.g. because it failed to build there, then comes from the lower level instead of Arch. Once your level has it, pacman
> only switches on the package's next version.

<details>
<summary>Full example for <code>x86-64-v3</code> with both tips</summary>

```ini
[core-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[core-x86-64-v2]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[core]
Include = /etc/pacman.d/mirrorlist

[extra-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[extra-x86-64-v2]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[extra]
Include = /etc/pacman.d/mirrorlist

# only if you use multilib
[multilib-x86-64-v3]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[multilib-x86-64-v2]
Include = /etc/pacman.d/alhp-mirrorlist
Usage = Sync Install Upgrade

[multilib]
Include = /etc/pacman.d/mirrorlist
```

</details>

### 5. Update package database and upgrade

```bash
sudo pacman -Suy
```

ALHP adds its own build number to Arch's pkgrel, so `1.2.3-1` becomes `1.2.3-1.1`.

## How it works

```mermaid
flowchart LR
    release([Arch releases<br>a package]) --> queue[Queue]
    queue --> build[Build for each level<br>in a clean chroot]
    build --> publish[Publish<br>signed packages]
    testing([Arch testing<br>and staging]) -.-> ahead[Build ahead]
    ahead -. hold until<br>Arch releases it .-> publish
    publish --> mirrors[(CDN<br>and mirrors)]
```

ALHP builds new package versions from Arch's packaging sources, once per level, in a clean chroot. Finished packages
are signed, and published at the end of each build cycle. Some are built ahead while they are still in Arch's testing
or staging repos, and held back until Arch releases them. One made against newer versions of its dependencies than Arch
has released by then is built again.

The [package status page](https://status.alhp.dev) shows what is building and when the queue should be done. There is also
an [API](https://api.alhp.dev/).

## FAQ

### Why is package X not up-to-date

Also relevant for: **I can't find package X / Application X fails to start because it links to an old/newer lib**

ALHP publishes packages after they are released in the official Arch Linux repos. They are delayed if the current batch
contains many packages, or packages that take a while to build (e.g. `chromium`). Large rebuilds such as `openssl` or
`python` can take days on our build hardware.

Check the [package status page](https://status.alhp.dev) first, and please don't open issues for packages that are still
queued or not yet published.

When Arch releases a group of packages that depend on each other (a large rebuild, or a kernel with its modules), ALHP
withdraws its outdated builds of that group as soon as you would otherwise get them next to new builds of the rest
([#281](https://somegit.dev/ALHP/ALHP.GO/issues/281)). pacman then installs Arch's builds of those packages until ALHP's
are published, so expect them to be downloaded twice.

### What packages are built

Everything in `core`, `extra` and `multilib`, except:

- `any` architecture packages
- Haskell packages (GHC ignores our flags)
- a few packages that need more memory to build than the server allows
- a list of excluded packages, tracked with the reasons in [#16](https://somegit.dev/ALHP/ALHP.GO/issues/16)

The [package status page](https://status.alhp.dev) shows the state of every package, including why one was skipped
(e.g. `blacklisted`).

### LTO

Packages are built with [LTO](https://en.wikipedia.org/wiki/Interprocedural_optimization), unless it is known to break
them or their LTO link fails, in which case they are built without it.
[More details.](https://somegit.dev/ALHP/ALHP.GO/issues/52) The package status page shows whether a package was built
with LTO.

### Linux Kernel packages

`KCFLAGS`/`KCPPFLAGS` are used to build the kernel packages with our additional flags.

### Directly linked kernel modules

Since [#68](https://somegit.dev/ALHP/ALHP.GO/issues/68) was fixed, ALHP kernels report the same kernel release as
Arch's (e.g. `-arch1-1`, without our increased pkgrel), so prebuilt module packages such as `nvidia-open`, `acpi_call`
or `vhba-module` load on them, whether the package comes from ALHP, Arch or a third-party repo. Kernels built before
that need the `dkms` variant until their next update. `/proc/version` shows an ALHP kernel as built on `alhp`.

While ALHP is still building a new kernel, a module package can already be built for it, whichever repo it comes
from. Its modules do not load on your current ALHP kernel until ALHP publishes the new one, see
[Why is package X not up-to-date](#why-is-package-x-not-up-to-date). `dkms` variants are not affected.

### Debug symbols

ALHP runs a debuginfod server at `debuginfod.alhp.dev`. To use it, install `debuginfod` and add the server:

```bash
echo "https://debuginfod.alhp.dev" | sudo tee /etc/debuginfod/alhp.urls
```

### Switch between levels

For example from `x86-64-v3` to `x86-64-v4`:

1. Comment out or remove the ALHP repos in `/etc/pacman.conf`.
2. Downgrade the packages with `sudo pacman -Suuy`.
3. Clear pacman's package cache with `sudo pacman -Scc`.
4. Add the repos of the new level to `/etc/pacman.conf` and update with `sudo pacman -Suy`.

### Remove ALHP packages

1. Remove all `x86-64-vX` repos from `/etc/pacman.conf`.
2. Downgrade to Arch's packages with `sudo pacman -Suuy`.
3. Remove `alhp-keyring` and `alhp-mirrorlist`.

### Mirrors

You want to mirror ALHP? You are welcome to do so, see
[how to become a mirror](https://somegit.dev/ALHP/alhp-mirrorlist#how-to-become-a-mirror).

## Matrix

For any non-issue questions, or if you just want to chat, ALHP has a [Matrix room](https://matrix.to/#/#alhp:ofsg.eu)
(`#alhp:ofsg.eu`). You can also find me (`@idlegandalf`) in `#archlinux:archlinux.org`.

## Development

The buildbot runs on Arch Linux and needs `devtools`, `pacman-contrib`, `pacutils`, `expect` and PostgreSQL. It checks
release tags against the keys in pacman's own keyring. By default each build gets its own network namespace,
`deploy/alhp-netns` describes the setup for that.

| Path               | Content                                                             |
|--------------------|---------------------------------------------------------------------|
| `internal/builder` | The core: queue, builds, publishing, housekeeping                   |
| `internal/`        | Packages the core uses, e.g. `upstream`, `sandbox` and `releaseset` |
| `ent/schema`       | Database schema                                                     |
| `flags.yaml`       | Compiler flags for each level                                       |
| `config_dist.yaml` | Example config                                                      |
| `deploy/`          | systemd unit, build limits and the helpers that run as root         |

Other ALHP repos: [alhp-web](https://somegit.dev/ALHP/alhp-web) (status page and API),
[alhp-mirrorlist](https://somegit.dev/ALHP/alhp-mirrorlist) and [alhp-keyring](https://somegit.dev/ALHP/alhp-keyring).

## Sponsors

[ITSH](https://itsh.dev) hosts ALHP's git repositories, issue tracker and status page monitoring.

## Donations

I appreciate any money you want to throw my way, but donations are strictly optional. Donations go towards the
build server and CDN. Also consider [donating to the **Arch Linux team**](https://archlinux.org/donate/), without their
work ALHP would not be possible.

[![Donate using Liberapay](https://liberapay.com/assets/widgets/donate.svg)](https://liberapay.com/anonfunc/)

## License and Legal

This project and all of its source code is released under the terms of the GNU General Public License, version 2
or any later version. See [LICENSE](https://somegit.dev/ALHP/ALHP.GO/src/branch/main/LICENSE) for details.
