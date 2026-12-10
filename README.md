# fuc

fuc is a package manager for Debian 13 on WSL. It resolves dependencies, verifies signed repositories, and gives you a plan to review before it changes your system. It uses `dpkg` to apply package changes and runs independently of APT.

## Getting started

Build from source on Debian 13 with `rustup`, `gcc`, and `libc6-dev`. The toolchain is pinned in [rust-toolchain.toml](rust-toolchain.toml). At runtime, fuc uses `dpkg`, `util-linux`, `debian-archive-keyring`, `curl`, `gpgv`, `xz-utils`, `gzip`, `coreutils`, and `ca-certificates`. Regular-expression pins also use `grep`.

```sh
cargo build --release --locked
sudo install -m 0755 target/release/fuc /usr/local/bin/fuc
```

To carry over automatic install marks from APT, run `sudo fuc mark import-apt` before your first package transaction with fuc.

Refresh the package index and try an install preview.

```sh
fuc update
fuc search jq
fuc install jq
```

Use `fuc --help` for the command list. Run `fuc download jq` to fetch a verified archive, or add `=VERSION` to an install or download request to select a specific version.

## Review and apply changes

Install, upgrade, and remove commands preview changes by default. A saved plan records the package versions, why they were selected, and the order in which they will be applied. Install and remove accept several packages at once, such as `fuc install jq curl` or `fuc remove jq curl --purge`; the solver resolves the listed packages jointly.

```sh
fuc install jq --plan-out jq.plan
cat jq.plan
sudo fuc --cache "${XDG_CACHE_HOME:-$HOME/.cache}/fuc" apply jq.plan
```

The cache defaults to `$XDG_CACHE_HOME/fuc` or `$HOME/.cache/fuc`. Passing the path explicitly under `sudo` lets root use the same cache as your regular account. When you apply a plan, fuc checks the state it was built from, verifies the archives, and takes the dpkg frontend lock before making changes. Save a fresh plan if the package state, repository snapshot, or relevant configuration has changed.

To install a local archive, use `fuc install ./package.deb --plan-out local.plan` and apply it the same way. A local package can be installed offline when its dependencies are already satisfied. Use `fuc install PACKAGE --reinstall` to install the installed version again, for example to repair a damaged file; that version must still be in the supported indexes.

### Upgrade the system

| Command | What it previews |
| --- | --- |
| `fuc upgradable` | Candidate versions for installed packages, including holds |
| `fuc upgrade jq libjq1` | A joint upgrade of the named packages |
| `fuc upgrade` | A system upgrade that keeps installed packages and can add dependencies |
| `fuc full-upgrade` | A system upgrade that can remove conflicting automatic packages |

Full upgrades retain manually installed packages, packages on hold, protected system packages, and packages listed in `/etc/fuc/keep`. If an upgrade needs a replacement for an automatic package it will remove, fuc can install the replacement first. The plan gives the reason when a conflict or an unsupported installation order keeps back an upgrade. Use `--no-remove` to require a removal-free full-upgrade plan.

Upgrades consider new recommendations and try to keep previously satisfied recommendations. An existing recommendation that was already unsatisfied does not by itself add packages to the upgrade plan. Packages that depend on each other can share a configuration batch. The plan orders unpacking within the batch to satisfy `Breaks` and `Conflicts`, and puts packages needed by `Pre-Depends` in an earlier batch when they need to be configured first.

Removal, automatic cleanup, and full upgrades protect the running Debian kernel and retain the newest other installed kernel with both an image and an initramfs in `/boot`. Newer kernels with incomplete boot files are retained while they finish setup. If fuc cannot identify the running kernel or a complete backup, it keeps all detected versioned kernel images. This includes WSL installations where the host kernel has no corresponding Debian package. Plans list the protected kernels and are rechecked before applying. Explicit removal of a manually installed application is still supported.

Phased updates are honoured: fuc hashes the source package, the version, and `/etc/machine-id` into a value between 0 and 99 and keeps a version back while that value is at or above its `Phased-Update-Percentage`, so the percentage is exact and `0` defers everyone. Deferred versions are not hidden: `fuc upgradable` lists them with the percentage, this machine's value, and the verdict, `fuc policy` shows the same for every version, and an upgrade plan says `Keep back foo=1.2 [phased 10%]`. Use `--phased always` to install deferred updates now or `--phased never` to hold every phased version; the choice is saved in the plan. Set `FUC_MACHINE_ID` to give a fleet or a test run a stable identity instead of `/etc/machine-id`. fuc uses its own randomizer, so the deferred set differs from APT's.

### Check the package database

After an interrupted package operation, run `fuc check` to see what still needs attention.

```sh
fuc check
```

The check reports unfinished dpkg states and unmet `Depends` and `Pre-Depends`. For each unmet dependency, it shows the packages already on the system and why they cannot satisfy the requirement. You can run it offline as a regular user.

The exit status is `0` when the check finds no issues and `1` when it finds a problem or cannot complete the check.

### Resume an interrupted installation

Use `fuc repair` to preview configuration of packages that are already unpacked or half-configured. The plan groups packages by dependency order and lists the issues it expects to remain.

```sh
fuc repair --plan-out repair.plan
sudo fuc apply repair.plan
```

Repair works offline using the packages already on disk. It leaves held packages, packages selected for removal, and packages that need reinstallation for separate handling. It also sets aside packages blocked by missing dependencies or a `Breaks` relationship, so unrelated packages can still be configured. Applying a plan rechecks the dpkg state under the frontend lock, configures the listed packages, and checks the result. dpkg can process triggers during configuration. If problems remain afterward, the command reports them and exits with status `1`.

If a dependency is missing, refresh the signed indexes and opt in to adding packages from the configured repositories.

```sh
fuc update
fuc repair --with-deps --plan-out repair-with-deps.plan
sudo fuc --cache "${XDG_CACHE_HOME:-$HOME/.cache}/fuc" apply repair-with-deps.plan
```

This mode follows pin priorities and holds. It can add missing dependencies and records them as automatic installs. Any repair that needs to change the version of an existing package or remove it remains blocked. The saved plan lists the archives and their hashes alongside the configuration batches. Changes to the repository indexes, signing keys, pins, or package marks require a fresh plan.

### Inspect and remove packages

Run `fuc why PACKAGE` to see which installed packages depend on it and which alternatives already satisfy those dependencies. Use `fuc orphans` to list automatically installed packages that are no longer required. Package names can be qualified as `name:arch` where needed.

`fuc list [PREFIX]` lists installed packages with their marks and any unfinished dpkg state. `fuc search TEXT` matches package names and description summaries, ignoring case. `fuc show PACKAGE` prints the control fields of the installed version, or of the best available version when the package is not installed, including the full description. `fuc depends PACKAGE` prints the declared relationships of an installed package, or of the best available version when it is not installed.

```sh
fuc remove jq --with-new-orphans --plan-out jq.remove
sudo fuc apply jq.remove
```

The optional cleanup covers automatic packages orphaned by this removal. List packages you want to protect in `/etc/fuc/keep`, one per line, with optional `#` comments. Like APT, automatic cleanup follows `Depends` and `Recommends` but not `Suggests` when deciding whether a package is still required; the removal report still lists suggestions that would be lost.

Add `--purge` to delete configuration files as well. This also cleans up packages that were removed earlier but still hold configuration files. `fuc autoremove` removes every automatically installed package that nothing retained depends on, including orphans that predate the command; add `--purge` to delete their configuration files too.

```sh
fuc autoremove --purge --plan-out clean.remove
sudo fuc apply clean.remove
```

Transactions are logged in `/var/lib/fuc/transactions/`. If a maintainer script fails, check dpkg's current state before retrying. Earlier steps may have completed.

## Repositories

By default, fuc uses the `main` component of Debian's `trixie`, `trixie-updates`, and `trixie-security` repositories. It verifies Release signatures and checks the hashes of package indexes and downloaded archives. Unchanged index data is reused on subsequent updates.

The cache keeps the uncompressed index text, which the Release signs directly. When an index changes and the repository publishes a single-hop signed diff from the cached text to the new one, fuc applies the diff after checking the result against the Release; otherwise it downloads a compressed copy and decompresses it. The cache is therefore larger than a compressed mirror but updates transfer much less and reads need no decompression.

When a repository advertises By-Hash, fuc first requests signed index files by their SHA-256 hash. A missing hash address falls back to the named file. An index that fails verification leaves the previous cache in place.

fuc records the newest signed Release date it has accepted for each source in `release-watermark` in the cache directory, and refuses older metadata. A replayed index is therefore rejected even when the cached copy is missing or damaged. fuc also refuses to use a cache directory that other users can write to.

Queries and repository-backed install previews reuse derived indexes from the current cache snapshot. Changes to the source indexes, watermark, keys, pins, or Release validity cause fuc to verify and rebuild them. Applying a package plan rebuilds it from the signed indexes before invoking dpkg.

Installation and upgrade previews share recurring package fields in the on-disk catalog and in memory. `FUC_PROFILE=1` reports how long catalog validation, decoding, candidate indexing, and dependency resolution take.

When a preview has to rebuild its catalog, fuc verifies the signed indexes and computes the bundle digest during the same read. It checks that the opened bundle and its cache entry stayed stable before publishing the derived catalog.

For `show`, `depends`, and `policy`, fuc reads one shard selected by package name. Uncompressed control paragraphs are read at their original offsets in the repository bundle. The first query after a cache change may rebuild the index. `download` verifies the signed repository indexes and the selected `.deb` before writing the output file.

To add a third-party repository, save a deb822 file such as `/etc/fuc/sources.list.d/example.sources`. Point `Signed-By` to the public key published by the repository operator.

```deb822
Types: deb
URIs: https://packages.example.org/debian
Suites: stable
Components: main
Signed-By: /etc/fuc/keyrings/example.asc
```

Run `fuc update` after changing sources. The configuration directory also accepts `.list` files with a `signed-by` option. Use `/etc/fuc/sources.list` to take control of the full source list, including whether to use the built-in Debian entries.

fuc accepts binary and ASCII-armored keyrings, inline deb822 keys, and signer fingerprints. Signed repositories can publish `InRelease` or a separate `Release.gpg` signature. For a flat repository, use an exact-path suite such as `./` and omit `Components`.

### Pin package versions

Use `/etc/fuc/preferences` or a `.pref` file under `/etc/fuc/preferences.d/`. This example opts one package into a third-party repository and excludes that repository for other packages.

```text
Package: example-client
Pin: origin packages.example.org
Pin-Priority: 700

Package: *
Pin: origin packages.example.org
Pin-Priority: -1
```

Pins can match versions, source versions, repository hostnames, or signed release metadata. Select packages by name, architecture, source package, glob, or regular expression. To prefer a release, put its name in `/etc/fuc/default-release`.

Run `fuc policy PACKAGE` to see available versions and their priorities. Higher priorities win, with the newer version preferred when priorities are equal. Negative priorities exclude a candidate. A priority of 1000 or higher can permit a downgrade.

## Manage install marks

fuc stores automatic install marks in `/var/lib/fuc/auto-installed`. Installed packages without an automatic mark are treated as manual. On a fresh setup, `sudo fuc mark import-apt` seeds fuc's marks from APT. Running it again leaves the existing fuc state intact.

Use `sudo fuc mark auto PACKAGE` or `sudo fuc mark manual PACKAGE` to change an install mark. `fuc mark showauto`, `fuc mark showmanual`, and `fuc mark showhold` list the current marks and dpkg holds.

## Scope and development

fuc manages signed binary packages for the native architecture and `all`. Its solver handles versioned dependencies, alternatives, virtual packages, `Pre-Depends`, `Recommends`, `Conflicts`, and `Breaks`. Recommended packages are installed by default; start fuc with `--no-install-recommends` to skip them. Phased updates are honoured with a deterministic per-machine selection (see [Upgrade the system](#upgrade-the-system)). Support for `Suggests` and foreign-architecture installs is outside the current scope. On complex dependency graphs, fuc can choose a different upgrade plan from APT.

The Rust code has no third-party crate dependencies.

```sh
cargo test --locked
sudo cargo test --locked -- --ignored
```

The ignored integration tests exercise dpkg against a temporary root. Solver
regressions cover coordinated upgrades, versioned virtual providers, and
installation ordering. A held-back plan reports dependency conflicts, dpkg
ordering failures, or search limits separately. Full upgrades retry alternative
versions jointly in batches of up to eight targets before splitting the batch.
