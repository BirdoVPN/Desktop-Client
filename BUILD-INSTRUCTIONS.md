# Rebuilding Birdo VPN Desktop

This page tells a third party how to rebuild the Desktop client from a release tag
and compare the result with what we ship. Every pin below is copied from a file in
this repository (the source is named next to it), so the files win if this page
ever drifts. Nothing here needs a secret.

For checking a download against our published checksums, see
[`docs/VERIFICATION.md`](docs/VERIFICATION.md). This page is about the other
direction: building it yourself.

## What "reproducible" means here, honestly

We do **not** claim bit-for-bit reproducible installers today. What you can do:

- Rebuild every payload with the exact toolchain and inputs CI uses (pinned below).
- Match two kinds of line in a release's `UNSIGNED-SHA256SUMS.txt` bit for bit (see
  [Expected outputs](#expected-outputs)), and only these two:
  - every `reference-linux-amd64` line: the release's **reference build**, the Linux
    `.deb` built with no secrets compiled in
    (see [Rebuild the reference build](#rebuild-the-reference-build-and-compare)).
    One exception, up to v1.4.57: the line of `deb/control/md5sums`
    (see [Known non-determinism](#known-non-determinism));
  - the shipped `linux-amd64` package's `deb/data/` lines, except the binary's.

  Every other line identifies our build, but no rebuild can match it: the shipped
  binaries compile in secrets.
- Check the Xray engine against the hash this repository pins.

What you cannot expect to match byte for byte, and why, is in
[Known non-determinism](#known-non-determinism). Please read it before you
report a mismatch as a bug.

## Pinned inputs

| Input | Pin | Source of truth |
|---|---|---|
| Rust | `1.96.0`, components `rustfmt` + `clippy`, profile `minimal` | `rust-toolchain.toml` |
| Cargo dependencies | exactly `src-tauri/Cargo.lock`, built with `--locked` | `src-tauri/Cargo.lock`, `release.yml` (`tauri build -- --locked`) |
| Release profile | `panic=abort`, `codegen-units=1`, `lto=true`, `opt-level="s"`, `strip=true` | `src-tauri/Cargo.toml` `[profile.release]` |
| Node.js | `22` (no `.nvmrc`, no `engines` field: the workflows are the pin) | `actions/setup-node` in `.github/workflows/release.yml` |
| npm packages | exactly `package-lock.json` via `npm ci` (Tauri CLI `@tauri-apps/cli` 2.12.6 at the time of writing, built from tauri-bundler 2.10.6) | `package-lock.json` |
| Build environment | `SOURCE_DATE_EPOCH` = the tagged commit's committer time; `CARGO_ENCODED_RUSTFLAGS` = `--remap-path-prefix=<CARGO_HOME>=/cargo` and `--remap-path-prefix=<checkout>=/birdo`, plus `-Clink-arg=/Brepro` on Windows (no link-time PE timestamp) | `scripts/ci/reproducible.sh env`, run by every release build job |
| Xray-core (Reality engine) | `v26.3.27`, source commit `d2758a023cd7f4174a5a5fa4ff66e487d4342ba0`, tree `dbcb1d31713edfcf5860cf35feee0632e9117893` | `XRAY_*` in `release.yml` `env:` |
| Xray zip, Windows x64 | SHA-256 `d004c39288ce9ada487c6f398c7c545f7d749e44bdfdd59dbc9f865afba4e1ad` | `XRAY_WINDOWS_SHA256` |
| Xray zip, Linux x64 | SHA-256 `23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae` | `XRAY_LINUX_SHA256` |
| Xray zip, macOS arm64 | SHA-256 `2e93a67e8aa1936ecefb307e120830fcbd4c643ab9b1c46a2d0838d5f8409eaf` | `XRAY_MACOS_ARM64_SHA256` |
| Xray zip, macOS x64 | SHA-256 `f5b0471d3459eff1b82e48af0aeac186abcc3298210070afbbbd8437a4e8b203` | `XRAY_MACOS_AMD64_SHA256` |
| Wintun (Windows) | `wintun-0.14.1.zip`, SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51` | "Download Wintun" step in `release.yml` |
| CI runners | Windows `windows-2025`, Linux `ubuntu-22.04`, macOS `macos-15`. A GitHub-hosted image cannot be pinned to a version; each build's image version, MSVC, Windows SDK, Xcode and SDK versions are recorded in the release's `BUILDINFO.txt` | `runs-on` / `matrix.runner` in `release.yml`; `scripts/ci/reproducible.sh buildinfo` |
| Linux system packages | `libwebkit2gtk-4.1-dev` 2.50.4-0ubuntu0.22.04.1, `libgtk-3-dev` 3.24.33-1ubuntu2.2, `librsvg2-dev` 2.52.5+dfsg-3ubuntu0.2, `libayatana-appindicator3-dev` 0.5.90-7ubuntu2, `patchelf` 0.14.3-1 (and every binary of their source packages), from the Ubuntu archive snapshot `20261130T000000Z`; the build fails if any ends up at another version. Everything the install added or changed is in `BUILDINFO.txt` (`apt_installed=`). Outages and moving the snapshot: [The Linux package snapshot](#the-linux-package-snapshot-outages-moving-the-pin-re-checking) | `.github/actions/linux-deps/jammy.pref`, `SNAPSHOT` in `.github/actions/linux-deps/action.yml` (`pinned: "true"`) |
| NSIS (Windows installer) | NSIS 3.13, `nsis-3.13.zip` SHA-256 `ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`; `nsis_tauri_utils.dll` 0.5.3 SHA-256 `5ba143b5db4a87d32d6e7802e033330aae56cbceabe0d1e3ba41948385ad4709` (the files and SHA-1 values tauri-bundler 2.10.6 downloads); put in place before the build and checked unchanged after it. Valid for `@tauri-apps/cli` 2.12.6 only: `pin-nsis.ps1` refuses any other CLI version, so a CLI bump re-pins in the same PR | `scripts/ci/pin-nsis.ps1` |
| Third-party GitHub Actions | each pinned by commit SHA | `uses:` lines in the workflows |

Not pinned (see gaps): the runner images themselves and so their contents
(Xcode, MSVC, Windows SDK, the linker), which `BUILDINFO.txt` records per build
instead. No shipped artefact uses WiX (`wix` is `null`). There are no Docker images
to pin: CI builds Desktop on bare runners, not in containers.

The Xray version bump procedure and the Go modules inside the Xray binaries are
described by `scripts/build-corresponding-source.mjs`, which builds the
`BirdoVPN-<version>-corresponding-source.tar.gz` asset each release carries.

## Prerequisites

- The repository at a release tag `vX.Y.Z` (releases are built only from tags on `main`).
- Rust via [rustup](https://rustup.rs): inside the checkout, `rustup toolchain install`
  reads `rust-toolchain.toml` and installs exactly 1.96.0 (this is what
  `.github/actions/setup-rust` does).
- Node.js 22 and npm.
- Per platform, the Tauri 2 system prerequisites: MSVC build tools and the Windows SDK
  (Windows), Xcode command line tools (macOS), the GTK/WebKit packages above (Linux).
  To match CI's Linux packages exactly, on Ubuntu 22.04 do what `linux-deps` does with
  `pinned: "true"`:

  ```bash
  SNAPSHOT=20261130T000000Z     # SNAPSHOT in .github/actions/linux-deps/action.yml
  for s in jammy jammy-updates jammy-security; do
    echo "deb https://snapshot.ubuntu.com/ubuntu/$SNAPSHOT $s main universe"
  done | sudo tee /etc/apt/sources.list.d/birdo-snapshot.list
  sed '/^#/d' .github/actions/linux-deps/jammy.pref | cat -s | sudo tee /etc/apt/preferences.d/birdo-linux-deps
  sudo apt-get update
  sudo apt-get install -y --allow-downgrades libwebkit2gtk-4.1-dev librsvg2-dev patchelf \
    libgtk-3-dev libayatana-appindicator3-dev
  ```

## Common steps

```bash
git clone https://github.com/BirdoVPN/Desktop-Client.git && cd Desktop-Client
git checkout vX.Y.Z
rustup toolchain install          # reads rust-toolchain.toml -> 1.96.0
npm ci
mkdir -p src-tauri/resources && rm -f src-tauri/resources/.gitkeep
# CI's build environment: SOURCE_DATE_EPOCH and rustc's path remapping (bash; on
# Windows use Git Bash). Run it from inside the checkout; it exports into this shell.
eval "$(bash scripts/ci/reproducible.sh env --shell)"
```

On Windows, also put the pinned NSIS in place before building, as `release.yml` does:
`pwsh scripts/ci/pin-nsis.ps1` (it writes into `%LOCALAPPDATA%\tauri\NSIS`, where the
bundler looks). It refuses to run unless `npm ci` installed `@tauri-apps/cli` 2.12.6,
the version its pins are for. After the build, `pwsh scripts/ci/pin-nsis.ps1 -Verify`
checks two things:
- the toolset is unchanged;
- `%LOCALAPPDATA%\tauri` holds nothing but `NSIS`.

### Fetch and verify the Xray engine

Download the asset for your platform from
`https://github.com/XTLS/Xray-core/releases/download/v26.3.27/` (`Xray-windows-64.zip`,
`Xray-linux-64.zip`, `Xray-macos-arm64-v8a.zip` or `Xray-macos-64.zip`), verify the zip
against the SHA-256 in the table, extract the executable into
`src-tauri/resources/` as `xray.exe` (Windows) or `xray` (Linux, macOS), then compute its
SHA-256 and export it as `XRAY_BINARY_SHA256`. The app compiles that value in and
refuses to run an Xray that does not hash to it.

```bash
sha256sum src-tauri/resources/xray            # macOS: shasum -a 256
export XRAY_BINARY_SHA256=<that value>
```

On Windows also place `wintun.dll` (from the amd64 folder of the verified Wintun zip) at
`src-tauri/resources/wintun.dll` and `src-tauri/wintun-extract/wintun/bin/amd64/wintun.dll`,
as the release job does.

### Generate the notices, then build

```bash
# Linux and macOS (Windows adds --wintun-license, see release.yml). <target> is the
# Rust target triple you build for, <xray-zip-dir>/LICENSE is the LICENSE from the
# Xray zip you extracted.
node scripts/generate-third-party-notices.mjs --release --target <target>   --xray src-tauri/resources/xray --xray-license <xray-zip-dir>/LICENSE
export TAURI_SIGNING_PRIVATE_KEY=...                  # see below, or omit updater artifacts
npx tauri build -- --locked
```

Two build inputs are secrets in our CI and will not match yours:

- `BIRDO_DESKTOP_ATTEST_SK` / `BIRDO_DESKTOP_ATTEST_KID`, the client-attestation key
  (`docs/CLIENT-ATTESTATION.md`). It is read with `option_env!`; leave it unset and the
  build works but your client will not pass server attestation. It is compiled into the
  binary, so **your binary differs from ours there, by design.**
- `TAURI_SIGNING_PRIVATE_KEY` signs the updater `.sig` files. `linux-packages.yml`
  shows the throwaway-key approach (`tauri signer generate`).

## Per-artefact commands

The commands are exactly what `release.yml` runs, minus signing.

| Artefact | Runner | Command |
|---|---|---|
| Windows NSIS installer `*-setup.exe` | `windows-2025` | `npx tauri build -- --locked` (bundle target `nsis`; `bundle.targets` in `src-tauri/tauri.conf.json` is `["nsis","dmg","app","deb"]`, `wix` is `null`, so no MSI) |
| Linux `.deb` (amd64) | `ubuntu-22.04` | `npx tauri build --target x86_64-unknown-linux-gnu -- --locked`. Linux ships the `.deb` only; the AppImage was dropped (owner decision 2026-10-28) |
| macOS `.dmg` + `.app.tar.gz` (arm64) | `macos-15` | generate `src-tauri/icons/icon.icns` from `icon.png` with `sips`/`iconutil` as in `release.yml`, then `npx tauri build --target aarch64-apple-darwin -- --locked` |
| macOS `.dmg` + `.app.tar.gz` (x64) | `macos-15` | same, `--target x86_64-apple-darwin` (needs `rustup target add x86_64-apple-darwin`) |

Every release builds the macOS DMG, also once the Mac App Store app is live (owner decision
2026-12-14); the App Store build is made by the **Mobile-Client** repository (`macos.yml`,
see its `BUILD-INSTRUCTIONS.md`).

Outputs land in `src-tauri/target/[<target>/]release/bundle/`.

## What is signed, and what to compare

| Platform | What we add after the build | What you compare |
|---|---|---|
| Windows | Authenticode via Azure Trusted Signing. `release.yml` signs `xray.exe` **before** bundling and recomputes `XRAY_BINARY_SHA256` from the signed bytes; the bundler then signs the installer and the binaries in it. | Build unsigned (no `signCommand`). Compare the unsigned `birdo-vpn-desktop.exe` and the unsigned `xray.exe` hash. Our shipped `xray.exe` is the Xray release binary **plus a signature**, so its hash differs from the zip's on purpose: remove the signature (for example with `osslsigncode remove-signature`) and compare with the hash of `xray.exe` inside the verified zip. |
| macOS | An ad hoc signature over the whole `.app`, by the bundler (`signingIdentity` `"-"`); it needs no key, so your own build has one too. Developer ID codesign and Apple notarisation plus a stapled ticket instead, when Apple secrets exist. | Compare the unsigned binary inside `BirdoVPN.app/Contents/MacOS/` after `codesign --remove-signature`, and the bundled `xray`. |
| Linux | Nothing is added to the `.deb`. | Compare the `.deb` payload: `dpkg-deb -x` both and `diff -r`, or run `diffoscope`. |
| All | `SHA256SUMS.txt` plus `SHA256SUMS.txt.sigstore` over every released file. Updater `.sig` files from the Tauri key. | Use `docs/VERIFICATION.md` for these. |

CI records three build-time gates you can read and rerun:

- `scripts/ci/verify-bundled-xray.sh` (Linux, macOS) and
  `scripts/ci/verify-bundled-xray-hash.ps1` (Windows): the xray inside the finished
  installer or package must hash to the `XRAY_BINARY_SHA256` compiled into the app.
- `scripts/ci/verify-macos-signature.sh` (macOS): `codesign --verify --deep --strict` accepts
  the app inside the finished `.dmg` and `.app.tar.gz`.
- `scripts/ci/verify-release-updater-signatures.sh`: the updater `.sig` files verify.

## Expected outputs

Each release publishes `SHA256SUMS.txt` (SHA-256 of every installer, package and the
corresponding-source archive), signed with Sigstore. Those are the hashes of the
**signed** artefacts, so they are the right thing to check a download against, but not
a target an unsigned rebuild will hit.

From MR-2359 each release also publishes, both listed in that `SHA256SUMS.txt` and so
covered by its Sigstore bundle (check them with `docs/VERIFICATION.md` first):

- `UNSIGNED-SHA256SUMS.txt`: the SHA-256 of the **unsigned** build outputs, in
  `sha256sum` format, one line per file, named `<label>/<file>`
  (`scripts/ci/reproducible.sh sums` writes them):

  | Label | Lines | Can a third-party rebuild match it? |
  |---|---|---|
  | `windows-x64` | `birdo-vpn-desktop.exe` as cargo left it in `target/release` (unsigned, before the bundler's per-bundle patch) | **No.** The binary compiles in the attestation key (below), and a SHA-256 covers every byte, so a build without it cannot match it. The line identifies our build. |
  | `linux-amd64` | `birdo-vpn-desktop` from `target/x86_64-unknown-linux-gnu/release`, and every file the shipped `.deb` installs (`deb/data/...`) and its control files (`deb/control/...`) | **Only the `deb/data/` lines other than the binary's.** Not the binary (as `windows-x64`). Not `deb/control/md5sums` (it holds the binary's MD5) or `deb/control/control` (its `Installed-Size` depends on the binary). |
  | `macos-arm64`, `macos-x64` | `birdo-vpn-desktop` from `target/<target>/release` | **No** (as `windows-x64`). |
  | `reference-linux-amd64` | the same lines as `linux-amd64`, for the **reference build** | **Yes, bit for bit.** The only full rebuild target. Up to v1.4.57 the line of `deb/control/md5sums` can differ (see [Known non-determinism](#known-non-determinism)). |

  The `.deb` container itself is not listed: its ar and tar headers are the bundler's.
  Compare payloads.
- `BUILDINFO.txt`, per build:
  - the runner image version, `SOURCE_DATE_EPOCH` and the rustc flags;
  - the rustc, LLVM, cargo, Node, npm and Tauri CLI versions;
  - per platform:
    - **Windows:** the MSVC and Windows SDK versions, and the SHA-256 of the top-level
      NSIS `makensis.exe` (the one tauri-bundler 2.10.6 runs, not `Bin\makensis.exe`);
    - **macOS:** the macOS, Xcode and SDK versions;
    - **Linux:** glibc, the linker, every apt package the build installed
      (`apt_installed=`), and the C toolchain that the `cc` crate uses (`cc=` plus the
      Debian versions `dpkg_gcc=`, `dpkg_binutils=`, `dpkg_libc6-dev=` and
      `dpkg_pkg-config=`; see [Embedded paths](#known-non-determinism)).

## Rebuild the reference build and compare

The shipped binaries carry the attestation key, which no one outside can supply, so
their lines match a rebuild only outside those bytes. The **reference
build** is `.github/workflows/linux-packages.yml`, which `release.yml` runs for every
release (job `reference-linux`) and every pull request that can change it runs too: the
Linux `.deb` built with no secrets at all (no attestation key, a throwaway
updater key), the pinned packages and the build environment above. Its lines
(`reference-linux-amd64`) are the target a third-party rebuild hits exactly, up to
v1.4.57 without the line of `deb/control/md5sums`
([Known non-determinism](#known-non-determinism)).

On Ubuntu 22.04 x86-64, in a fresh clone at the release tag, after the common steps above
(pinned packages, `npm ci`, `reproducible.sh env`, Xray in `src-tauri/resources/xray` with
`XRAY_BINARY_SHA256` exported, the notices generated for `x86_64-unknown-linux-gnu`):

```bash
key="$PWD/../throwaway-updater.key"            # never the release key
npx tauri signer generate --ci -w "$key" -p ""
export TAURI_SIGNING_PRIVATE_KEY="$key" TAURI_SIGNING_PRIVATE_KEY_PASSWORD=""
unset BIRDO_DESKTOP_ATTEST_SK BIRDO_DESKTOP_ATTEST_KID
npx tauri build --target x86_64-unknown-linux-gnu -- --locked
bash scripts/ci/reproducible.sh sums reference-linux-amd64 mine.txt \
  src-tauri/target/x86_64-unknown-linux-gnu/release/birdo-vpn-desktop \
  src-tauri/target/x86_64-unknown-linux-gnu/release/bundle/deb/*.deb
grep '  reference-linux-amd64/' UNSIGNED-SHA256SUMS.txt | diff - mine.txt && echo MATCH
```

`BIRDO_DESKTOP_ATTEST_SK`/`_KID` must be **unset**, not empty: the build
reads them with `option_env!`, and an empty value is a different binary.

A pull request's run uploads the same lines as the artifact
`unsigned-sums-reference-linux-amd64`. They are built from the pull request's **merge
commit** (`refs/pull/<n>/merge`, GitHub's merge of its head into the base), not from
its head commit:
- `SOURCE_DATE_EPOCH` is that merge commit's committer time;
- the artifact's `BUILDINFO-reference-linux-amd64.txt` names the merge commit in
  `commit=`.

To rebuild a pull request's lines, fetch and check out that commit
(`git fetch origin <commit>`).

## The Linux package snapshot: outages, moving the pin, re-checking

`build-linux` and the reference build install the five build packages at the versions
in `.github/actions/linux-deps/jammy.pref`. They come from the Ubuntu archive snapshot
`SNAPSHOT` (in `.github/actions/linux-deps/action.yml`) as well as the live archive,
and the step fails unless each package ends up at its pinned version.

Linux is a required platform. So **no release publishes while both of these hold**:
- `snapshot.ubuntu.com` cannot serve that snapshot;
- the live archive no longer carries a pinned version.

That is on purpose. An unpinned build would publish Linux lines that nobody can
rebuild.

### At release time: the snapshot service is down, or the snapshot is gone

1. **Find out which.** From any machine, request the pinned snapshot and a recent one
   (any day in the last week, as `YYYYMMDDT000000Z`):
   ```bash
   curl -fsSI https://snapshot.ubuntu.com/ubuntu/<SNAPSHOT>/dists/jammy-updates/InRelease
   curl -fsSI https://snapshot.ubuntu.com/ubuntu/<recent>/dists/jammy-updates/InRelease
   ```
   - Both fail: the service is down. Canonical's status page is
     <https://status.canonical.com>.
   - Only the pinned one fails, while the recent one answers: our snapshot is gone.
2. **The service is down: wait.** Nothing publishes until every required build has
   passed (the `release` job refuses otherwise), so waiting costs only time. When the
   service answers again, the owner re-runs the failed jobs of the same release run.
3. **The snapshot is gone: move the pin** (next section). Merge the move, then tag a
   new patch release from it. Never move or re-use a tag.
4. **Break-glass.** Only when a release cannot wait (a security fix) and the service
   stays down:
   - **Who:** the repository owner, and nobody else. No other maintainer, bot or agent
     may make or approve this change.
   - **How:**
     - Land one commit on `main`, through a pull request the owner approves. It sets
       `pinned: "false"` on the `linux-deps` step of `release.yml`'s `build-linux` job,
       and changes nothing else.
     - Leave `linux-packages.yml` (the reference build) pinned. If it fails, the
       release only loses its `reference-linux-amd64` lines: `release.yml` warns and
       publishes without them.
     - Never unpin the reference build.
   - **What it costs, stated in the release notes:**
     - that release's Linux package came from the live archive;
     - its `BUILDINFO.txt` says `apt_installed=unknown`;
     - its `linux-amd64` lines are not a rebuild target.
   - **Undo:** revert the commit in the next pull request, before any other release.

### Moving the snapshot pin

- **When:**
  - the pinned snapshot is gone;
  - a security update to one of the five packages (or to a binary of their source
    packages) must reach the build;
  - otherwise at most once a month.
- **What changes, in one commit, and nothing else:**
  - `SNAPSHOT` in `.github/actions/linux-deps/action.yml`;
  - every `Pin: version` in `jammy.pref`;
  - the two places this page names them: the "Linux system packages" row, and the
    `SNAPSHOT=` line under Prerequisites.
- **How:** follow the header of `jammy.pref`.
  - The new snapshot must be at least 7 days old, the same rule as for npm packages.
  - Each version is the newest one in the snapshot's `jammy`, `jammy-updates` and
    `jammy-security` pockets for that source package.
- **Who reviews:**
  - A reviewer who is not the author re-derives every version from the snapshot's
    `Packages.gz` files and checks the snapshot's age.
  - The owner merges.
  - Without both, the move does not merge.
- **What CI proves:** the pull request runs `linux-packages.yml`, whose paths filter
  takes `.github/actions/linux-deps/**`. That run:
  - installs from the new snapshot;
  - checks each pinned version;
  - records `apt_installed=` in `BUILDINFO-reference-linux-amd64.txt`, inside the
    artifact `unsigned-sums-reference-linux-amd64`.

### Re-checking the bytes after a move

A move changes the build environment, so the reference lines change with it. Each
release's lines belong to the snapshot at **that release's tag**.

1. **In the pull request:** compare `apt_installed=` in its
   `BUILDINFO-reference-linux-amd64.txt` with the last `main` run's. Every package that
   changed must be explained by the move: the five, the other binaries of their source
   packages, or their dependencies.
2. **After the merge:** the push to `main` runs `linux-packages.yml` again.
   - Rebuild that commit as in
     [Rebuild the reference build](#rebuild-the-reference-build-and-compare), with the
     new `SNAPSHOT` and `jammy.pref`.
   - `diff` your lines against that run's artifact: it must print nothing.
   - The smallest acceptable check is to re-run the workflow and diff the two
     artifacts. That only shows that CI matches CI; a rebuild of your own is the real
     test.
   - Do this before the next release.
3. **Checking any release:** use the `SNAPSHOT` and `jammy.pref` at that release's tag,
   not `main`'s.
   - First compare the versions you installed (`dpkg-query -W`) with that release's
     `BUILDINFO.txt` `apt_installed=`.
   - If they differ, your environment differs, and a byte mismatch tells you nothing
     about the build.

## Known non-determinism

- **Signatures and timestamps.** Authenticode and Apple signatures embed a signer
  certificate and an RFC 3161 timestamp. Azure Trusted Signing mints a fresh short-lived
  certificate per run, so two signings of identical bytes never match.
- **Compiled-in secret.** The attestation key (see above).
- **Embedded paths.** Rust embeds source paths (panic locations, debug-info remnants,
  the registry path of dependencies) and `strip = true` removes symbols but not all
  paths. Building from a different directory or with a different `CARGO_HOME` can change
  the binary. In our one test a copy of the tree in a different directory produced an identical
  binary (below), so paths did not leak into the executable there; that was one OS and
  not a bundle. Since MR-2359 every release build remaps both to fixed names
  (`/birdo`, `/cargo`) with `--remap-path-prefix`; run `reproducible.sh env` and yours
  does too.

  **The remap covers rustc only.** Build scripts compile C code through the `cc`
  crate:
  - ring's C and assembly;
  - libdbus, which `libdbus-sys` builds from source because `keyring` asks for
    `vendored`.

  The system C compiler gets no `-ffile-prefix-map`. So any path that code embeds
  (a `__FILE__` in an assertion, for example) follows the checkout and `CARGO_HOME`
  paths. In the one rebuild so far no such path reached the program: builds in two
  places, neither of them CI's, gave CI's bytes
  ([the result](#the-reference-build-of-v1457)). `BUILDINFO.txt` records that C toolchain.
- **Order of `md5sums` in the `.deb`.** The package carries a list with the MD5 of every
  installed file, `deb/control/md5sums`. The bundler does not sort it, and its order
  differed between CI and our rebuild. Up to v1.4.57 our checksum of this list depends on
  the order, so this one line can differ although every file is the same. If all
  `deb/data/` lines match, your list can differ from ours only in its order. Later
  releases sort the list before they take its checksum.
- **Tauri bundling.** The bundler builds NSIS/DMG/deb containers; file modification
  times and compression can vary (the NSIS toolchain itself is pinned since MR-2359).
  Since Tauri 2.10 the bundler also patches (and on Windows signs) a copy of the binary
  per bundle and then restores the unpatched binary in `target/`, which is the one
  `UNSIGNED-SHA256SUMS.txt` lists. Compare payloads, not containers.
- **macOS.** `sips` and `iconutil` generate `icon.icns`; the DMG is built with `hdiutil`
  (timestamps, volume UUID); notarisation staples a ticket. There is no Apple bitcode
  in this build (bitcode is gone since Xcode 14).
- **Runner image drift.** MSVC, Windows SDK, Xcode and the linker are those of the
  day's hosted runner image, which cannot be pinned; `BUILDINFO.txt` records them per
  build. The Linux build packages are pinned (above).
- **Windows linker timestamp.** MSVC's linker writes the link time into the PE header
  unless `/Brepro` is given; CI gives it (`reproducible.sh env`).
- **Xray.** The engine is **vendored** as an upstream release binary, not compiled by us.
  It reproduces as far as XTLS's own release does. Its hash is pinned and checked, and
  the corresponding-source asset names the Go toolchain and every Go module it links.

## Verification of this page

The Linux reference build of a release was rebuilt outside CI, and the Rust crate
(`src-tauri`) was built six times with the pinned toolchain on a macOS arm64 machine; see
the results below.

### The reference build of v1.4.57

Rebuilt on 24 December 2026 on a Linux x86-64 server of our own, outside CI, from a
fresh clone at `v1.4.57` (commit `ddb13bb6206a17c8f9a9b2f1b49e1057986bbb1c`), twice: two
checkouts and two `CARGO_HOME` folders at paths that differ from each other and from CI's.
The steps were those of
[Rebuild the reference build](#rebuild-the-reference-build-and-compare), with one
difference: the server runs Ubuntu 24.04, so the Ubuntu 22.04 packages (compiler, linker,
libraries, at the versions in the release's `BUILDINFO.txt`) were unpacked into a folder
and used as the compiler's `--sysroot` instead of being installed.

Both builds equal 10 of the 11 `reference-linux-amd64` lines of the release's
`UNSIGNED-SHA256SUMS.txt`, the program included:

| File | SHA-256, published and rebuilt |
|---|---|
| `birdo-vpn-desktop` | `4481bed88bc9f83a5812f7738186f39a12e3da730179d45af093533267a9e586` |
| `deb/control/control` | `9fa437eb1c554a05fefe7bdc2da67733f1be39321370de0fed4ac051d2f881b5` |
| `deb/control/postrm` | `bf3068a6a33025f4f3cac4e690269ce3c8307792c69b522d91a36a963c61e922` |
| `deb/data/usr/bin/birdo-vpn-desktop` | `daeccf8f308f71ee1ae2e7be8b7f2a852664a247a177ed7c40ede4b156b182dc` |
| `deb/data/usr/lib/BirdoVPN/resources/THIRD-PARTY-NOTICES.txt` | `d7348aad47119b6d0a33318fc428ce123fdf6cc302e19c94e530bc4bc068aa54` |
| `deb/data/usr/lib/BirdoVPN/resources/xray` | `8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed` |
| `deb/data/usr/share/applications/BirdoVPN.desktop` | `88477139c95b9b5cb3ab6b3d220e51134c4e4230a91f7ba58dc7227fffef31ba` |
| `deb/data/usr/share/icons/hicolor/128x128/apps/birdo-vpn-desktop.png` | `85199dfd16422fdbdb3fe53c98cbaba1b6c6a057784ce3cfd910ccec830dd16c` |
| `deb/data/usr/share/icons/hicolor/256x256@2/apps/birdo-vpn-desktop.png` | `dfd56a3b7e7a431e0f4ff988f20cc5179c92a833e1d3c2c3bc6ead5ac6e43f56` |
| `deb/data/usr/share/icons/hicolor/32x32/apps/birdo-vpn-desktop.png` | `81619441607f3d1ab921dfd07d25b75e36f2754aa1c812e738a71007806dba8a` |

The eleventh line, `deb/control/md5sums`, differs: published `ff19548628098a83cee23079f18ac82fe6e74322f3f762f6047cf8c98d43b425`,
rebuilt `94cf92210f60af5b48835a26429016af92bed2192b2028ea56b58ac08b31b874`. Both lists hold
the same seven lines in another order
([Known non-determinism](#known-non-determinism)).

### The Rust crate on macOS

Rust crate built on macOS 26.5.2 (arm64, Apple M3, Xcode 26.6 command line tools) with rustc 1.96.0
(`RUSTUP_TOOLCHAIN=1.96.0`), `cargo build --locked --release --bins --features tauri/custom-protocol`
in `src-tauri` (the CLI's own cargo invocation, host target `aarch64-apple-darwin`, a stub `dist/`,
no keys compiled in), `target/` removed before each build. The binary is the Tauri
executable alone, not a bundle.

| Build | Directory | SHA-256 of `birdo-vpn-desktop` (9,616,272 bytes) |
|---|---|---|
| 1 (first ever, cold cargo registry) | A | `1f7bd5e556c745540e5036aa0e6a3988826ebd3180d52b43e991b91abd0e0a69` |
| 2 | A | `385830188abd8ef50d21cd069a1b29d6824e49d4c7ec17575aeedb2114f38498` |
| 3 | A | `385830188abd8ef50d21cd069a1b29d6824e49d4c7ec17575aeedb2114f38498` |
| 4 (second session) | A | `385830188abd8ef50d21cd069a1b29d6824e49d4c7ec17575aeedb2114f38498` |
| 5 (second session) | A | `385830188abd8ef50d21cd069a1b29d6824e49d4c7ec17575aeedb2114f38498` |
| 6 (second session) | B (a different path, copied tree) | `385830188abd8ef50d21cd069a1b29d6824e49d4c7ec17575aeedb2114f38498` |

Builds 2 to 6 are bit-identical (`cmp` finds 0 differing bytes between builds, including across
two directories). The very first build, on a machine that had not built this crate before, produced
a different binary of the same size. We did not find the cause (a guess is a cold-start input such as
the fresh registry download, but that is unproven). Treat a first, cold build as a possible source of a
mismatch and build twice. This was one machine and one OS; it says nothing about Windows or Linux.

## Gaps we know about

- The shipped binaries compile in the attestation key, so only the
  reference build (Linux) is a bit-for-bit target; there is no Windows or macOS
  reference build.
- Runner images cannot be pinned on GitHub-hosted runners; `BUILDINFO.txt` records them.
- Containers (`.deb`, NSIS, DMG) are not claimed reproducible; payloads are.
- The recorded rebuild of the reference build ([v1.4.57](#the-reference-build-of-v1457))
  is our own, on another machine. Nobody outside has reported one yet.
  If you rebuild a release, please tell us the result, whether your files match or not:
  [open an issue](https://github.com/BirdoVPN/Desktop-Client/issues/new) with the release, your
  SHA-256 lines and the system you built on. Issues are public.
- C code built through the `cc` crate (ring, the vendored libdbus) is not path-remapped.
  It made no difference in that rebuild, but nothing enforces it
  ([Known non-determinism](#known-non-determinism)).
- While `snapshot.ubuntu.com` cannot serve the pinned snapshot, no release can publish,
  unless the owner uses the break-glass in
  [The Linux package snapshot](#the-linux-package-snapshot-outages-moving-the-pin-re-checking).
- `release.yml` is the authoritative build recipe; where this page and it differ, follow it.
