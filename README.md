# BirdoVPN — Desktop Client

Cross-platform desktop VPN client for [Birdo.app](https://birdo.app), built with
[Tauri](https://tauri.app) — a TypeScript/React frontend wrapped in a Rust core.

- **Product:** `BirdoVPN`  •  **Bundle ID:** `uk.birdo.vpn.desktop`  •  **Targets:** Windows (NSIS), macOS (DMG/app — **ad hoc signature, not notarised**, see below), Linux (.deb)
- **Licence:** source-available under CC BY-NC 4.0 (see `LICENSE`) — not an OSI open-source licence. © Birdo Networks Ltd.
- **Version** is the single source of truth in `src-tauri/tauri.conf.json` **and** `package.json` — they **must match** (CI enforces this; a mismatch fails the release build).

## Layout
```
src/          TypeScript/React UI (Vite)
src-tauri/    Rust core — WireGuard tunnel, cert-pinning, IPC commands
  tauri.conf.json   app identity, bundle targets, updater config
docs/         signing, release, verification, store-listing guides
scripts/      build/release helpers
```

## Develop
```bash
npm install
npm run tauri:dev      # run the app with hot-reload
npm run type-check     # tsc --noEmit
npm run lint           # eslint (max-warnings 0)
npm run test:run       # vitest
```

## Build
```bash
npm run tauri:build    # produces installers under src-tauri/target/release/bundle/
```

To rebuild a release from its tag and compare the result with the published
artefacts, follow [BUILD-INSTRUCTIONS.md](BUILD-INSTRUCTIONS.md).

## Install
Download from the [latest release](https://github.com/BirdoVPN/Desktop-Client/releases/latest)
([verify the download](docs/VERIFICATION.md) first):

- **Windows:** `BirdoVPN_<version>_Windows_x64-setup.exe`. It updates itself in the app.
- **macOS:** `BirdoVPN_<version>_macOS_aarch64.dmg` (Apple silicon) or `..._macOS_x64.dmg` (Intel).
  The tunnel needs administrator rights, and macOS does not ask for them when you
  open the app. Start it in Terminal, and keep that window open:
  ```bash
  sudo /Applications/BirdoVPN.app/Contents/MacOS/birdo-vpn-desktop
  ```
- **Linux (Debian, Ubuntu and derivatives, x86_64):** the `.deb` only.
  ```bash
  sudo apt install ./BirdoVPN_<version>_Linux_amd64.deb
  ```
  Upgrade by installing the next release's `.deb` the same way. The tunnel needs
  root, so start BirdoVPN in a terminal:
  ```bash
  sudo birdo-vpn-desktop
  ```
  If you have started it with `sudo -E` so far, BirdoVPN kept its settings in
  your own home folder. Without `-E` it uses root's folder, so it starts like new
  once: sign in and choose your settings again. Ubuntu 26.04 ignores `-E`, so
  there this happens after the upgrade.

  Closing the window does not quit BirdoVPN, and while it runs, a second start with
  `sudo` ends by itself. To quit it, use the menu of its tray icon. Where there is no
  tray icon, see [the other ways to quit it](docs/UNINSTALL.md#before-you-start).

  The old folders in your home still belong to root. If you open BirdoVPN without
  `sudo`, it cannot save anything there. To give them back to yourself, quit
  BirdoVPN and run:
  ```bash
  sudo chown -R "$USER": ~/.config/BirdoVPN ~/.config/uk.birdo.vpn.desktop ~/.local/share/BirdoVPN ~/.local/share/uk.birdo.vpn.desktop
  ```
  If one of the folders does not exist, the command says so and does the others.
  A start with `sudo -E` makes them root's again.

**No AppImage any more.** Owner decision 2026-10-28: the AppImage carried its own
copies of about 100 Ubuntu libraries, with the licence duties that brings, so Linux
ships as a `.deb` only. 1.4.50 was the last AppImage, and the in-app updater does not
move an AppImage to the `.deb`. To switch: quit the AppImage, install the `.deb` as
above, then delete the AppImage file. The `.deb` is the same app (same identifier and
folders), so settings and sign-in normally carry over when you start it the same way
you started the AppImage; if not, sign in again. To remove the AppImage's data
instead, see [`docs/UNINSTALL.md`](docs/UNINSTALL.md#linux-an-appimage-from-1450-or-earlier).
Other distributions (Fedora, Arch, ...) have no package for now.

## Uninstall
Removing the app keeps its data (keys, tokens, logs, crash reports) unless you
ask for it to go: the Windows uninstaller's **Delete this user's app data**
box (that Windows account's data), `apt purge` for the .deb, and on macOS (and
an AppImage from 1.4.50 or earlier) the app's own cleanup flag. See
[`docs/UNINSTALL.md`](docs/UNINSTALL.md).

## Release
Pushing a `v*` tag triggers the unified Windows/macOS/Linux release build that is
published as the **Latest** auto-update release. See [`docs/CODE_SIGNING.md`](docs/CODE_SIGNING.md),
[`docs/azure-trusted-signing-setup.md`](docs/azure-trusted-signing-setup.md) and
[`docs/RELEASE-SECRETS.md`](docs/RELEASE-SECRETS.md). Signing secrets live in the operator
vault, never in the repo.

What is signed, today: Windows tag builds are Authenticode-signed (Azure Trusted
Signing) and every release's artefacts are listed in one `SHA256SUMS.txt` that carries a
Sigstore (cosign keyless) signature ([verify a download](docs/VERIFICATION.md)).
The **macOS** desktop build (the DMG) is **not** Developer-ID signed or notarised:
the app in it carries an ad hoc signature (no developer name), so macOS asks before
the first start ([what to click](docs/CODE_SIGNING.md#macos-gatekeeper)). (BirdoVPN does have an Apple Developer
account, used for the iOS app on the App Store and the Mac App Store app, which is
not yet on sale; neither changes how this DMG is built.) No release
artefact is PGP-signed.

**Kill switch limit.** The kill switch only protects while the app is running. On
macOS and Linux, Quit, closing the Terminal that BirdoVPN was started from and a plain
`kill` remove the block. On a Mac the restart into an update does too, and the text
beside its button says so. If the app is ended by force (Force Quit, `kill -9`), the
block stays: nothing leaves outside the VPN, and the computer has no internet. To get
it back, start BirdoVPN again as an administrator, or restart the computer
([step by step](docs/UNINSTALL.md#no-internet-after-birdovpn-was-ended-by-force-macos-linux)).
On a Mac that start keeps the block, also after a crash that had removed it, and asks:
connect again, or turn the internet back on. If another program has rules in the Mac's
packet filter (`pf`) by then, or `pf` cannot be read, BirdoVPN leaves it alone: it puts
no block back and does not ask. On Linux the start removes the block. With the kill
switch off, websites may not open on Linux either after the app was ended by force
during a connection: start it once, or restart the computer. On Windows the
block is a dynamic WFP session: Windows removes it if the app is closed or crashes,
and it does not exist before the app starts.

From 1.4.57 the app sends **no crash or error reports**. A crash file and the
diagnostic log stay on your device, and Settings › Privacy & Security › Delete Logs Now
removes them. (1.4.45 to 1.4.56 sent crash and error reports to Sentry only if the user
had turned that on; older builds sent them without asking.)

## Related
- `../birdo-shared/` — shared `protocol.json` + `cert-pins.json` contract (CA-chain SPKI pins are mirrored here in `third_party/cert-pins.json`).
- `../birdo-web/` — backend that serves the auth/session/VPN APIs and the Tauri update manifest.
