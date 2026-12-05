# Privileged helper: a design that keeps the GUI unprivileged on macOS and Linux

> **Status: design for owner approval (MR-2105, AUD-DESK-20), written 2026-12-05.**
> No code changes with this document. The register closure for MR-2105 is:
> - the owner approves a helper design (this document);
> - it is implemented and shipped in a published Desktop release;
> - the DMG-signing half follows the recorded MR-1127 decision.
>
> Facts are cited from Desktop-Client main `800fe9b`.

## 1. The problem

On macOS and Linux the **whole** Tauri app runs as root: webview, IPC, HTTP
client and credential store. `src-tauri/src/utils/elevation.rs` says so
plainly: "There is no per-command elevation broker: a renderer/webview
compromise is therefore an Administrator/root compromise."
- Every VPN command checks `is_elevated()` first and refuses with
  `not_elevated` otherwise (`commands/vpn.rs`, `commands/session.rs`,
  `commands/killswitch.rs`).
- The README tells Linux users to start the app with `sudo -E birdo-vpn-desktop`.
- macOS users start the binary inside the app bundle with `sudo`
  (`docs/UNINSTALL.md`).

Running the GUI as root also breaks things that have nothing to do with the
tunnel. The 2026-11-18 macOS smoke recorded two of them in the register row
(Desktop 1.4.55, unsigned arm64 build, run on the Mac build host):

1. **A non-root launch cannot keep its settings.** A root run on 2026-11-10
   had created the settings folder root-owned, mode 0700. The non-root app
   logged three "owned by another user" warnings (`utils/root_state.rs`). A
   process that is not root cannot move a root-made folder, so the user's
   settings are lost until someone deletes the folder by hand.
2. **A non-root launch raises a login-keychain prompt.** keyring's macOS
   backend uses the EFFECTIVE user's keychain:
   - as root, it addresses root's login keychain, which "is normally absent or
     locked with no Aqua session to unlock it" (`commands/settings.rs`, above
     the settings-key fallback);
   - as the user, it reaches the user's keychain. An unsigned build's code
     identity changes with every build, so the keychain asks again. The
     register ties keychain-on-upgrade to Developer ID signing
     (MR-1116 → MR-2264, MR-2230).

The code has worked around these: a root-only state folder
(`/var/db/birdovpn` on macOS, `/var/lib/birdovpn` on Linux, in
`root_state.rs`), a settings-key file beside `settings.json` instead of the
keychain, and `make_private` to set aside a folder another user made. Each of
these exists only because the GUI is root. None removes the root webview.

## 2. The design in one paragraph

Split the app in two. A small **privileged helper** runs as root, is started
by the OS service manager (launchd on macOS, systemd on Linux), and owns
everything that needs root. The **GUI** (Tauri: webview, API client, sign-in,
settings, tray) runs as the logged-in user and talks to the helper over a
local socket. It uses a short list of typed verbs and is checked on every
connection. The GUI never runs as root again. A compromised webview can then
ask the helper for those verbs only, not for root.

## 3. What moves to the helper, what stays in the GUI

| Concern | Today (all as root, in one process) | Helper (root) | GUI (user) |
|---|---|---|---|
| TUN device + WireGuard data plane | `vpn/tunnel_macos.rs` (utun), `vpn/tunnel_linux.rs` (`/dev/net/tun`), `vpn/data_plane.rs`, `vpn/wireguard_new.rs` | ✅ owns the device and the packet loop, so **the tunnel survives the GUI exiting** | sends the peer config, shows status |
| Routes + route journal | `/sbin/route`, `ip`, `vpn/route_journal.rs` (`/run/birdovpn`, `/var/run/birdovpn`) | ✅ | — |
| Kill switch | pf anchor (`vpn/pf_policy.rs`, `pfctl`), iptables/ip6tables (`vpn/firewall_linux.rs`, `vpn/iptables_policy.rs`) | ✅ | asks for a mode |
| DNS | macOS `networksetup` + `dscacheutil`; Linux `/etc/resolv.conf` / `resolvectl` (`vpn/tunnel_linux.rs`, `vpn/dns_hold.rs`) | ✅ | asks for "tunnel DNS" or custom servers (validated IPs only) |
| Crash recovery state | `/var/db/birdovpn`, `/var/lib/birdovpn` (`utils/root_state.rs`), `vpn/emergency_teardown.rs` | ✅ (already root-only paths; the rules in `root_state.rs` carry over unchanged) | — |
| Stealth (Xray) | `vpn/xray.rs` spawns the bundled xray | ✅ starts it as a child under an unprivileged system user (§6), and installs the bypass route | sends the stealth config |
| Sign-in, tokens, API calls, BirdoPQ exchange | `storage/credentials.rs` (keyring), `api/`, `vpn/birdo_pq.rs` | — | ✅ in the **user's** keychain / Secret Service, where keyring was always meant to write |
| `settings.json`, its HMAC key, consent | Tauri's config folder under HOME, written by root (`commands/settings.rs`, `root_state::make_private`) | — | ✅ written by the user who owns the folder; the key can live in the user's keychain again |
| Updater | Tauri updater (`commands/updater.rs`) | updated in lockstep with the app (§7) | ✅ |

The GUI still does every network call to the Birdo API, holds the session
tokens and derives the BirdoPQ material. The helper receives a finished
WireGuard config (keys, PSK, endpoint, allowed IPs, DNS) and applies it.

## 4. The socket API

One local socket, one request per message (length-prefixed JSON), versioned:

| Verb | Arguments (all typed, all validated in the helper) |
|---|---|
| `hello` | protocol version. A mismatch is refused with both versions, and the GUI tells the user to update |
| `connect` | WireGuard config, optional stealth config, kill-switch mode, DNS choice, split-tunnel list, multi-hop pair |
| `disconnect` | — |
| `status` | — (a stream of state changes) |
| `set_killswitch` | `off` \| `on` \| `persistent` |
| `set_split_tunnel` | a list of CIDRs / app ids (no paths, no commands) |
| `port_forward` | add/remove, port numbers only |
| `recover` | runs the existing crash recovery (`emergency_teardown`, DNS journal, route journal) |
| `reclaim_config_dir` | one-shot migration (§8). The helper derives the path from the CALLER's uid and its passwd home, never from the request |

Rules:
- **No verb takes a file path, a program name or a shell string.** The only
  inputs are keys, addresses, ports, CIDRs and enums. They are parsed into
  Rust types before anything runs, and anything else is refused.
- The helper keeps today's no-follow, root-only file rules
  (`root_state.rs`), and its own argv-safe calls to `pfctl`, `ip`,
  `iptables`, `networksetup` and `resolvectl`.
- One GUI at a time drives the tunnel. A second connection gets read-only
  `status` until the first one closes.

## 5. Who may talk to the helper

### Linux: systemd + polkit

- `birdo-vpn-helper.socket` listens on `/run/birdo-vpn/helper.sock`,
  mode 0666. The socket's mode is not the check; polkit is.
  `birdo-vpn-helper.service` is socket-activated, so no daemon runs until the
  GUI first connects.
- Each connection reads the peer's uid and pid with `SO_PEERCRED`. Each
  state-changing verb then asks polkit, over the system bus, `CheckAuthorization`
  for the caller's process (pid + start time, so a reused pid cannot pass):

  | polkit action | allow_active | allow_inactive | allow_any |
  |---|---|---|---|
  | `app.birdo.vpn.tunnel` (connect, disconnect, kill switch on/off, split tunnel, port forward) | `yes` | `auth_admin` | `no` |
  | `app.birdo.vpn.persistent-killswitch` (blocks all traffic, survives reboot) | `auth_admin_keep` | `auth_admin` | `no` |
  | `app.birdo.vpn.reclaim` (§8) | `yes` | `no` | `no` |

  A user at the local, active session connects without a password, as with
  NetworkManager VPNs. A remote or inactive session, or a process of another
  user, is asked for admin or refused. `status` needs no authorization.
- The deb ships:
  - the unit and the socket under `/usr/lib/systemd/system/`;
  - the policy under `/usr/share/polkit-1/actions/app.birdo.vpn.policy`;
  - the helper binary under `/usr/lib/birdo-vpn/`;
  - a `postinst` that runs `systemctl daemon-reload` and enables the socket;
  - an extended `postrm.sh` (it already exists) that disables both units.
- The service is sandboxed:
  - `ProtectSystem=strict`, with `ReadWritePaths=` limited to
    `/var/lib/birdovpn`, `/run/birdovpn` and the resolv.conf targets the client
    already allows (`tunnel_linux.rs`: `/etc/resolv.conf`,
    `/run/NetworkManager/resolv.conf`, `/run/resolvconf/resolv.conf`);
  - `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID`.
    The last two are only for starting xray as its own user;
  - `NoNewPrivileges=yes`, `ProtectHome=yes`, `PrivateTmp=yes`;
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`.

  A full-root helper without these is no better than today's root GUI by
  much. The bounding set is the point.
- Not chosen: `CAP_NET_ADMIN` on the GUI binary (`setcap`), which `main.rs`
  mentions. It would give the webview process the network admin capability.
  It also does not cover `/etc/resolv.conf` or the iptables state files, so it
  does not remove root.

### macOS: launchd (SMAppService)

- The helper is a LaunchDaemon inside the app bundle
  (`Contents/Library/LaunchDaemons/app.birdo.vpn.helper.plist`, with
  `BundleProgram` pointing at `Contents/MacOS/birdo-vpn-helper`). The GUI
  registers it with `SMAppService.daemon(plistName:)`. The user approves it
  once in System Settings → General → Login Items, and the GUI shows that
  state.
- The socket is `/var/run/birdo-vpn/helper.sock`, owned root:admin, mode 0660.
- Each connection reads the peer's audit token and checks its **code
  signature** against a designated requirement: the app's bundle identifier
  and the team's Developer ID. The uid alone (`getpeereid`) is not enough:
  any process of that user would pass.
- The unsigned DMG blocks this design, for three reasons:
  1. there is no Developer ID, so there is no team identity for the helper to
     check the GUI against, and no stable identity for launchd and Login Items
     to tie the daemon to (an unsigned build's identity changes with every
     build);
  2. `SMAppService` needs macOS 13, while `tauri.conf.json` sets
     `minimumSystemVersion` to 12.0. The deprecated `SMJobBless` would cover
     12, but it needs signing too;
  3. a checkpoint before implementing anything: verify on the Mac build host
     how `SMAppService.register()` behaves for an ad-hoc-signed bundle. This
     document assumes it is refused or unusable; that is not yet proven here.

## 6. Xray under the helper

xray needs no root: it listens on loopback and dials out. The helper starts it
as a child under a dedicated system user:
- Linux: a `birdovpn-xray` user, or `DynamicUser=` in a separate unit;
- macOS: a `_birdovpn` role account.

The helper installs only the bypass route for the xray server address, as the
tunnel code does today. xray's binary integrity checks
(`XRAY_BINARY_SHA256`, `vpn/xray.rs`) move to the helper unchanged.

## 7. Updates and versioning

- The GUI and the helper ship in the same package (deb, or app bundle) and
  carry the same version. The `hello` verb compares protocol versions; a
  mismatch never half-works.
- Linux: `apt` replaces both. `postinst` restarts the helper only while no
  tunnel is up, otherwise at the next disconnect, so an upgrade does not
  drop a running tunnel.
- macOS: the helper is inside the bundle, and launchd runs the bundle's copy.
  An update replaces the bundle; the GUI re-registers on first launch after
  an update if the registered version differs.

## 8. Migration from the root GUI

- The first helper start adopts the root-only state that already exists
  (`/var/lib|db/birdovpn`, `/run/birdovpn`). It runs `recover` before
  anything else, as the root GUI does at start today.
- **The settings folder that root runs left root-owned** (the 11-18 evidence)
  is repaired by `reclaim_config_dir`:
  1. The helper resolves the calling uid's home from passwd and that user's
     Tauri config folder under it.
  2. If root owns that folder, the helper sets it aside and makes a new
     folder owned by the user, 0700. This is the `make_private` logic in
     `root_state.rs`.
  3. It carries over only the `CONFIG_FILES` names that root itself wrote,
     re-owned to the user. Nothing else in the folder is read.
  4. After a successful reclaim, the GUI moves the settings HMAC key from the
     0600 file into the user's keychain.
- Sign-in tokens that a root run stored in root's keychain or keyring cannot
  be read by the user's GUI. **The user signs in once after the switch.**
  That is simpler and safer than copying credentials across users.
- A GUI that finds no helper (an old package, a refused approval on macOS)
  keeps today's behaviour for one release: it shows the existing
  `not_elevated` message and the "start as root" instructions. The release
  after that drops the root path.

## 9. The DMG-signing half (MR-1127)

The recorded owner decision (2026-10-01, MR-1127; `release.yml`
`mac-app-store` and `build-macos` jobs):
- the Tauri DMG ships **unsigned and un-notarised** while the Mac App Store
  app is not live (there is no Apple Developer account for Developer ID);
- the release workflow stops building the DMG automatically as soon as
  Apple's lookup shows the App Store app is live.

What follows for MR-2105:
- **Build the Linux helper first** (§5, systemd + polkit). It needs no signing
  decision, and the deb is the long-term Linux channel (the AppImage is gone,
  owner decision 2026-10-28).
- **Do not build the macOS helper for the unsigned DMG.** §5 explains why it
  cannot authenticate the GUI or register reliably without Developer ID.
- **The DMG retires itself when the App Store app goes live.** The macOS half
  of MR-2105 is then closed by that event, not by code. The App Store app
  (Mobile-Client `iosApp`, with a sandboxed macOS `PacketTunnel` extension)
  is a NetworkExtension app whose UI is unprivileged by construction.
- If the owner ever decides to keep a **signed** DMG alongside the store app
  (a new decision, which needs Developer ID), §5's macOS design is the plan,
  with `minimumSystemVersion` raised to 13.
- Until one of those happens, macOS DMG users keep starting the app with
  `sudo`, as today. The two symptoms in §1 stay known issues.

## 10. Windows (for completeness)

MR-681 (a LocalSystem service with an unelevated UI) was folded into MR-2105
on 2026-11-17. The same split applies:
- a Windows service owns the tunnel, WFP and DNS (`vpn/wfp*.rs`,
  `vpn/win_machine_state.rs`);
- the UI runs as the user and talks over a named pipe, whose DACL plus a
  check of the client's signed image take polkit's place.

It is not part of this design's first phase. Windows needs a device test
before any release (MR-681).

## 11. Phases and what each one proves

| Phase | Scope | Done when |
|---|---|---|
| 0 | This design | the owner approves it (the MR-2105 closure's first clause) |
| 1 | Linux helper: socket API, polkit actions, systemd sandbox, deb packaging, `reclaim_config_dir`, GUI as the user | a published Desktop release where, on a real Linux machine: the GUI runs unprivileged; connect, disconnect and the kill switch work; the tunnel survives closing the GUI; a second user's process is refused; the MR-1116 Linux run passes |
| 2 | macOS | closed by the App Store app going live (DMG retired), OR, only after a new owner decision for a signed DMG: §5's launchd design |
| 3 | Windows service split (MR-681) | its own design and device test |

Tests for phase 1:
- unit tests that every verb refuses a path, a shell string or an
  out-of-range value;
- a test that a client with no polkit authorization is refused;
- a packaging test (`linux-packages.yml`) that the deb installs the unit,
  the socket and the policy file;
- a device run, because CI containers have no systemd or polkit session.

## 12. Decisions for the owner

1. Approve the split (§2-§4) and the Linux-first order (§9).
2. Approve the polkit defaults (§5): no password for the local active
   session; admin for a persistent kill switch.
3. Confirm the macOS half closes with the App Store app (§9), rather than by
   building a signed DMG helper.
4. Confirm a one-release overlap where a GUI without a helper still offers the
   "start as root" path (§8).
