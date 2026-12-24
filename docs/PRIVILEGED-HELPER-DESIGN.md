# Privileged helper: a design that keeps the GUI unprivileged on Windows, Linux and macOS

> **Status: design for owner approval (MR-2105, AUD-DESK-20), written 2026-12-05.**
> **Revised 2026-12-24: Windows comes first (MR-681), as Desktop 1.5.0.** The
> owner decided on 2026-10-07 and 2026-11-13 to split the Windows app, before
> Linux and macOS. The first version of this document put Windows last. §10
> is now the design of the first phase. §4 to §9 stay the design for Linux
> and macOS.
>
> No code changes with this document. The register closure for MR-2105 is:
> - the owner approves a helper design (this document);
> - it is implemented and shipped in a published Desktop release;
> - the DMG-signing half follows the recorded MR-1127 decision.
>
> MR-681 closes with a published Desktop release whose window runs without
> administrator rights on Windows (§11, phase 1).
>
> Facts are cited from Desktop-Client main `800fe9b`; those in §10 from main
> `9f92fa1`.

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

Windows has the same design with administrator rights in the place of root:
`src-tauri/app.manifest` asks for `requireAdministrator`, so the webview runs
elevated there too. §10 says what is different on Windows.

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
by the OS service manager (the Service Control Manager on Windows, systemd on
Linux, launchd on macOS), and owns everything that needs root or
administrator rights. The **GUI** (Tauri: webview, API client, sign-in,
settings, tray) runs as the logged-in user and talks to the helper over a
local socket (on Windows a named pipe). It uses a short list of typed verbs
and is checked on every connection. The GUI never runs as root again. A
compromised webview can then ask the helper for those verbs only, not for
root.

What the verbs still allow, stated plainly. On Linux, under the polkit default
in §5 (`allow_active=yes`), ANY process of the user at the active local
session can call `connect`, not only the Birdo GUI. It can pass any WireGuard
peer and any DNS, and so send all of that machine's traffic through a server
of its choosing. Today the same process would need `sudo` for that.
NetworkManager VPNs follow this same model. Whether the helper should accept
only peers from a signed Birdo server list is owner decision 5 (§12). On
macOS (§5) the code-signature check narrows the caller to the Birdo GUI
itself, provided the GUI meets §5's Hardened Runtime conditions.

## 3. What moves to the helper, what stays in the GUI

| Concern | Today (all as root, in one process) | Helper (root) | GUI (user) |
|---|---|---|---|
| TUN device + WireGuard data plane | `vpn/tunnel_macos.rs` (utun), `vpn/tunnel_linux.rs` (`/dev/net/tun`), `vpn/data_plane.rs`, `vpn/wireguard_new.rs` | ✅ owns the device and the packet loop, so **the tunnel survives the GUI exiting** | sends the peer config, shows status |
| Routes + route journal | `/sbin/route`, `ip`, `vpn/route_journal.rs` (`/run/birdovpn`, `/var/run/birdovpn`) | ✅ | — |
| Kill switch | pf anchor (`vpn/pf_policy.rs`, `pfctl`), iptables/ip6tables (`vpn/firewall_linux.rs`, `vpn/iptables_policy.rs`) | ✅ | asks for a mode |
| DNS | macOS `networksetup` + `dscacheutil`; Linux `/etc/resolv.conf` / `resolvectl` (`vpn/tunnel_linux.rs`, `vpn/dns_hold.rs`) | ✅ | asks for "tunnel DNS" or custom servers (validated IPs only) |
| Crash recovery state | `/var/db/birdovpn`, `/var/lib/birdovpn` (`utils/root_state.rs`), `vpn/emergency_teardown.rs` | ✅ (already root-only paths; the rules in `root_state.rs` carry over unchanged) | — |
| Stealth (Xray) | `vpn/xray.rs` spawns the bundled xray | ✅ starts it as its own unit or daemon under an unprivileged identity (§6), and installs the bypass route | sends the stealth config |
| WireGuard and BirdoPQ secrets | `vpn/wireguard_new.rs`, `vpn/birdo_pq.rs` | ✅ makes the keys for each connection, keeps the secret halves and derives the PSK | sees the public halves only |
| Sign-in, tokens, API calls | `storage/credentials.rs` (keyring), `api/` | — | ✅ in the **user's** keychain / Secret Service, where keyring was always meant to write |
| `settings.json`, its HMAC key, consent | Tauri's config folder under HOME, written by root (`commands/settings.rs`, `root_state::make_private`) | — | ✅ written by the user who owns the folder; the key can live in the user's keychain again |
| Updater | Tauri updater (`commands/updater.rs`) | updated in lockstep with the app (§7) | ✅ |

The GUI still does every network call to the Birdo API and holds the session
tokens. The secrets of a connection stay in the helper, on every platform
(owner decision, 2026-11-13):
1. the GUI asks the helper for the public keys of a new connection
   (`prepare_session`, §4);
2. the GUI sends them to the Birdo API and gets the server's answer;
3. the GUI passes that answer to the helper (`connect`). The helper derives
   the PSK itself and applies the config.

So neither the WireGuard key, the ML-KEM secret nor the BirdoPQ PSK ever
crosses the socket or exists in the process that runs the webview. One secret
still passes through the GUI: when a connection does without BirdoPQ, the PSK
is made by the server and comes with its answer.

## 4. The socket API

One local socket, one request per message (length-prefixed JSON), versioned:

| Verb | Arguments (all typed, all validated in the helper) |
|---|---|
| `hello` | protocol version. A mismatch is refused with both versions, and the GUI tells the user to update |
| `prepare_session` | none. The helper makes a new WireGuard key and a new ML-KEM key pair, and returns a session id and the two public keys. The id works once, on this connection only. It needs the same authorization as `connect` |
| `connect` | session id, the server's WireGuard config with the BirdoPQ answer (or, without BirdoPQ, the server's PSK), optional stealth config, kill-switch mode, DNS choice, split-tunnel list, multi-hop pair |
| `disconnect` | — |
| `status` | — (a stream of state changes). The full state (endpoint, assigned address, DNS, kill switch) goes to root and to the uid that holds the active connection. Any other caller, on a live or a lapsed tunnel, needs both the tunnel action and the admin action for it (§5, the ownership rules below). With the tunnel action alone it gets `busy` and the kill-switch mode (`off`, `on` or `persistent`), and nothing more: the endpoint, address and DNS stay hidden. With neither it gets `busy` or `idle` and nothing more |
| `set_killswitch` | `off` \| `on` \| `persistent` |
| `set_split_tunnel` | a list of CIDRs / app ids (no paths, no commands) |
| `port_forward` | add/remove, port numbers only |
| `recover` | no arguments. Runs the existing crash recovery (`emergency_teardown`, DNS journal, route journal) on leftover state only. **Refused while a tunnel is up**, from every uid, the owner's included: a live tunnel is ended with `disconnect`. With no tunnel up, a caller needs the tunnel action (on Linux `app.birdo.vpn.tunnel`, §5). The helper's own run at start-up (§8) has no caller |
| `reclaim_config_dir` | one-shot migration (§8). Nothing under HOME is ever written, renamed or chowned by root. The read itself runs in a separate oneshot unit, never in the helper. The helper starts that unit for the CALLER's verified uid (never a value from the request), and returns the bytes of the root-owned `CONFIG_FILES` |

Rules:
- **No verb takes a file path, a program name or a shell string.** The only
  inputs are keys, addresses, ports, CIDRs and enums. They are parsed into
  Rust types before anything runs, and anything else is refused.
- The helper keeps today's no-follow, root-only file rules
  (`root_state.rs`), and its own argv-safe calls to `pfctl`, `ip`,
  `iptables`, `networksetup` and `resolvectl`.
- One GUI at a time drives the tunnel. A second connection from the same uid
  gets read-only `status` until the first one closes. A connection from
  another uid gets `busy` only, plus the kill-switch mode if it passes the
  tunnel action. It sees the full state only with the admin action as well.
- **A tunnel belongs to the uid that brought it up.** While it is up, a
  state-changing verb from any other uid is refused unless that caller passes
  an admin check:
  - the verbs are `connect` (with its `prepare_session`), `disconnect`,
    `set_killswitch`, `set_split_tunnel` and `port_forward`;
  - on Linux the foreign caller needs BOTH polkit actions (§5):
    `app.birdo.vpn.tunnel`, the seat check every caller needs, and
    `app.birdo.vpn.tunnel-other-user`, the admin check. Either one alone is
    refused;
  - on macOS it needs the admin right through Authorization Services (§5).

  With fast user switching, user B could otherwise drop or re-point user A's
  system-wide tunnel. `recover` is not on the list: it is refused while any
  tunnel is up (the table above), so no uid can end a live tunnel with it.
- **When the owner logs out, the tunnel stays up and its ownership lapses.**
  - On Linux the helper watches logind on the system bus
    (`SessionRemoved`). When the owning uid has no session left, ownership
    lapses. A session in logind's `closing` state (the user logged out, but
    some processes remain) counts as gone. So does a uid that only has
    lingering user services (`loginctl enable-linger`).
  - A lapsed tunnel can be ended or replaced by the next user at the seat,
    but not driven. A caller other than the old owner that passes
    `app.birdo.vpn.tunnel` (the seat check) gets:
    - `disconnect` and `set_killswitch off`, on the seat check alone, so the
      next user is never left with someone else's tunnel or a blocked
      network;
    - a fresh `connect` under the caller's own login, on the seat check
      alone. It replaces the old owner's tunnel, and the caller owns the new
      one;
    - nothing else on the seat check alone: its `status` gets `busy` and the
      kill-switch mode only. Every other state-changing verb
      (`set_killswitch on` or `persistent`, `set_split_tunnel`,
      `port_forward`), and full `status`, needs
      `app.birdo.vpn.tunnel-other-user` (admin) as well, the same as for a
      tunnel whose owner is still logged in. Passing it does not make the
      caller the owner.
  - Why: otherwise the next caller at the seat could drive the old owner's
    still-live tunnel with no admin check: the old owner's account and exit
    IP, its port forwards and split tunnel, and its full status.
  - If the old owner logs back in, the tunnel is its own again.
  - Until one of those happens, full `status` goes to root and to a caller
    that passes both actions. A caller with the seat check alone gets `busy`
    and the kill-switch mode; anyone else gets `busy`.
  - Not chosen:
    - disconnecting at logout, which would drop the tunnel and kill switch
      for whoever uses the machine next;
    - keeping the owner for good, which would make the next user need admin
      to manage a tunnel nobody logged in is using.
  - macOS (phase 3) follows the same rule. Its session source is settled
    with the rest of §5's macOS checks.

## 5. Who may talk to the helper

### Linux: systemd + polkit

- `birdo-vpn-helper.socket` listens on `/run/birdo-vpn/helper.sock`,
  mode 0666. The socket's mode is not the check; polkit is.
  `birdo-vpn-helper.service` is socket-activated, so no daemon runs until the
  GUI first connects.
- Each connection reads the peer's uid and pid with `SO_PEERCRED` (and its
  pidfd with `SO_PEERPIDFD` where the kernel has it). Each state-changing verb
  then asks polkit, over the system bus, `CheckAuthorization` for the caller's
  process. The subject is a `unix-process` given by pidfd where polkit is 121
  or newer, and by pid + start time as the fallback. Either way, a reused pid
  cannot pass.
- Every check passes the `AllowUserInteraction` flag. An `auth_admin` or
  `auth_admin_keep` result then prompts through the polkit agent of the
  caller's session; without the flag, polkit returns a challenge and the verb
  is refused.
  - The helper runs each check asynchronously, so a caller sitting at a
    password prompt never blocks other connections, the owner's `disconnect`
    included.
  - Each check carries a cancellation id. On a fixed timeout, or when the
    caller's connection closes, the helper calls `CancelCheckAuthorization`
    and refuses the verb.
  - A session with no polkit agent cannot answer a prompt, so its `auth_*`
    checks fail and the verb is refused.

  | polkit action | allow_active | allow_inactive | allow_any |
  |---|---|---|---|
  | `app.birdo.vpn.tunnel` (connect, disconnect, kill switch on/off, split tunnel, port forward, `recover` with no tunnel up; `busy` and the kill-switch mode from `status` for a uid that does not hold the connection) | `yes` | `auth_admin` | `no` |
  | `app.birdo.vpn.persistent-killswitch` (blocks all traffic, survives reboot) | `auth_admin_keep` | `auth_admin` | `no` |
  | `app.birdo.vpn.tunnel-other-user` (a state-changing verb from a uid that does not hold the active tunnel; on a lapsed tunnel, every such verb except `disconnect`, kill switch `off` and a replacing `connect`; full `status` for a uid that does not hold the connection, on a live or a lapsed tunnel, §4; asked in addition to `app.birdo.vpn.tunnel`, never instead of it) | `auth_admin` | `auth_admin` | `no` |
  | `app.birdo.vpn.reclaim` (§8) | `yes` | `no` | `no` |

  A user at the local, active session connects without a password, as with
  NetworkManager VPNs. §2 states what that lets any of that user's processes
  do. A remote or inactive session, or a process of another user, is asked
  for admin or refused. `status` needs no authorization from root or from the
  uid that holds the active connection. Anyone else gets `busy` or `idle`,
  plus the kill-switch mode with the seat check, and the full state only with
  both actions (§4). So another local user cannot read the endpoint, address
  or DNS without admin.

  A caller acting on another uid's tunnel (§4) needs BOTH actions:
  `app.birdo.vpn.tunnel` (the seat check) and
  `app.birdo.vpn.tunnel-other-user` (admin). The helper asks for `tunnel`
  first, and refuses on the first one that fails.
  - User B at the active seat after a fast user switch passes the seat check
    without a password, and is asked for admin once.
  - A caller from an inactive local session is asked twice, once per action.
    That is accepted.
  - `allow_any` stays `no` on both: a caller from a remote session (ssh) is
    refused outright, admin password or not.
- The deb ships:
  - the units under `/usr/lib/systemd/system/`: the helper's socket and
    service, `birdo-vpn-xray.service` (§6) and `birdo-vpn-reclaim@.service`
    (§8);
  - the policy under `/usr/share/polkit-1/actions/app.birdo.vpn.policy`;
  - `/usr/lib/tmpfiles.d/birdo-vpn.conf` with three lines:
    - `f /run/xtables.lock 0600 root root -`;
    - `d /run/birdo-vpn 0755 root root -`;
    - `d /run/birdo-vpn/reclaim 0700 root root -` (§8);
  - the binaries under `/usr/lib/birdo-vpn/`;
  - a `postinst` that runs `systemctl daemon-reload`, applies the tmpfiles
    line (`systemd-tmpfiles --create birdo-vpn.conf`) and enables the socket;
  - an extended `postrm.sh` (it already exists) that disables the units.
- The service is sandboxed:
  - `ProtectSystem=strict`, which makes `/run` read-only too. So
    `ReadWritePaths=` lists exactly what the helper writes:
    - `/var/lib/birdovpn` and `/run/birdovpn` (the root-only state and the
      route journal);
    - `/run/birdo-vpn`: the socket's directory, made at boot by the tmpfiles
      file. It also holds the root-only 0600 hand-off files of §6 and §8;
    - `/run/xtables.lock`, with no `-` prefix. The tmpfiles line makes it
      exist at boot. Without it, legacy `iptables -w` opens the lock with
      `O_CREAT`, gets `EROFS`, and the kill switch fails on iptables-legacy
      hosts.

      Without the `-`, a missing lock file stops the helper from starting at
      all, because systemd cannot set up its sandbox. Every verb is then
      unavailable, `disconnect` and kill switch `off` included. That fails
      loud: firewall rules already in place stay as they are. The tmpfiles
      line recreates the file at every boot, so the only way to hit this is
      deleting it at runtime. `systemd-tmpfiles --create birdo-vpn.conf`, or
      a reboot, restores it;
    - the resolv.conf targets the client already allows (`tunnel_linux.rs`:
      `/etc/resolv.conf`, `/run/NetworkManager/resolv.conf`,
      `/run/resolvconf/resolv.conf`);
  - `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`, and nothing else:
    - no `CAP_DAC_OVERRIDE`: root owns every `ReadWritePaths` target;
    - no `CAP_SETUID` or `CAP_SETGID`: xray runs in its own unit (§6);
    - no `CAP_DAC_READ_SEARCH`: the one read that needs it (a user's 0700
      home, §8) runs in its own oneshot unit. A compromised helper therefore
      cannot read any user's home (`~/.ssh`, keyrings, browser cookies);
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
- The transport is a launchd-vended XPC Mach service (`MachServices` in the
  daemon plist), not a file socket:
  - a root:admin 0660 socket would lock out standard (non-admin) users;
  - a world-writable socket would leave every check to the helper.
  - The GUI connects with `NSXPCConnection(machServiceName:options: .privileged)`.
  - Any local user, admin or standard, can reach the service.
- **The gate is the code signature.** The helper's `NSXPCListener` sets
  `setConnectionCodeSigningRequirement` (macOS 13+, the same floor as
  `SMAppService`) to the app's designated requirement: its bundle identifier
  and the team's Developer ID. The system checks it against the caller's
  audit token, so a reused pid cannot pass. The GUI sets the matching
  `NSXPCConnection.setCodeSigningRequirement` for the helper, so it cannot be
  served by an impostor. The uid alone (`getpeereid`) is not enough: any
  process of that user would pass.
- The signature narrows the caller to the GUI only if both of these hold:
  1. **The GUI cannot be injected into.**
     - It is built with Hardened Runtime.
     - Its entitlements include NONE of
       `com.apple.security.cs.disable-library-validation`,
       `com.apple.security.cs.allow-dyld-environment-variables` or
       `com.apple.security.get-task-allow`.
     - The helper also reads the caller's code-signing flags from its audit
       token and refuses a caller without the hardened-runtime flag.
     - Today the app ships no entitlements file, and `tauri.conf.json` has
       `signingIdentity: null`. A signed build has to meet all of this
       first.
  2. **The version floor comes from the signature.** The helper takes it from
     the `CFBundleVersion` in the caller's signed `Info.plist`, never from
     `hello`. A downgraded but validly signed old GUI is then refused below the
     floor.
- Full `status` (§4) goes to the uid that holds the active connection. Other
  users get `busy` or `idle` plus the kill-switch mode, and the full status
  only with the admin right (Authorization Services, next point).
- Two users on one Mac (fast user switching). While user A holds the tunnel,
  a state-changing verb from user B is refused, unless B passes an admin
  right through Authorization Services. That right is defined with
  `authenticate-admin`. So B can neither drop nor re-point A's system-wide
  tunnel (§4).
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

xray needs no root: it listens on loopback and dials out. It runs under its
own identity, never the helper's:
- Linux: a separate unit, `birdo-vpn-xray.service`, with `DynamicUser=yes`
  and its own sandbox. The helper:
  - writes the stealth config to a root-only 0600 file under `/run/birdo-vpn`;
  - starts and stops the unit over systemd's D-Bus API.

  The unit reads the config through `LoadCredential=`, so only the dynamic
  user sees it. The helper therefore needs no `CAP_SETUID` or `CAP_SETGID`
  (§5).
- macOS: a separate LaunchDaemon run as a `_birdovpn` role account
  (`UserName` in its plist), started by the helper. The helper writes its
  config as a 0600 file owned by `_birdovpn` under `/var/run/birdo-vpn`.
- On both, the helper deletes the config file at disconnect. On Linux,
  systemd also removes the unit's credential copy when the unit stops. The
  config holds the stealth credential, so no copy outlives the tunnel.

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
  anything else, as the root GUI does at start today. This is the start-up
  run of §4: it has no caller, and no tunnel can be up yet, since a tunnel
  lives in the helper's own process.
- **The settings folder that root runs left root-owned** (the 11-18 evidence)
  is repaired by `reclaim_config_dir`. **Root never writes, renames, creates
  or chowns anything under HOME.** The user owns that tree, so a root write
  there would race the user's own symlinks and renames. The helper only
  reads, and the GUI, as the user, does every write:
  1. The GUI sees that its config folder is owned by root, and calls
     `reclaim_config_dir` (no arguments).
  2. The helper takes the caller's uid from the connection (§5), never from
     the request, and starts the oneshot `birdo-vpn-reclaim@<uid>.service`
     over systemd's D-Bus API. The helper itself cannot read any home: it has
     no `CAP_DAC_READ_SEARCH` and runs with `ProtectHome=yes` (§5). The
     reclaim unit has:
     - `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` only (read and search,
       never write; a user's home is often 0700, so root needs it to enter);
     - `ProtectHome=read-only`, `ProtectSystem=strict` with
       `ReadWritePaths=/run/birdo-vpn/reclaim` only (no `-`: if the folder is
       missing, the unit does not start and the reclaim is refused);
     - `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`,
       `NoNewPrivileges=yes`.

     It accepts only an instance that is all digits and names a non-system
     uid (at least `UID_MIN`) that exists in passwd. Only root can start it.

     With `PrivateNetwork=yes`, an NSS module that queries a directory server
     over the network directly (direct LDAP) cannot reach it. The uid then has
     no passwd entry inside the unit, and the reclaim is refused: it fails
     closed. A user on such a machine keeps today's workaround, removing the
     root-owned folder with `sudo`.
  3. The reclaim unit takes that uid's home from passwd. It opens the home
     with `O_DIRECTORY|O_NOFOLLOW`, then each component down to the Tauri
     config folder with `openat(..., O_DIRECTORY|O_NOFOLLOW)`. It checks
     every open fd with `fstat`:
     - every parent must be owned by that uid;
     - the config folder itself must be owned by root (anything else: refuse,
       there is nothing to reclaim).

     A path string is never re-resolved, so a symlink or a rename mid-way
     makes it fail, not follow.
  4. For each `CONFIG_FILES` name, and only those, it does
     `openat(folder_fd, name, O_RDONLY|O_NOFOLLOW)` and `fstat`. It reads a
     file only if it is regular, owned by root, has one link, and is under a
     size cap (1 MiB). Anything else in the folder is never opened.
  5. It writes the bytes, as name + length + bytes records, to one file with
     a fixed per-uid name, `/run/birdo-vpn/reclaim/<uid>`, and exits. It
     writes nothing anywhere else.
     - The folder is root's, mode 0700, made by the tmpfiles file (§5). No
       other user can create, replace or link anything in it.
     - The helper runs one reclaim per uid at a time, and deletes a stale
       file of that name before it starts the unit. The unit creates the file
       with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600.
     - The helper opens the file with `O_NOFOLLOW` and checks it with
       `fstat`: regular, owned by root, one link, and no larger than N ×
       1 MiB plus the record headers, where N is the number of
       `CONFIG_FILES` names. Every record must name a `CONFIG_FILES` entry
       and hold at most 1 MiB. Anything else: refuse.
     - The helper then deletes the file and returns the bytes over the
       socket.
  6. The GUI, as the user, renames the root-owned folder aside within the
     same parent (the user owns the parent, so this works). It writes a new
     folder, 0700, from the returned bytes.

     The set-aside folder holds only the old settings. The user cannot empty
     it (it is root's), so the GUI tells them it can be removed with `sudo`.
     `postrm.sh` does not reach it: by design, it never touches a home other
     than root's.
  7. After a successful reclaim, the GUI moves the settings HMAC key from the
     0600 file into the user's keychain.
- The reclaim unit and its binary exist only for this migration. They go in
  the release that drops the "start as root" path (below), once no
  root-owned folders remain to reclaim.
- On macOS (phase 3) the same split applies. The helper runs no read under a
  home itself; the read is done by a separate one-shot job of the same
  shape, and the GUI does every write.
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
- **Build the Linux helper before any macOS one** (§5, systemd + polkit).
  Windows comes before both (§10). The Linux helper needs no signing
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

## 10. Windows: the first phase (MR-681)

Owner decisions of 2026-10-07 and 2026-11-13: a full split, on Windows first,
released as Desktop 1.5.0. A smaller step, moving only the updater out of the
app, was not chosen: it would leave the webview elevated.

### Today
- `src-tauri/app.manifest` asks for `requireAdministrator`, because the
  Wintun adapter is made inside the app's own process.
- Windows does not start an elevated program from the user's Run key, so
  launch at login is a scheduled task with the highest rights
  (`commands/settings.rs`).
- The updater starts the new installer elevated because the app is
  (`commands/updater.rs`).

### The service
- `BirdoVPN`, a Windows service that runs as LocalSystem. The installer
  creates it (it is already a per-machine installer that runs elevated), and
  it starts with Windows. The Service Control Manager restarts it after a
  crash.
- It owns the Wintun adapter and the WireGuard data plane, WFP
  (`vpn/wfp.rs`, `vpn/wfp_policy.rs`), DNS and routes, the crash-recovery
  state (`vpn/win_machine_state.rs`), and the admin-only folder
  `%ProgramData%\BirdoVPN` (`utils/protected_dir.rs`).
- It starts xray from an admin-only folder, after the hash check, under a
  restricted token at low integrity. xray needs loopback and outbound
  connections only.
- **With always-on, the block is up before anyone signs in to Windows.** It is
  the first thing the service does when it starts; the tunnel comes after it.
  Until the tunnel is up nothing reaches the internet. So with always-on a new
  Microsoft account cannot be set up at the Windows sign-in screen; the app
  says so where always-on is switched on.
- The service holds no sign-in. If the server ends a session while the GUI is
  closed, the service cannot know why. With always-on it keeps the block up
  and waits for the GUI: it neither opens the network nor dials for ever.
- The WFP session stays dynamic, as today: if the service dies, Windows
  removes the filters. The restart, and the re-arm at boot, shorten that
  gap. Both gaps are measured before the release (§11). Filters that survive
  a crash are a separate decision, not part of this phase.

### The pipe
- `\\.\pipe\BirdoVPN.Control`. The service creates it as the first instance
  and rejects remote clients. SYSTEM and Administrators have full access. The
  group INTERACTIVE, the people signed in at this PC, may read and write
  data, but not add an instance of the pipe: the generic write right includes
  that, so the rights are named one by one. It is not "Authenticated Users":
  a service account or a sign-in over the network gets nothing.
- The pipe carries an explicit medium integrity label that refuses reading
  and writing from below. So xray, which runs at low integrity, and the
  sandbox of a browser cannot open it.
- The verbs, the validation and the ownership rules are those of §4, with
  these differences:

| §4 (Linux, macOS) | Windows |
|---|---|
| polkit or the code signature says who may call | the service reads the caller's process, user SID and session from the pipe, and keeps the process open, so a reused process id cannot pass. The caller's program must be one of ours under Program Files, a folder only an administrator can write to |
| the owner is a uid; logind says when its last session ends | the owner is a user SID; Windows tells the service when that user's last session ends |
| the admin check for another user's tunnel is a polkit action | the caller must run elevated. The GUI never does, so it starts our service program through a UAC prompt, for that one request |
| `reclaim_config_dir` | not needed: the settings folder belongs to the user who ran the app |
| no update verb | `stage_update` and `install_update` (below) |

- The GUI checks the other end too: the pipe's server process must run as
  LocalSystem. A program that made a pipe of that name first gets nothing.
- **What this does not stop**, as in §2: a program that runs as the same user
  can inject itself into the GUI and send the same verbs. The limit is what a
  verb can do, not who sends it. No verb takes a path to run, a shell string,
  a free route or a file to write.
- Split tunnelling by app needs program paths on Windows. They are the one
  exception to "no paths" in §4. The service only compares them, and never
  starts anything there. It must not look for a file with its own rights: a
  path like `\\server\share\x.exe` would make LocalSystem sign in to a
  foreign computer with the PC's own account. So:
  1. before any access to a file, the text of the path is checked. It must
     start with the drive letter of a local fixed disk. A network path, the
     `\\?\` and `\\.\` forms and device names are refused;
  2. the file is opened as the caller (impersonation), never as LocalSystem;
  3. the final path is read from the open file, after every link and every
     drive letter that a user made himself, and is checked again: a local
     fixed disk, an `.exe`, outside the Windows folder.
- `connect` accepts only a public unicast endpoint, over IPv4 and IPv6 alike.
  Private, link-local, unique-local, multicast and reserved addresses are
  refused. An IPv4 address inside an IPv6 one (mapped, NAT64, 6to4, Teredo)
  is taken out and has to pass the IPv4 rule. Loopback is allowed only for
  the port that the service itself gave to xray. Whether the peer must
  also be on a signed Birdo server list is decision 5 (§12), the same as on
  Linux.

### The GUI
- The manifest becomes `asInvoker`. The checks of `is_elevated()` become
  "the service answers".
- Launch at login becomes a normal Run entry of the user. The installer
  deletes the scheduled task.
- With always-on, the GUI starts with Windows, in the tray, for every user of
  the PC, also when launch at login is off. The block holds for all of them,
  and someone without internet has to see who is blocking it and how to end
  it. The service sets one fixed Run entry for the whole PC when always-on is
  switched on, and removes it when it is switched off.
- The WFP permit for the Birdo API names the GUI's program as well as the
  service, because the API calls stay in the GUI.
- If the service does not answer, the GUI offers "Repair BirdoVPN". That
  starts our service program from Program Files through one UAC prompt, and it
  sets the service up again. Nothing is downloaded for it, so no file that
  the user can write to runs elevated. If the program itself is missing, the
  GUI asks the user to install again.

### Updates and uninstall
- 1.4.x to 1.5.0: the updater of 1.4.x starts the 1.5.0 installer as it does
  today. The installer stops the old app, installs the service, deletes the
  scheduled task and takes over the state in `%ProgramData%\BirdoVPN`. The
  settings and the sign-in of the user stay. One exception: a standard user
  who started 1.4.x with the password of another account has them in that
  account, and signs in once.
- Later updates: the GUI downloads the installer and hands the bytes to the
  service (`stage_update`). The service writes them into its own folder,
  checks the updater signature with the key built into it, checks the
  Authenticode signer and that the version is newer, and only then starts the
  installer (`install_update`). The user sees no UAC prompt.
  - One update at a time, and at most 64 MiB (the installer has 15 MB today):
    the service stops reading at the limit, so nobody can fill the disk.
  - The staged file is deleted when it is refused, when the caller goes away
    half way, and at every start of the service.
- Uninstall lifts the block first, then stops and deletes the service, and
  removes the adapter, DNS and routes. It must never leave a block behind; a
  test checks it.

### How it gets there
Small steps, each its own pull request. The first two can ship inside 1.4.x,
because nobody sees them:
1. A Rust trait between the commands and the privileged code, with today's
   code behind it. No change in behaviour; the whole existing suite stays as
   it is.
2. The service, the pipe and the verbs, behind a switch that is off.
3. The turn: manifest, launch at login, installer, updates. This is 1.5.0.
4. Two releases later, the old elevated path is deleted.

## 11. Phases and what each one proves

| Phase | Scope | Done when |
|---|---|---|
| 0 | This design | the owner approves it (the MR-2105 closure's first clause) |
| 1 | Windows service (MR-681): §10 | a published Desktop 1.5.0 where, on a real Windows machine: the window runs without administrator rights; connect, disconnect and the kill switch work, also over sleep and a change of network; the tunnel survives closing the app; a second user is refused; the update from 1.4.x works; uninstalling leaves no filter, adapter or service behind; the leak check (`docs/WINDOWS-LEAK-VALIDATION.md`) passes |
| 2 | Linux helper: socket API, polkit actions, systemd sandbox, deb packaging, `reclaim_config_dir`, GUI as the user | a published Desktop release where, on a real Linux machine: the GUI runs unprivileged; connect, disconnect and the kill switch work; the tunnel survives closing the GUI; a second user's process is refused; the MR-1116 Linux run passes |
| 3 | macOS | closed by the App Store app going live (DMG retired), OR, only after a new owner decision for a signed DMG: §5's launchd design |

Tests for phase 1 (Windows):
- unit tests that every verb refuses a shell string, an out-of-range value
  and, outside the split-tunnel list, a path;
- a fuzz target on the message decoder;
- `connect` is refused with a session id that is unknown, already used, or
  from another connection, and no answer of the service holds a secret key;
- the pipe: a pipe that already exists under the name stops the service with
  an error; a signed-in user cannot add an instance; the GUI refuses a server
  that is not LocalSystem; a caller from another program or another user is
  refused, and so are a service account, a sign-in over the network and a
  process at low integrity;
- split tunnelling: a network path, a `\\?\` or `\\.\` form, a device name
  and a drive that is not a local fixed disk are refused before any access to
  a file; a link that leads to one of them is refused after it; the file is
  opened as the caller;
- `connect`: every kind of address that is not public is refused, over IPv4,
  over IPv6 and as IPv4 inside IPv6;
- updates: a wrong updater signature, a wrong signer, an older version, a
  second update at the same time and a file over the limit are each refused.
  Nothing is started, and no staged file stays behind, also after a crash of
  the service;
- always-on: after a restart of the PC the block is up before anyone signs in
  to Windows. Two gaps are measured, 20 times each, median and worst: from
  the network coming up to the block, and from a crash of the service to the
  block being back. If the worst crash gap is over 3 seconds, the release
  waits for the owner's decision about filters that survive a crash;
- an account that ends while the GUI is closed: the block stays, and the
  service does not dial for ever;
- a hosted Windows run that installs the service, brings up a loopback
  tunnel, kills the service, and checks the restart and the filters;
- the installer test (`nsis-installer.yml`): the update from 1.4.x deletes the
  scheduled task, and uninstalling leaves no service, filter or adapter;
- the owner's device test, from a draft release, before it is published.

Tests for phase 2 (Linux):
- unit tests that every verb refuses a path, a shell string or an
  out-of-range value;
- authorization tests, with polkit and logind stubbed:
  - a client with no polkit authorization is refused;
  - a foreign uid's `status` with neither action gets `busy` or `idle` only;
  - while another uid holds the tunnel, a foreign uid's state-changing verb
    is refused unless it passes BOTH `app.birdo.vpn.tunnel` and
    `app.birdo.vpn.tunnel-other-user`; each one alone is refused;
  - on a live tunnel, a foreign uid's `status` with the seat check alone gets
    `busy` and the kill-switch mode, with no endpoint, address or DNS. With
    BOTH actions it gets the full status;
  - while a tunnel is up, `recover` is refused from a foreign uid and from
    the owner alike;
  - ownership lapses when the owning uid's last session ends or reaches
    `closing`, and not while it still has a session;
  - on a lapsed tunnel, a non-owner with the seat check alone can
    `disconnect` and set the kill switch `off`, and its `connect` replaces
    the tunnel and makes it the owner of the new one;
  - on a lapsed tunnel, a non-owner with the seat check alone is refused
    `set_killswitch on` and `persistent`, `set_split_tunnel` and
    `port_forward`, and its `status` gets `busy` and the kill-switch mode
    only. With BOTH actions each one is allowed, and the caller does not
    become the owner;
  - a pending admin check is cancelled with `CancelCheckAuthorization` when
    the caller disconnects or the timeout passes, and the helper serves other
    connections while it waits;
- reclaim tests on a throwaway tree. The reclaim binary:
  - refuses an instance that is not a digits-only, non-system, existing uid,
    including a uid whose passwd lookup fails;
  - refuses a symlinked component, a parent the uid does not own, a folder
    root does not own, a non-regular or hard-linked file, and a file over the
    cap;
  - returns the bytes, and never writes under the tree (it is byte-identical
    afterwards);
- hand-off tests: the helper refuses a reclaim file that is a symlink, not
  owned by root, hard-linked, over the size cap, or holding a name outside
  `CONFIG_FILES`;
- a packaging test (`linux-packages.yml`) that the deb installs the units,
  the socket, the policy file and the three tmpfiles lines;
- a device run, because CI containers have no systemd or polkit session. It
  also checks that, with `/run/xtables.lock` deleted, the helper fails to
  start and the firewall rules stay, and that
  `systemd-tmpfiles --create birdo-vpn.conf` restores the file so the helper
  starts again.

## 12. Decisions for the owner

Settled on 2026-10-07 and 2026-11-13, not asked again: the full split on
Windows first, as Desktop 1.5.0; the secrets of a connection stay in the
helper (§3).

1. Approve the split for Linux and macOS (§2-§4), after Windows and in this
   order (§9, §11).
2. Approve the polkit defaults (§5): no password for the local active
   session; admin for a persistent kill switch; admin, on top of the seat
   check, to act on another user's tunnel or read its full status (the seat
   check alone shows only `busy` and the kill-switch mode). Approve, too,
   that a tunnel stays up when its owner logs out and its ownership lapses:
   the next user at the seat can then end it (`disconnect`, kill switch
   `off`) or replace it with its own `connect`, but needs admin to drive it
   or read its full status, the same as on a live tunnel (§4).
3. Confirm the macOS half closes with the App Store app (§9), rather than by
   building a signed DMG helper.
4. Confirm a one-release overlap where a GUI without a helper still offers the
   "start as root" path (§8).
5. Which peers `connect` may use (§2). Under the polkit default, any process
   of the active user can point the tunnel at any WireGuard peer and DNS.
   - **(a) Accept any peer**, as NetworkManager does. Simplest; this is the
     behaviour §2 describes.
   - **(b) Accept only peer keys from a signed Birdo server list.** The helper
     checks each peer's public key and endpoint against a list signed by a
     Birdo key built into the helper. A local process can then only choose
     among Birdo servers. This is new work: a signing key and a signed list
     from the API, plus a rule for the list's expiry. Custom DNS stays
     possible either way.

   On macOS the code-signature gate already limits callers to the Birdo GUI
   (given §5's Hardened Runtime conditions), so this choice matters for
   Linux. On Windows the 2026-11-13 decision is (a) with strict checks of
   every value (§10), and (b) looked at again later.

   Reviewer input, not a decision: The review suggests (a) for the first
   Linux release, with (b) as a follow-up. The choice stays the owner's.
