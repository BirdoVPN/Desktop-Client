//! Linux firewall (iptables) kill switch implementation
//!
//! Blocks all non-VPN traffic using iptables when the VPN disconnects unexpectedly.
//! Uses dedicated chains to avoid conflicting with user rules.
//!
//! Equivalent to WFP on Windows and pf on macOS.
//!
//! Two design rules this module now follows, both learned from audit findings:
//!
//! 1. **Never flush a chain that is still hooked.** Re-arming used to `-F` the
//!    live chain while its OUTPUT/INPUT jumps were in place, so every reconnect
//!    tick opened a full allow-all window for as long as it took to re-append
//!    ~20 rules (one process spawn each). Activation now builds a *second*
//!    generation of chains off to the side and swaps the jumps onto it, then
//!    tears the old generation down — the equivalent of the WFP transaction on
//!    Windows.
//!
//! 2. **Separate OUT, IN and FWD chains.** One chain hooked into OUTPUT, INPUT
//!    and FORWARD forced every rule to be written for all three directions at
//!    once. That produced a blanket `ESTABLISHED,RELATED` accept (which let
//!    pre-existing plaintext flows keep running straight through the block) and
//!    an `-m owner` rule in a chain hooked into INPUT/FORWARD, where xt_owner is
//!    not valid at all. FORWARD has its own chain: what the machine forwards
//!    is judged by where it goes.
//!
//! WHAT the chains permit is decided in `vpn::iptables_policy`, as plain data
//! unit-tested on every OS; this module only loads it. In particular root's
//! tcp/443 self-permit goes to the control-plane addresses alone (the DoH
//! provider and every address a DoH answer gave our own hosts — macOS's
//! `<birdo_control>` table), and a held block is re-armed the moment a DoH
//! answer brings an address it does not cover yet, before that address is
//! cached or dialled ([`refresh_control_plane`]).

use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU64, Ordering};

use crate::commands::killswitch::iptables_watchdog::{
    block_may_be_up, rules_of, still_installed, FirstArm, Live, Probe, Watched, Xtables,
};
use crate::vpn::iptables_policy;

/// Tracks whether iptables blocking rules are active
pub(crate) static IPTABLES_BLOCKING: AtomicBool = AtomicBool::new(false);

/// MR-833: the block is WANTED — set by an activation, cleared by every lift
/// request, under [`CHAINS`]. The watchdog puts a wanted block back and
/// retries the lift of an unwanted one that is still held. The kill switch's
/// intent cannot stand in for it: the give-up lifts the block but leaves the
/// intent set (the macOS twin is `PfState::wanted`, N1).
static WANTED: AtomicBool = AtomicBool::new(false);

/// MR-833: the generation [`LIVE_GEN`] names, as it was loaded — what the
/// watchdog reads back. `None` while no generation of ours is live. Written
/// under [`CHAINS`] (and by the panic path, which clears it).
static LIVE: std::sync::Mutex<Option<Live>> = std::sync::Mutex::new(None);

/// MR-2090: where the watchdog's retries of a wanted block that never went
/// up stand (`iptables_watchdog::FirstArm`). Used under [`CHAINS`] only.
static FIRST_ARM: std::sync::Mutex<FirstArm> = std::sync::Mutex::new(FirstArm::new());

fn set_live(live: Option<Live>) {
    *LIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = live;
}

fn live() -> Option<Live> {
    LIVE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Which generation of chains is currently hooked into the built-in chains:
/// `-1` = none, `0`/`1` = the live generation. Activation always builds the
/// OTHER generation and swaps the jumps onto it.
static LIVE_GEN: AtomicI8 = AtomicI8::new(-1);

/// The control-plane generation the live chains' self-permits cover
/// (`doh_resolver`'s generation, N5 on macOS): `u64::MAX` while no chain of
/// ours is live, so every address gets through as far as we are concerned.
static PERMITTED_GEN: AtomicU64 = AtomicU64::new(u64::MAX);

/// The live chains are missing a control-plane self-permit that would not
/// load (no `-m owner` on this host, say). See
/// `killswitch::learn_control_plane`.
static SELF_PERMITS_MISSING: AtomicBool = AtomicBool::new(false);

/// Serialises every change to our chains: an activation, a lift, and the
/// re-arm a newly learned control-plane address asks for (which comes from
/// the API resolver, concurrently with the reconnect loop's own re-arms). Two
/// activations at once would both build — and flush — the same staging
/// generation. Never held across anything but our own iptables runs, and
/// taken in [`with_chains`] alone; the panic path ([`emergency_cleanup`])
/// does not take it.
static CHAINS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Run `work` with [`CHAINS`] held, on the blocking pool (MR-2000): every
/// change to our chains and every watchdog pass. Each iptables run is a
/// blocking process spawn, dozens to an activation, and they ran on a tokio
/// worker, the watchdog's every 30 s. A caller cancelled meanwhile does not
/// release the lock before `work` is done (`utils::locked_blocking`).
async fn with_chains<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    crate::utils::locked_blocking(&CHAINS, work).await
}

/// MR-2000: what the entry points that are NOT the watchdog's return, its
/// failure logged at error, outside the lock. The locked work logs no
/// error of its own: the watchdog runs it every 30 s, and reports a failure
/// that persists once per streak (`iptables_watchdog::Failing`,
/// `FirstArm`), where an error logged inside it fired on every pass.
fn logged<T>(what: &str, result: Result<T, String>) -> Result<T, String> {
    if let Err(e) = &result {
        tracing::error!("Kill switch: {}: {}", what, e);
    }
    result
}

/// MR-2000: how long one iptables or ip6tables run waits for the xtables
/// lock while another tool (firewalld, docker, ...) holds it. A bare `-w`
/// waited for as long as the lock was held, forever behind a wedged holder,
/// and with [`CHAINS`] held, so every activation, lift and watchdog pass
/// waited behind it too. A run that gives up exits 4. A change fails like
/// any other on that, and fails closed: a re-arm keeps the previous
/// generation, and a first arm that failed is retried by the watchdog. A
/// probe says it could not tell ([`Probe::Unknown`]), never "not there":
/// a teardown then still tries the removal and does not report a block it
/// could not see as lifted, and a partial arm counts the OUTPUT jump it
/// could not see as filtering.
const XTABLES_WAIT_SECS: &str = "5";

/// `<cmd> -w 5 <args>`: every iptables and ip6tables run of this module.
fn xtables(cmd: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    crate::utils::hidden_cmd(cmd)
        .args(["-w", XTABLES_WAIT_SECS])
        .args(args)
        .output()
}

/// Chain carrying the OUTPUT policy for generation `gen`.
fn chain_out(gen: i8) -> String {
    format!("BIRDO_KS_OUT{gen}")
}

/// Chain carrying the INPUT policy for generation `gen`.
fn chain_in(gen: i8) -> String {
    format!("BIRDO_KS_IN{gen}")
}

/// Chain carrying the FORWARD policy for generation `gen`.
fn chain_fwd(gen: i8) -> String {
    format!("BIRDO_KS_FWD{gen}")
}

/// Every chain name we may ever have installed, including the single-chain name
/// used before the OUT/IN split — an upgrade over a build that crashed while
/// blocking must still be able to clean up.
fn all_chain_names() -> Vec<String> {
    vec![
        chain_out(0),
        chain_in(0),
        chain_fwd(0),
        chain_out(1),
        chain_in(1),
        chain_fwd(1),
        "BIRDO_KILLSWITCH".to_string(),
    ]
}

/// Built-in chains we hook into.
const HOOKS: [&str; 3] = ["OUTPUT", "INPUT", "FORWARD"];

/// Run an iptables command, returning Ok on success.
///
/// `-w` waits for the xtables lock instead of failing instantly when another
/// process (firewalld, docker, ...) holds it — a transient insert failure
/// mid-swap is exactly what used to poison LIVE_GEN. For at most
/// [`XTABLES_WAIT_SECS`] (MR-2000).
fn iptables(args: &[&str]) -> Result<(), String> {
    let output =
        xtables("iptables", args).map_err(|e| format!("iptables command failed: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // P6-CLI-D-03: the argument list carries the relay address (`-d <ip>` in
        // build_chains, `-s <ip>` in the return path), and five release-level
        // sinks print this Err verbatim. Redact HERE — the sinks cannot know the
        // string came from a command line.
        return Err(format!(
            "iptables {} failed: {}",
            crate::utils::redact::sanitize_error(&args.join(" ")),
            crate::utils::redact::sanitize_error(&stderr)
        ));
    }
    Ok(())
}

/// AUDIT-N5: Run an ip6tables command. We tolerate ip6tables being absent on
/// IPv4-only hosts (older systems / containers without IPv6 support) by
/// returning Ok on `command not found`; presence of ip6tables but failure on
/// a specific rule is still surfaced as an error.
fn ip6tables(args: &[&str]) -> Result<(), String> {
    let output = match xtables("ip6tables", args) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!("ip6tables not present — skipping IPv6 rule (host is IPv4-only)");
            return Ok(());
        }
        Err(e) => return Err(format!("ip6tables command failed: {}", e)),
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // P6-CLI-D-03: same as the IPv4 twin above.
        return Err(format!(
            "ip6tables {} failed: {}",
            crate::utils::redact::sanitize_error(&args.join(" ")),
            crate::utils::redact::sanitize_error(&stderr)
        ));
    }
    Ok(())
}

/// Run a probe: what it says, by how it ended ([`Probe::of`], MR-2000). It
/// used to be "exited 0, or not there", and with `-w 5` a probe that waited
/// out the xtables lock read as "not there" too.
fn probe(cmd: &str, args: &[&str]) -> Probe {
    Probe::of(
        xtables(cmd, args)
            .map(|o| o.status.code())
            .map_err(|e| e.kind()),
    )
}

/// Whether one of our chains exists in the IPv4 table.
fn chain_exists(name: &str) -> Probe {
    probe("iptables", &["-L", name, "-n"])
}

/// AUDIT-N5: Whether one of our chains exists in the IPv6 table.
fn chain_exists_v6(name: &str) -> Probe {
    probe("ip6tables", &["-L", name, "-n"])
}

/// Whether a jump from `hook` to `name` is currently installed (IPv4).
fn jump_present(hook: &str, name: &str) -> Probe {
    probe("iptables", &["-C", hook, "-j", name])
}

/// Create (or empty) a chain that is NOT currently hooked. Safe to flush
/// precisely because nothing jumps to it yet. A probe that could not tell
/// (MR-2000) is answered by trying both: `-N` fails on a chain that exists.
fn reset_chain(name: &str) -> Result<(), String> {
    match chain_exists(name) {
        Probe::Absent => iptables(&["-N", name]),
        Probe::Present => iptables(&["-F", name]),
        Probe::Unknown => iptables(&["-N", name]).or_else(|_| iptables(&["-F", name])),
    }
}

/// IPv6 twin of [`reset_chain`].
fn reset_chain_v6(name: &str) -> Result<(), String> {
    match chain_exists_v6(name) {
        Probe::Absent => ip6tables(&["-N", name]),
        Probe::Present => ip6tables(&["-F", name]),
        Probe::Unknown => ip6tables(&["-N", name]).or_else(|_| ip6tables(&["-F", name])),
    }
}

/// Load `rules` into `chain` (IPv4 or IPv6, by `run`), in order.
///
/// A self-permit that will not load is logged and skipped: the block still
/// goes up, only narrower (no control plane). Any other rule failing abandons
/// the generation. Returns how many rules loaded: fewer than `rules` only when
/// a self-permit was skipped.
fn load_chain(
    run: fn(&[&str]) -> Result<(), String>,
    chain: &str,
    rules: &[iptables_policy::Rule],
) -> Result<usize, String> {
    let mut loaded = 0;
    for rule in rules {
        let mut args = vec!["-A", chain];
        args.extend(rule.iter().map(String::as_str));
        match run(&args) {
            Ok(()) => loaded += 1,
            // MR-2000: once. A re-arm of chains that already lacked it —
            // every reconnect, every watchdog pass that re-arms — is not
            // news (under CHAINS, so the flag is the live generation's).
            Err(e) if iptables_policy::is_self_permit(rule) => {
                if SELF_PERMITS_MISSING.load(Ordering::SeqCst) {
                    tracing::debug!(
                        "Kill switch: a control-plane self-permit still does not load ({})",
                        e
                    );
                } else {
                    // Loudly, like Windows does — a kill switch the client
                    // cannot escape is a support incident, not a silent
                    // degradation.
                    tracing::error!(
                        "Kill switch: could NOT install a control-plane self-permit ({}). \
                         Auto-reconnect may not be able to reach the control plane while \
                         the block is armed.",
                        e
                    );
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(loaded)
}

/// Build the fully-populated rule set for `gen` in both address families, as
/// `iptables_policy::block_all` decides it. `Ok`: whether every control-plane
/// self-permit loaded, and the generation as iptables lists it once loaded
/// (what the watchdog compares with once it is hooked, MR-833, MR-2001).
///
/// Nothing here is reachable from a built-in chain yet, so a failure part-way
/// through cannot leave a half-armed policy in the packet path: the caller
/// deletes the staging chains and the previous generation (if any) is untouched.
fn build_chains(gen: i8, inputs: &iptables_policy::BlockAll<'_>) -> Result<(bool, Live), String> {
    let out = chain_out(gen);
    let inn = chain_in(gen);
    let fwd = chain_fwd(gen);
    let chains = iptables_policy::block_all(inputs);

    reset_chain(&out)?;
    let out_v4 = load_chain(iptables, &out, &chains.out_v4)?;
    // Only a self-permit may be skipped, and they are all IPv4 OUT rules.
    let self_permits_loaded = out_v4 == chains.out_v4.len();
    reset_chain(&inn)?;
    load_chain(iptables, &inn, &chains.in_v4)?;
    reset_chain(&fwd)?;
    load_chain(iptables, &fwd, &chains.fwd_v4)?;

    // AUDIT-N5: IPv6 parity — dual-stack hosts must not leak IPv6 around the
    // IPv4-only tunnel (Windows closes the same gap with block_all_v6).
    reset_chain_v6(&out)?;
    load_chain(ip6tables, &out, &chains.out_v6)?;
    reset_chain_v6(&inn)?;
    load_chain(ip6tables, &inn, &chains.in_v6)?;
    reset_chain_v6(&fwd)?;
    load_chain(ip6tables, &fwd, &chains.fwd_v6)?;

    // MR-2001: what the watchdog compares every later listing with, rule by
    // rule — each chain as iptables lists it (`-S`) once loaded. Not the text
    // we sent: the listing canonicalises it (`-m tcp`, `/32`, its own option
    // order). A read that fails leaves nothing to compare, so the watchdog's
    // next pass finds the chain changed and re-arms, which reads it again.
    // The block is up and whole either way: failing the build on it would
    // leave a first arm with no block at all, and a re-arm on the previous
    // generation, which a watchdog re-arm replaces because it is broken.
    let read_back = |v6: bool, chain: &str| -> Vec<String> {
        match Iptables.run(v6, &["-S", chain]) {
            Ok(listing) => rules_of(&listing, chain)
                .into_iter()
                .map(String::from)
                .collect(),
            Err(e) => {
                // Said here, where it happens: the "restored" the next pass
                // logs is this read, not another tool's change.
                tracing::warn!(
                    "Kill switch: {} could not be read back once loaded ({}); the watchdog's \
                     next pass re-arms the block to read it again",
                    chain,
                    e
                );
                Vec::new()
            }
        }
    };
    let read_all = |v6: bool| [&out, &inn, &fwd].map(|chain| read_back(v6, chain));
    let v4 = read_all(false);
    // ip6tables() answers Ok on a host without it, so a load that went
    // through says nothing there: the chain itself does. One the probe
    // could not see is read back and checked like any other (MR-2000): the
    // watchdog does not stop checking IPv6 for a probe that timed out.
    let v6 = chain_exists_v6(&out).may_be_there().then(|| read_all(true));

    if inputs.lan_sharing {
        tracing::info!("Kill switch: LAN sharing permitted (RFC1918 + link-local)");
    }
    if self_permits_loaded {
        tracing::info!(
            "Kill switch: self-permit for uid {} on tcp/443 to {} control-plane addresses",
            inputs.euid,
            inputs.control_plane.len()
        );
    }
    Ok((
        self_permits_loaded,
        Live {
            out,
            inn,
            fwd,
            v4,
            v6,
        },
    ))
}

/// Hook generation `gen` into OUTPUT/INPUT/FORWARD in both families.
fn hook_chains(gen: i8) -> Result<(), String> {
    let out = chain_out(gen);
    let inn = chain_in(gen);
    let fwd = chain_fwd(gen);

    iptables(&["-I", "OUTPUT", "1", "-j", &out])?;
    iptables(&["-I", "INPUT", "1", "-j", &inn])?;
    iptables(&["-I", "FORWARD", "1", "-j", &fwd])?;

    ip6tables(&["-I", "OUTPUT", "1", "-j", &out])?;
    ip6tables(&["-I", "INPUT", "1", "-j", &inn])?;
    ip6tables(&["-I", "FORWARD", "1", "-j", &fwd])?;
    Ok(())
}

/// Remove every jump to generation `gen`, then delete its chains.
fn retire_chains(gen: i8) {
    if gen < 0 {
        return;
    }
    for name in [chain_out(gen), chain_in(gen), chain_fwd(gen)] {
        remove_chain(&name);
    }
}

/// Delete `name` in whichever family it exists in: every jump to it first (a
/// chain cannot be deleted while referenced), then the chain itself.
///
/// A jump can only exist if its target chain does, so the existence probe also
/// tells us whether the unhook attempts are worth spawning at all. A probe
/// that could not tell (MR-2000: the xtables lock not had within `-w 5`) is
/// no proof the chain is gone, so the removal is tried there too.
fn remove_chain(name: &str) {
    let v4 = chain_exists(name).may_be_there();
    let v6 = chain_exists_v6(name).may_be_there();
    if !v4 && !v6 {
        return;
    }

    for hook in HOOKS {
        // `-D` removes ONE matching rule; loop (bounded) so a duplicate jump
        // left by an interrupted activation cannot survive teardown. The first
        // failure means there is nothing left to delete.
        if v4 {
            for _ in 0..8 {
                if iptables(&["-D", hook, "-j", name]).is_err() {
                    break;
                }
            }
        }
        if v6 {
            for _ in 0..8 {
                if ip6tables(&["-D", hook, "-j", name]).is_err() {
                    break;
                }
            }
        }
    }

    if v4 {
        let _ = iptables(&["-F", name]);
        let _ = iptables(&["-X", name]);
    }
    if v6 {
        let _ = ip6tables(&["-F", name]);
        let _ = ip6tables(&["-X", name]);
    }
}

/// Unhook and delete every chain we know about, in both families.
fn remove_all_chains() {
    for name in all_chain_names() {
        remove_chain(&name);
    }
}

/// Chains that survived a teardown attempt (empty == fully removed). One a
/// probe could not see counts while `ours_up`, a block of ours may be up
/// (MR-2000, `iptables_watchdog::still_installed`).
fn leftover_chains(ours_up: bool) -> Vec<String> {
    all_chain_names()
        .into_iter()
        .filter(|n| still_installed([chain_exists(n), chain_exists_v6(n)], ours_up))
        .collect()
}

/// Whether a block of ours may be up (`iptables_watchdog::block_may_be_up`),
/// from the flags as they are. Asked with [`CHAINS`] held, so no activation
/// or lift is half done (MR-1998, MR-1999).
fn ours_may_be_up() -> bool {
    block_may_be_up(
        LIVE_GEN.load(Ordering::SeqCst),
        IPTABLES_BLOCKING.load(Ordering::SeqCst),
    )
}

/// Activate blocking: block all traffic except what `iptables_policy`
/// permits (loopback, DHCP, the relay, the tunnel, the LAN with sharing on,
/// and our uid's tcp/443 to the control plane).
///
/// Builds a fresh generation of chains, swaps the built-in jumps onto it, and
/// only then tears down the previous generation — so re-arming (which happens on
/// every reconnect tick) never opens a window where traffic is unfiltered.
/// The relay it permits is the kill switch's as it is once the lock is held.
pub async fn activate_blocking() -> Result<(), String> {
    with_chains(|| {
        WANTED.store(true, Ordering::SeqCst);
        activate_locked()
    })
    .await?
}

/// [`activate_blocking`] with [`CHAINS`] held.
fn activate_locked() -> Result<(), String> {
    tracing::info!("Activating Linux iptables kill switch");

    // Read under the lock: a re-arm for a newly learned control-plane address
    // must be built from a set that includes it. So must the relay (MR-1998):
    // each caller used to read it before it waited for the lock, so a server
    // switch that got the lock first, and re-armed for the new relay, was
    // undone by a re-arm for the old one, which dropped the new relay's
    // handshake. Every write of the relay is followed by a re-arm while a
    // block of ours may be up, decided under this lock too ([`rearm_if_up`],
    // from `session::apply_relay_permit`): an arm in flight that read the
    // previous relay finishes first and is re-armed. So the last re-arm is
    // always built from the latest relay, as macOS's (P3-3).
    let (control_plane, control_plane_gen) = crate::api::doh_resolver::control_plane();
    let lan_resolvers = crate::commands::killswitch::lan_resolvers();
    let inputs = iptables_policy::BlockAll {
        relay: crate::commands::killswitch::vpn_server_ip(),
        control_plane: &control_plane,
        euid: unsafe { libc::geteuid() },
        lan_sharing: crate::commands::killswitch::lan_sharing_enabled(),
        lan_resolvers: &lan_resolvers,
    };
    // Review of #259 (L3): `permits` is lock-free, and PERMITTED_GEN is
    // u64::MAX while nothing is live — so on a FIRST activation an address
    // DoH learns while this runs would read as permitted, and be cached
    // without a self-permit. From here on it reads as what this generation
    // will cover (a no-op on a re-arm: the live one covers no more).
    PERMITTED_GEN.fetch_min(control_plane_gen, Ordering::SeqCst);

    let live = LIVE_GEN.load(Ordering::SeqCst);
    if live < 0 {
        // First activation of this process. Anything still installed is debris
        // from a crash or a previous build; clear it before we start, so the
        // staging generation we are about to flush cannot be one that is still
        // referenced from a built-in chain. (Named only when a probe saw it;
        // the removal also tries the chains a probe could not see.)
        let stale = leftover_chains(false);
        if !stale.is_empty() {
            tracing::warn!(
                "Found kill-switch chains from a previous run ({}) — removing before re-arming",
                stale.join(", ")
            );
        }
        remove_all_chains();
    }
    let next: i8 = if live == 0 { 1 } else { 0 };

    let (self_permits_loaded, built) = match build_chains(next, &inputs) {
        Ok(loaded) => loaded,
        Err(e) => {
            // Nothing was hooked, so this cannot leak: drop the staging chains
            // and leave the previous generation (if any) exactly as it was.
            retire_chains(next);
            if live < 0 {
                // Nothing of ours is live, so nothing restricts any address.
                PERMITTED_GEN.store(u64::MAX, Ordering::SeqCst);
            }
            // Logged by the caller, which knows whether it is news: the
            // watchdog retries a first arm that failed and reports one error
            // per streak of failures, not one per attempt (MR-2090).
            return Err(format!("rule build failed, block NOT changed: {e}"));
        }
    };
    let covered = iptables_policy::covered_generation(control_plane_gen, self_permits_loaded);

    if let Err(e) = hook_chains(next) {
        // INVARIANT: the generation LIVE_GEN does NOT name is never referenced
        // from a built-in chain — it is the one the next activation flushes and
        // rebuilds. While an older generation is live, LIVE_GEN must therefore
        // keep naming it (fully hooked) rather than a partially-hooked `next`:
        // otherwise the following re-arm would flush the old, still-hooked
        // chains, and an empty hooked chain falls through to the default ACCEPT
        // policy for the whole per-rule rebuild (defect #1 all over again).
        let why = if live >= 0 {
            // The old generation is still fully hooked underneath, every chain
            // DROP-terminated — so unhooking whatever next-gen jumps landed is
            // fail-closed. Retire the staging generation and keep LIVE_GEN on
            // the old one (and PERMITTED_GEN on what the old one covers).
            retire_chains(next);
            IPTABLES_BLOCKING.store(true, Ordering::SeqCst);
            format!("re-arm could not hook the new rule set ({e}); previous generation left armed")
        } else {
            // First arm: part of the swap landed and there is no previous
            // generation to fall back on. Do NOT roll back into an unprotected
            // state — every chain involved terminates in DROP, so leaving them
            // hooked fails closed, and the retry path is safe (the next
            // activation builds the OTHER generation). Report the truth:
            // `blocking` reflects whether OUTPUT is actually filtered, not
            // whether we finished. An OUTPUT jump the probe could not see
            // (MR-2000) counts as filtering: the OFF and the relay re-arm
            // must not skip a block that may be hooked.
            let blocking = jump_present("OUTPUT", &chain_out(next)).may_be_there();
            LIVE_GEN.store(next, Ordering::SeqCst);
            // The watchdog finds the jumps that did not land and re-arms.
            set_live(Some(built));
            PERMITTED_GEN.store(covered, Ordering::SeqCst);
            SELF_PERMITS_MISSING.store(!self_permits_loaded, Ordering::SeqCst);
            IPTABLES_BLOCKING.store(blocking, Ordering::SeqCst);
            format!("only part of the rule set could be hooked ({e}); blocking={blocking}")
        };
        // Logged by the caller (MR-2000), as a failed build is: the watchdog
        // reports a failure that persists at error once per streak, where an
        // error logged here fired on every pass that re-armed.
        tracing::debug!("Kill switch: {}", why);
        return Err(why);
    }

    // New generation is live in every hook — retire the old one.
    retire_chains(live);

    LIVE_GEN.store(next, Ordering::SeqCst);
    set_live(Some(built));
    PERMITTED_GEN.store(covered, Ordering::SeqCst);
    SELF_PERMITS_MISSING.store(!self_permits_loaded, Ordering::SeqCst);
    IPTABLES_BLOCKING.store(true, Ordering::SeqCst);
    tracing::info!("Linux iptables kill switch activated");
    Ok(())
}

/// Whether control-plane addresses of `generation` get through our chains:
/// none of ours is live, or the live one's self-permits cover them (N5).
pub fn permits(generation: u64) -> bool {
    PERMITTED_GEN.load(Ordering::SeqCst) >= generation
}

/// Whether the live chains lack a control-plane self-permit that would not
/// load. False while nothing of ours is live.
pub fn self_permits_missing() -> bool {
    SELF_PERMITS_MISSING.load(Ordering::SeqCst)
}

/// A DoH answer brought control-plane addresses of `generation`. If a block of
/// ours is live and its self-permits do not cover them, re-arm it NOW around
/// the current control-plane set — the same generation swap as any re-arm, so
/// it never opens a window — before the resolver caches or dials them.
///
/// `Ok(true)`: re-armed. `Ok(false)`: nothing to do — no block of ours is live
/// (the next activation reads the set), or the live one covers `generation`
/// already. Whether a block is WANTED is the caller's to decide
/// (`killswitch::control_plane_learned`, under the one rule for the intent);
/// this never puts up a block that is not already up.
pub async fn refresh_control_plane(generation: u64) -> Result<bool, String> {
    let refreshed = with_chains(move || {
        if permits(generation) || LIVE_GEN.load(Ordering::SeqCst) < 0 {
            return Ok(false);
        }
        activate_locked().map(|()| true)
    })
    .await
    .and_then(|refreshed| refreshed);
    logged("the control-plane re-arm failed", refreshed)
}

/// The relay was just recorded (`killswitch::rearm_for_relay`, from
/// `session::apply_relay_permit`): re-arm a block of ours around it, if one
/// may be up, decided under [`CHAINS`] (MR-1998). `Ok(true)`: re-armed;
/// `Ok(false)`: none of ours is up, and the next activation reads the
/// relay. Asked lock-free ([`is_blocking`]), a first arm still in flight,
/// which read the previous relay, said no, and so did a partial first arm,
/// which reads as not blocking while its generation is live (MR-1999):
/// either kept the old relay, and dropped the new one's handshake, until
/// the next reconnect. Under the lock an arm in flight finishes first, and
/// is re-armed here. Wanted, like every activation.
pub async fn rearm_if_up() -> Result<bool, String> {
    let rearmed = with_chains(|| {
        if !ours_may_be_up() {
            return Ok(false);
        }
        WANTED.store(true, Ordering::SeqCst);
        activate_locked().map(|()| true)
    })
    .await
    .and_then(|rearmed| rearmed);
    logged("the re-arm around the new relay failed", rearmed)
}

/// Deactivate blocking: remove our chains from both filter tables.
///
/// VERIFIES the removal before reporting success. Clearing the flag on an
/// unchecked `let _ =` teardown is how a machine ends up fully firewalled while
/// the app believes it is not blocking: every later lift is gated on that flag,
/// so nothing ever retries.
pub async fn deactivate_blocking() -> Result<(), String> {
    let lifted = with_chains(|| {
        // Every lift request, whether or not it lands: a block still held
        // after a failed one is a lift owed, which the watchdog retries
        // (MR-833).
        WANTED.store(false, Ordering::SeqCst);
        deactivate_locked()
    })
    .await
    .and_then(|lifted| lifted);
    logged("the lift failed", lifted)
}

/// The kill switch's live OFF (`killswitch::set_killswitch_live`): lift a
/// block of ours, decided under [`CHAINS`] (MR-1999). `Ok(true)`: one was
/// lifted; `Ok(false)`: none was up.
///
/// The OFF used to ask the lock-free [`is_blocking`] and lift only on a
/// yes. A first arm that hooked only part of its jumps, not OUTPUT's, says
/// no there while a generation is live, and the watchdog's next pass
/// re-arms it: an OFF that landed while that pass ran found nothing to
/// lift, and the pass then put the block up behind it, held until the pass
/// after lifted it, 30 s later. Under the lock, whatever pass or activation
/// is in flight finishes first, and what it put up is lifted here, as
/// macOS's `pf_lift_if_loaded` does (N2). Whether one may be up is
/// `iptables_watchdog::block_may_be_up`, unit-tested on every OS.
pub async fn lift_if_held() -> Result<bool, String> {
    let lifted = with_chains(|| {
        // A lift request like any other, whether or not anything is up.
        WANTED.store(false, Ordering::SeqCst);
        if !ours_may_be_up() {
            return Ok(false);
        }
        deactivate_locked().map(|()| true)
    })
    .await
    .and_then(|lifted| lifted);
    logged("the lift failed", lifted)
}

/// [`deactivate_blocking`] with [`CHAINS`] held.
fn deactivate_locked() -> Result<(), String> {
    tracing::info!("Deactivating Linux iptables kill switch");

    // Read before the teardown: whether a probe that cannot tell counts as
    // a chain still there (MR-2000).
    let ours_up = ours_may_be_up();
    remove_all_chains();

    // `iptables -X` refuses to delete a chain that is still referenced, so an
    // absent chain proves both its rules and every jump to it are gone. One a
    // probe could not see (the xtables lock not had within `-w 5`) proves
    // nothing, and is listed while a block of ours may be up: reported as
    // lifted, it would clear IPTABLES_BLOCKING over a block still hooked,
    // and nothing would retry the lift.
    let leftover = leftover_chains(ours_up);
    if !leftover.is_empty() {
        // Keep the flag TRUE: the kernel is (or may still be) filtering, and the
        // caller must be able to retry rather than assume success.
        IPTABLES_BLOCKING.store(true, Ordering::SeqCst);
        let msg = format!(
            "Kill switch teardown incomplete — these chains are still installed, or could not \
             be checked: {}",
            leftover.join(", ")
        );
        // Logged by the caller (MR-2000): the watchdog retries an owed lift
        // every 30 s and reports one error per streak; logged here, every
        // retry was an error.
        tracing::debug!("{}", msg);
        return Err(msg);
    }

    LIVE_GEN.store(-1, Ordering::SeqCst);
    set_live(None);
    PERMITTED_GEN.store(u64::MAX, Ordering::SeqCst);
    SELF_PERMITS_MISSING.store(false, Ordering::SeqCst);
    IPTABLES_BLOCKING.store(false, Ordering::SeqCst);
    tracing::info!("Linux iptables kill switch deactivated");
    Ok(())
}

/// Check if iptables blocking is currently active.
pub fn is_blocking() -> bool {
    IPTABLES_BLOCKING.load(Ordering::SeqCst)
}

/// `iptables` / `ip6tables`, as the watchdog reads them (MR-833), each run
/// bounded like every other ([`xtables`], MR-2000). The listings carry the
/// relay's and the control plane's addresses: they are compared, never
/// logged.
struct Iptables;

impl Xtables for Iptables {
    fn run(&self, v6: bool, args: &[&str]) -> Result<String, String> {
        let cmd = if v6 { "ip6tables" } else { "iptables" };
        let out = xtables(cmd, args).map_err(|e| format!("{cmd} could not run: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{cmd} {} failed: {}",
                crate::utils::redact::sanitize_error(&args.join(" ")),
                crate::utils::redact::sanitize_error(&String::from_utf8_lossy(&out.stderr))
            ))
        }
    }
}

/// One pass of the kill switch's watchdog (MR-833), every 30 s from the first
/// activation on (`killswitch::ensure_iptables_watchdog`). Under [`CHAINS`],
/// so it never interleaves with an activation or a lift, and off the async
/// workers ([`with_chains`], MR-2000); what it decides is
/// `killswitch::iptables_watchdog::watch`:
///
/// - a block that is WANTED — the last request was an activation, and the
///   kill switch is on, both read under the lock — is read back, and re-armed
///   (a generation swap, as on every reconnect) if anything is missing or
///   changed: a jump, or its place at the top of its hook, or a chain's rules
///   as iptables listed them once loaded, its final DROP last (`iptables -F`
///   empties our chains in place). See `iptables_watchdog::missing` for what
///   that still leaves undetected (MR-2001);
/// - a block WANTED of which no generation is live — its first arm failed —
///   is put up, retried at the pace `iptables_watchdog::FirstArm` keeps
///   (MR-2090);
/// - a block held but not wanted is a lift that failed, retried;
/// - nothing held, nothing wanted: nothing is read. `None` whenever nothing
///   had to be done, and when the pass could not run at all (logged here).
pub(crate) async fn watchdog() -> Option<Watched> {
    let pass = with_chains(|| {
        let wanted = WANTED.load(Ordering::SeqCst) && crate::commands::killswitch::is_enabled();
        let held = IPTABLES_BLOCKING.load(Ordering::SeqCst);
        let current = live();
        let mut first_arm = FIRST_ARM
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        first_arm.pass(
            &Iptables,
            wanted,
            held,
            current.as_ref(),
            || {
                activate_locked()?;
                live().ok_or_else(|| "no generation is live after the re-arm".to_string())
            },
            deactivate_locked,
        )
    })
    .await;
    pass.unwrap_or_else(|e| {
        tracing::error!("Kill switch watchdog: the pass could not run: {}", e);
        None
    })
}

/// Emergency cleanup — called from panic handler.
/// Synchronous, so it needs no async runtime.
pub fn emergency_cleanup() {
    remove_all_chains();
    WANTED.store(false, Ordering::SeqCst);
    LIVE_GEN.store(-1, Ordering::SeqCst);
    set_live(None);
    PERMITTED_GEN.store(u64::MAX, Ordering::SeqCst);
    SELF_PERMITS_MISSING.store(false, Ordering::SeqCst);
    IPTABLES_BLOCKING.store(false, Ordering::SeqCst);
}

/// MR-3170: what an app that ends without Disconnect or Quit leaves in the
/// kernel, measured with the real chains in a network namespace of its own.
#[cfg(test)]
mod ended_run_tests {
    use std::io::{BufRead, BufReader};
    use std::net::UdpSocket;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    const HOST_NET: &str = "BIRDO_ENDED_RUN_HOST_NET";

    fn net_namespace() -> String {
        let link = std::fs::read_link("/proc/self/ns/net").expect("this process's namespace");
        link.to_string_lossy().into_owned()
    }

    /// Refuse to run where the rules would cut the machine's own network.
    fn assert_a_namespace_of_its_own() {
        let host = std::env::var(HOST_NET).expect("started by the test below");
        assert_ne!(host, net_namespace(), "still in the machine's own network");
    }

    fn this_binary(test: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--ignored", "--exact", "--nocapture"])
            .arg(format!("vpn::firewall_linux::ended_run_tests::{test}"));
        cmd
    }

    /// Run by tests.yml's kill-switch chain step, as root.
    #[test]
    #[ignore = "needs root, iptables and unshare: run by tests.yml's kill-switch chain step"]
    fn a_killed_run_stays_blocked_and_a_signalled_one_cleans_up() {
        let test = this_binary("in_a_namespace_of_its_own");
        let status = Command::new("unshare")
            .arg("--net")
            .arg(test.get_program())
            .args(test.get_args())
            .env(HOST_NET, net_namespace())
            .status()
            .expect("unshare");
        assert!(status.success(), "in the namespace: {status}");
    }

    /// The app's part: the kill switch up, as in a session, and the signals
    /// listened to, as in main.rs. Its end is the parent's.
    #[test]
    #[ignore = "a child process of the test below"]
    fn the_app_with_its_kill_switch_up() {
        assert_a_namespace_of_its_own();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let armed = runtime.block_on(crate::commands::killswitch::netns_kill_switch::arm());
        // Not its Drop: what ends this process has to do the cleaning.
        std::mem::forget(armed);
        let teardown = runtime.handle().clone();
        crate::utils::quit_signals::as_from_a_terminal();
        crate::utils::quit_signals::quit_on_a_signal(Duration::from_secs(60), move |_| {
            let lifted = teardown.block_on(crate::commands::killswitch::disarm());
            std::process::exit(if lifted.is_ok() { 0 } else { 8 });
        });
        crate::utils::quit_signals::wait_until_listening();
        println!("the block is up");
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(9);
    }

    fn the_app() -> Child {
        let mut child = this_binary("the_app_with_its_kill_switch_up")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("the block is up") {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "it ended early");
        }
        child
    }

    /// Whether a packet to the internet leaves by the uplink, IPv4 and IPv6: a
    /// DROP or REJECT in OUTPUT fails the send.
    fn leaves() -> [bool; 2] {
        [
            ("0.0.0.0:0", "192.0.2.1:9"),
            ("[::]:0", "[2001:db8:1::1]:9"),
        ]
        .map(|(from, to)| {
            let socket = UdpSocket::bind(from).expect("a socket");
            socket.send_to(b"x", to).is_ok()
        })
    }

    #[test]
    #[ignore = "a child process of the test above"]
    fn in_a_namespace_of_its_own() {
        assert_a_namespace_of_its_own();
        for args in [
            "link set lo up",
            "link add uplink0 type dummy",
            "link set uplink0 up",
            "addr add 10.99.0.2/24 dev uplink0",
            "addr add 2001:db8:99::2/64 dev uplink0 nodad",
            "route add default via 10.99.0.1 dev uplink0",
            "-6 route add default via 2001:db8:99::1 dev uplink0",
        ] {
            let done = Command::new("ip").args(args.split(' ')).status().unwrap();
            assert!(done.success(), "ip {args}");
        }
        assert_eq!(leaves(), [true, true], "before the app starts");

        // `kill -9`: nothing can clean up. Nothing leaks either.
        let mut app = the_app();
        assert_eq!(leaves(), [false, false], "the kill switch is up");
        app.kill().unwrap();
        app.wait().unwrap();
        assert_eq!(leaves(), [false, false], "killed: the block holds");
        // What setup() runs at the next start as root.
        super::emergency_cleanup();
        assert_eq!(leaves(), [true, true], "the next start removes it");

        // Its Terminal is closed: the app cleans up before it ends.
        let mut app = the_app();
        assert_eq!(leaves(), [false, false], "the kill switch is up again");
        // SAFETY: the child has not been waited for, so the number is its own.
        let sent = unsafe { libc::kill(app.id() as libc::pid_t, libc::SIGHUP) };
        assert_eq!(sent, 0);
        assert_eq!(app.wait().unwrap().code(), Some(0), "the disarm");
        assert_eq!(leaves(), [true, true], "a closed Terminal leaves nothing");
    }
}

/// The chains as the KERNEL holds them. `iptables_policy`'s unit tests prove
/// what we ask for; this proves what iptables actually loaded from it.
#[cfg(test)]
mod iptables_chain_tests {
    use super::*;
    use crate::commands::killswitch::iptables_watchdog;
    use crate::vpn::iptables_policy::check::{self, Packet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// Whether a jump from `hook` to `name` is installed in the IPv6 table.
    fn jump_present_v6(hook: &str, name: &str) -> Probe {
        probe("ip6tables", &["-C", hook, "-j", name])
    }

    /// `<cmd> -S <chain>`: the kernel's own listing.
    fn listing(cmd: &str, chain: &str) -> Result<String, String> {
        let out = xtables(cmd, &["-S", chain]).map_err(|e| format!("{cmd}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{cmd} -S {chain}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Builds one generation for real and reads it back, then removes it. It
    /// is NEVER hooked into OUTPUT/INPUT/FORWARD, so it filters none of the
    /// runner's own traffic. Root only: tests.yml's Linux root step runs it.
    #[test]
    #[ignore = "needs root and iptables: run by tests.yml's kill-switch chain step"]
    fn the_kernel_holds_only_scoped_tcp_443_permits() {
        let control = [
            Ipv4Addr::new(1, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(104, 16, 0, 1),
        ];
        let euid = unsafe { libc::geteuid() };
        let inputs = iptables_policy::BlockAll {
            relay: Some(Ipv4Addr::new(203, 0, 113, 7)),
            control_plane: &control,
            euid,
            lan_sharing: true,
            lan_resolvers: &[Ipv4Addr::new(192, 168, 1, 2)],
        };
        let want = iptables_policy::block_all(&inputs);
        // Not 0 or 1, the generations the kill switch itself swaps between,
        // so this can never flush chains a live block is using.
        let gen = 7;
        let (out, inn, fwd) = (chain_out(gen), chain_in(gen), chain_fwd(gen));

        retire_chains(gen); // a previous run that died part-way
        let built = build_chains(gen, &inputs);
        let v4 = listing("iptables", &out);
        let v6 = listing("ip6tables", &out);
        let v4_in = listing("iptables", &inn);
        let v6_in = listing("ip6tables", &inn);
        let v4_fwd = listing("iptables", &fwd);
        let v6_fwd = listing("ip6tables", &fwd);
        // A probe that cannot tell counts as hooked, and as left behind.
        let hooked: Vec<&str> = HOOKS
            .into_iter()
            .filter(|h| {
                [
                    jump_present(h, &out),
                    jump_present(h, &inn),
                    jump_present(h, &fwd),
                    jump_present_v6(h, &out),
                    jump_present_v6(h, &inn),
                    jump_present_v6(h, &fwd),
                ]
                .into_iter()
                .any(Probe::may_be_there)
            })
            .collect();
        let probed = (
            chain_exists(&out),
            chain_exists_v6(&inn),
            jump_present("OUTPUT", &out),
        );
        retire_chains(gen);
        let left: Vec<&String> = [&out, &inn, &fwd]
            .into_iter()
            .filter(|c| still_installed([chain_exists(c), chain_exists_v6(c)], true))
            .collect();

        assert!(hooked.is_empty(), "the test hooked {hooked:?}");
        assert!(left.is_empty(), "the test left {left:?} behind");
        // MR-2000: the kernel's own answers, as Probe::of reads them: a chain
        // there exits 0, a jump not there and a chain gone exit 1 (never
        // "could not tell", which a teardown counts as still installed).
        assert_eq!(probed, (Probe::Present, Probe::Present, Probe::Absent));
        assert_eq!(
            (chain_exists(&out), chain_exists_v6(&inn)),
            (Probe::Absent, Probe::Absent)
        );
        let (loaded, live) = built.expect("every rule loaded");
        assert!(loaded, "every self-permit loaded");

        // MR-833, MR-2001: the watchdog compares what the kernel lists, rule
        // by rule, with the listing read back once the chain was loaded. A
        // second read that differed from it (a listing that is not stable),
        // or a count that differed from what was loaded, would re-arm the
        // block every 30 s on every Linux host.
        assert_eq!([&live.out, &live.inn, &live.fwd], [&out, &inn, &fwd]);
        let base6 = live.v6.as_ref().expect("the runner has ip6tables");
        for (text, chain, base, loaded) in [
            (&v4, &out, &live.v4[0], want.out_v4.len()),
            (&v4_in, &inn, &live.v4[1], want.in_v4.len()),
            (&v4_fwd, &fwd, &live.v4[2], want.fwd_v4.len()),
            (&v6, &out, &base6[0], want.out_v6.len()),
            (&v6_in, &inn, &base6[1], want.in_v6.len()),
            (&v6_fwd, &fwd, &base6[2], want.fwd_v6.len()),
        ] {
            let text = text.as_deref().expect("-S");
            let held = iptables_watchdog::rules_of(text, chain);
            assert_eq!(held, *base, "{text}");
            assert_eq!(held.len(), loaded, "{text}");
            assert_eq!(held.last(), Some(&"-j DROP"), "{text}");
        }

        let v4 = v4.expect("iptables -S");
        println!("{v4}");
        let rules = check::parse_listing(&v4, &out);
        assert_eq!(rules.len(), want.out_v4.len(), "{v4}");
        assert!(check::port_443_is_scoped(&rules, &control, euid), "{v4}");
        assert_eq!(
            rules.last().map(|r| r.join(" ")),
            Some("-j DROP".to_string()),
            "{v4}"
        );
        let tcp443 = |dst: IpAddr, uid: u32| Packet {
            from: None,
            proto: "tcp",
            dst,
            sport: 40000,
            dport: 443,
            oif: "eth0",
            uid,
        };
        for ip in control {
            let to = IpAddr::V4(ip);
            assert_eq!(check::verdict(&rules, &tcp443(to, euid)), Some("ACCEPT"));
            assert_eq!(check::verdict(&rules, &tcp443(to, euid + 1)), Some("DROP"));
        }
        for to in [
            Ipv4Addr::new(140, 82, 112, 3),    // github.com
            Ipv4Addr::new(185, 199, 108, 133), // release-assets.githubusercontent.com
            Ipv4Addr::new(93, 184, 216, 34),
        ] {
            assert_eq!(
                check::verdict(&rules, &tcp443(IpAddr::V4(to), euid)),
                Some("DROP"),
                "{to}\n{v4}"
            );
        }

        let v6 = v6.expect("ip6tables -S");
        println!("{v6}");
        let rules6 = check::parse_listing(&v6, &out);
        assert_eq!(rules6.len(), want.out_v6.len(), "{v6}");
        assert!(check::port_443_is_scoped(&rules6, &[], euid), "{v6}");
        let cloudflare_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
        assert_eq!(
            check::verdict(&rules6, &tcp443(cloudflare_v6, euid)),
            Some("DROP"),
            "{v6}"
        );

        // MR-2087, as the kernel holds it: DHCP only from the client's port,
        // to wherever the lease's server is; DHCPv6 only to its servers'
        // link-scoped group.
        let udp = |sport: u16, dst: IpAddr, dport: u16| Packet {
            from: None,
            proto: "udp",
            dst,
            sport,
            dport,
            oif: "eth0",
            uid: euid,
        };
        // As the kernel holds it: with Local Network Sharing on, a
        // lookup goes to the user's own name server and not to the router.
        for port in [53, 853] {
            for (last, want) in [(1, "DROP"), (2, "ACCEPT")] {
                let to = IpAddr::V4(Ipv4Addr::new(192, 168, 1, last));
                let got = check::verdict(&rules, &udp(40000, to, port));
                assert_eq!(got, Some(want), "{to}:{port}\n{v4}");
            }
        }
        let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        for (sport, to, want) in [
            (40000, google, "DROP"),
            (68, IpAddr::V4(Ipv4Addr::BROADCAST), "ACCEPT"),
            (68, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), "ACCEPT"),
        ] {
            assert_eq!(
                check::verdict(&rules, &udp(sport, to, 67)),
                Some(want),
                "udp from {sport} to {to}:67\n{v4}"
            );
        }
        let global = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let dhcp_servers = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2));
        assert_eq!(
            check::verdict(&rules6, &udp(546, global, 547)),
            Some("DROP"),
            "{v6}"
        );
        assert_eq!(
            check::verdict(&rules6, &udp(546, dhcp_servers, 547)),
            Some("ACCEPT"),
            "{v6}"
        );

        // MR-2086: IPv6 inside the tunnel gets out, and its replies in.
        let tunnelled = Packet {
            oif: "birdo0",
            ..tcp443(cloudflare_v6, euid)
        };
        assert_eq!(check::verdict(&rules6, &tunnelled), Some("ACCEPT"), "{v6}");
        let v6_in = v6_in.expect("ip6tables -S");
        let tunnel_in: Vec<String> = ["-i", "birdo0", "-j", "ACCEPT"].map(String::from).to_vec();
        assert!(
            check::parse_listing(&v6_in, &inn).contains(&tunnel_in),
            "{v6_in}"
        );
    }
}
