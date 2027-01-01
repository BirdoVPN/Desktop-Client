//! API client implementation
//!
//! Handles all HTTP communication with the Birdo VPN backend.

use reqwest::{Client, StatusCode};
use serde::{de::DeserializeOwned, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use std::time::Duration;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use super::connections::{PathClient, NETWORK_PATH};
use super::endpoints;
use super::error::{ApiError, SignedOutReason, StepUpKind};
use super::types::*;

// H-1: erased_serde is used for the generic retry interceptor
// that needs to pass serializable bodies through a trait object.
use erased_serde;

/// The BirdoShield FLEET gate as the last successful `GET /api/client-config`
/// reported it: on only for `dnsFilteringAvailable == Some(true)` (owner
/// 2026-11-13: the row is hidden, and the connect flag is not sent, while the
/// gate is off or not known). A success that says `false`, or omits the field,
/// turns it off; a failed fetch leaves the last answer.
///
/// MR-2373: and it starts at the last answer an earlier run's fetch gave
/// (`commands::shield_gate`, restored in `setup` before the window can dial),
/// off only when there is none. It used to start off at every launch, in
/// memory only: a cold-start Auto-Connect dialled before the first fetch had
/// answered, without the flag, while the row read ON a moment later.
static DNS_FILTERING_GATE_ON: AtomicBool = AtomicBool::new(false);

/// MR-2373: what keeps a changed gate for the next launch
/// (`commands::shield_gate::load`). Unset in tests.
static DNS_FILTERING_GATE_KEEPER: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> =
    std::sync::OnceLock::new();

/// Whether the last successful config fetch reported the fleet gate on.
pub(crate) fn dns_filtering_gate_on() -> bool {
    DNS_FILTERING_GATE_ON.load(Ordering::Relaxed)
}

/// Record a successful fetch's gate: on only for an explicit `true`. A
/// change is kept for the next launch (MR-2373).
pub(crate) fn note_dns_filtering_gate(available: Option<bool>) {
    let on = available == Some(true);
    if DNS_FILTERING_GATE_ON.swap(on, Ordering::Relaxed) != on {
        if let Some(keep) = DNS_FILTERING_GATE_KEEPER.get() {
            keep();
        }
    }
}

/// MR-2373: at start-up, the gate an earlier run's fetch left on record
/// (`commands::shield_gate::load`), and what keeps the next change. The
/// first registration wins.
pub(crate) fn restore_dns_filtering_gate(on: bool, keep: impl Fn() + Send + Sync + 'static) {
    DNS_FILTERING_GATE_ON.store(on, Ordering::Relaxed);
    let _ = DNS_FILTERING_GATE_KEEPER.set(Box::new(keep));
}

/// The wire rule for `dnsFiltering`: the preference (after the Custom DNS
/// rule, `effective_dns_filtering`) counts only while the fleet gate is on.
/// Pure; the dial sites pass [`dns_filtering_gate_on`].
pub(crate) fn dns_filtering_with_gate(preference: bool, gate_on: bool) -> bool {
    preference && gate_on
}

/// Production API URL
/// This should match the CSP in tauri.conf.json: connect-src https://*.birdo.app
/// As of subdomain-based routing, the backend is reachable via api.birdo.app
/// (Caddy reverse-proxies api.birdo.app -> backend:4000 directly, no /api prefix).
const API_BASE_URL: &str = "https://api.birdo.app";

/// The Next.js WEB origin.
///
/// `/api/client-config` is served by the web app (`app/api/client-config/
/// route.ts` in birdo-web), not by the NestJS backend behind `api.birdo.app`,
/// so it needs its own base.
///
/// What actually covers it — and the mechanism this comment named in round 4
/// was the wrong one, in the weaker direction. It said `cert_pin`'s
/// `BIRDO_APEX` scope is "`birdo.app` and its subdomains", implying the host
/// is pinned because it matches an apex rule. It is not: `BirdoApi::new()`
/// builds this client with `cert_pin::rustls_config()`, which is
/// `PinScope::AllHosts`, where `is_birdo_host()`/`BIRDO_APEX` is never
/// consulted and EVERY host the client dials is pinned to the CA-chain SPKI
/// set. (`BIRDO_APEX` is the auto-updater's narrower scope, not this one.) So
/// `birdo.app` is covered not by a rule that happens to include it but
/// because there is no unpinned host on this client at all, and the pin it
/// must meet is satisfied: reviewer-verified 2026-09-16, birdo.app chains
/// through the same intermediate and root as api.birdo.app, both of whose
/// SPKI hashes are in `PINNED_SPKI_SHA256`. No new trust surface.
///
/// The tauri CSP is NOT part of that answer either, contrary to what this
/// comment said before round 4: `connect-src` constrains the WEBVIEW's own
/// fetches, and this request is made by reqwest in the Rust process, which no
/// CSP sees. (`https://birdo.app` is in the CSP regardless, for the webview's
/// sake.)
const WEB_BASE_URL: &str = "https://birdo.app";

/// The hosts this client dials — the hosts of [`API_BASE_URL`] and
/// [`WEB_BASE_URL`], and nothing else. The macOS kill switch lets root reach
/// the DoH answers for THESE hosts through its block (N9), so it is an exact
/// list, not "anything under birdo.app": a relay hostname such as
/// `de-fra-01.birdo.app` resolved here must never widen the permit.
pub(crate) const CONTROL_PLANE_HOSTS: [&str; 2] = ["api.birdo.app", "birdo.app"];

/// Per-OS User-Agent. This was `… (Windows)` on every OS, so macOS and Linux
/// installs were reported as Windows (audit 2026-09-29, D-18). The backend's
/// parser (`client-version.util.ts` UA_RE) reads only `Birdo-Desktop/<semver>`
/// and ignores the suffix, so the change is invisible to version enforcement.
#[cfg(target_os = "windows")]
const USER_AGENT: &str = concat!("Birdo-Desktop/", env!("CARGO_PKG_VERSION"), " (Windows)");
#[cfg(target_os = "macos")]
const USER_AGENT: &str = concat!("Birdo-Desktop/", env!("CARGO_PKG_VERSION"), " (macOS)");
#[cfg(target_os = "linux")]
const USER_AGENT: &str = concat!("Birdo-Desktop/", env!("CARGO_PKG_VERSION"), " (Linux)");
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
const USER_AGENT: &str = concat!("Birdo-Desktop/", env!("CARGO_PKG_VERSION"), " (Desktop)");

/// The client<->backend contract version this build was written against
/// (MR-197 / MR-1754): the `x-contractVersion` of the vendored
/// `contract/vpn-protocol.schema.json`, mirrored in `contract/CONTRACT_VERSION`.
/// Sent as `X-Birdo-Contract` on every control-plane request; the backend
/// counts connects by this value and by nothing else, and it changes no
/// behaviour. Bump it in the commit that re-vendors the schema:
/// `contract_tests::the_contract_version_is_the_schemas` fails when the schema,
/// the file and this constant disagree.
pub(crate) const CONTRACT_VERSION: &str = "1.1.0";

/// The request header that carries [`CONTRACT_VERSION`].
pub(crate) const CONTRACT_HEADER: &str = "X-Birdo-Contract";

/// Value of the `X-Desktop-Client` marker header. The backend tests only for
/// the header's PRESENCE (CSRF bypass, desktop-only auth routes, attestation
/// scheme) and substring-matches "android"/"ios"/"desktop" when inferring a
/// device type — none of which these values trip — so only the Windows value
/// is byte-identical to earlier releases, and that is the one shipped build
/// that matters. Same D-18 fix as `USER_AGENT`.
#[cfg(target_os = "windows")]
pub(crate) const DESKTOP_CLIENT_HEADER: &str = "birdo-windows";
#[cfg(target_os = "macos")]
pub(crate) const DESKTOP_CLIENT_HEADER: &str = "birdo-macos";
#[cfg(target_os = "linux")]
pub(crate) const DESKTOP_CLIENT_HEADER: &str = "birdo-linux";
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
pub(crate) const DESKTOP_CLIENT_HEADER: &str = "birdo-desktop";

/// What one `DELETE /api/v1/gdpr/delete` response means
/// (see `BirdoApi::classify_gdpr_delete_response`).
#[derive(Debug)]
pub(crate) enum GdprDeleteOutcome {
    /// 2xx — the account is gone.
    Deleted(DeleteAccountResponse),
    /// MR-2335: 202 `change_pending` (or a 2xx that says `pending`), and a 409
    /// `change_already_pending` that names its hold. NOT a deletion: the
    /// account and its sign-in stay until the hold applies, and it can still be
    /// cancelled. Nothing local may be cleared for it.
    Held(DeletionHold),
    /// 401 from the JWT guard — refresh the access token and retry once.
    /// MR-2533: `from_api` when its body is the API's own JSON 401
    /// ([`api_error_message`]); only such a 401 can, after an unreadable 2xx,
    /// say the account is gone ([`BirdoApi::refresh_says_gone`]).
    SessionExpired { from_api: bool },
    /// Anything else, carrying the error to show (the password check's 401
    /// message included).
    Refused(ApiError),
    /// MR-2483 (review L1): a 404 in the API's own JSON error shape
    /// ([`is_api_not_found`]), carrying the error it has always been. Only
    /// [`BirdoApi::after_unconfirmed`] tells it apart from `Refused`: after an
    /// unreadable 2xx it is [`Self::AlreadyDeleted`], otherwise exactly that
    /// `Refused`. A 404 in any other shape (an HTML page, an empty body, JSON
    /// that is not the API's) is a plain `Refused` whatever came before it.
    ApiNotFound(ApiError),
    /// MR-2483: a retry after an unreadable 2xx (MR-2370) found the account
    /// gone. Never classified from one response: `delete_account` reaches it
    /// only when this session's last attempt was that 2xx (see
    /// `BirdoApi::after_unconfirmed`).
    AlreadyDeleted,
}

impl GdprDeleteOutcome {
    /// MR-2370's answer: a 2xx (not the hold's 202) whose body did not
    /// confirm the deletion. The deletion may well have happened, its body
    /// lost on the way (MR-2483).
    pub(crate) fn is_unconfirmed(&self) -> bool {
        matches!(self, Self::Refused(ApiError::Parse(why)) if why == UNREADABLE_DELETION)
    }

    /// MR-2583 (review D472-L1): the password check's own 401,
    /// [`INCORRECT_PASSWORD`] or [`PASSWORD_REQUIRED`]. birdo-web
    /// `GdprController.deleteData` asks for the password only of an account
    /// it has just read from the database (not the guard's cached user row),
    /// so this answer says the account exists.
    pub(crate) fn is_password_refusal(&self) -> bool {
        matches!(
            self,
            Self::Refused(ApiError::Rejected { status: 401, message })
                if password_check_said(message)
        )
    }
}

/// MR-2370: the error a 2xx deletion answer whose body did not confirm the
/// deletion becomes (`ApiError::Parse`, worded `server_error` by the dialog).
pub(crate) const UNREADABLE_DELETION: &str =
    "an unreadable answer to the deletion; nothing is assumed deleted";

/// Why a deletion, or the request to hold one, was not sent again after an
/// expired access token ([`BirdoApi::send_deletion`]). `ApiError::Unknown`,
/// which both dialogs word "Please try again".
pub(crate) const DELETION_NOT_SENT_AGAIN: &str =
    "the sign-in changed meanwhile, so the request was not sent again; nothing was deleted";

/// MR-2483: the sentence birdo-web `GdprController.deleteData` answers (401)
/// when it finds no account to check the request against. Its guard admitted
/// the token, so the access token was not the problem: the account was.
const IDENTITY_UNVERIFIED: &str = "Unable to verify identity";

/// MR-2583: the two 401 sentences of the same handler's password check: a
/// wrong password, and none sent ("Password confirmation is required to
/// delete your account").
const INCORRECT_PASSWORD: &str = "Incorrect password";
const PASSWORD_REQUIRED: &str = "Password confirmation is required";

/// Whether a 401's message is one of the password check's own sentences.
fn password_check_said(message: &str) -> bool {
    let message = message.trim();
    message.eq_ignore_ascii_case(INCORRECT_PASSWORD)
        || message
            .get(..PASSWORD_REQUIRED.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(PASSWORD_REQUIRED))
}

/// MR-2483 (review L1): whether a 404's body is the API's own JSON error, the
/// shape birdo-web's `GlobalExceptionFilter` writes for every error
/// (`{statusCode, message, error, timestamp, path}`): an object whose
/// `statusCode` is the number 404 and whose `message` is a non-empty string.
///
/// The unreadable 2xx that leaves a deletion unconfirmed is exactly what a
/// Cloudflare challenge, an HTML page or a response misrouted during a deploy
/// produces, and the same responder can answer the retry with a 404. Only the
/// API's own 404 says the account is gone; an HTML page, an empty body or
/// another responder's JSON says nothing about it.
pub(crate) fn is_api_not_found(body: &str) -> bool {
    api_error_message(body, 404).is_some()
}

/// The sentence of the API's own JSON error for `status` (MR-2483 review L1,
/// MR-2533): `Some` only when `body` is an object whose `statusCode` is the
/// number `status` and whose `message` is a non-empty string, the shape
/// birdo-web's `GlobalExceptionFilter` writes for every error. An HTML page,
/// an empty body or another responder's JSON is `None`.
pub(crate) fn api_error_message(body: &str, status: u16) -> Option<String> {
    let Ok(serde_json::Value::Object(body)) = serde_json::from_str::<serde_json::Value>(body)
    else {
        return None;
    };
    if body.get("statusCode").and_then(serde_json::Value::as_u64) != Some(u64::from(status)) {
        return None;
    }
    body.get("message")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
}

/// MR-3300: why the server ended the session, from a refresh's 401 `body`
/// ([`SignedOutReason::from_code`] on its `error`); None when it names none.
fn signed_out_reason(body: &str) -> Option<SignedOutReason> {
    let body: super::types::ApiErrorBody = serde_json::from_str(body).ok()?;
    SignedOutReason::from_code(body.error.as_deref()?)
}

/// What a deletion that ended the account came to (`delete_account`).
#[derive(Debug)]
pub enum AccountDeletion {
    /// The server confirmed it now (`success: true`).
    Deleted(DeleteAccountResponse),
    /// MR-2483: a retry after an unreadable 2xx (MR-2370) found the account
    /// already gone. The earlier answer was the deletion; its confirmation
    /// was lost, store-subscription list and all.
    AlreadyDeleted,
}

/// What a Sign Out ended ([`BirdoApi::logout`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedOut {
    /// MR-2673 (review of #475, D7): the session's last deletion attempt was
    /// answered with a 2xx whose body could not be read (MR-2370), and no
    /// answer since said the account is there (MR-2583), the Sign Out's own
    /// included: a 2xx to its `POST /auth/logout` ended a session the server
    /// still had (review of #486, F1). That deletion most likely went through.
    /// Read under the refresh lock, after the server half and just before the
    /// clear that forgets it.
    pub deletion_unconfirmed: bool,
}

/// What one proof-checked POST response means (MR-1707, the number
/// replacement; see `BirdoApi::classify_proof_post_response_after`).
#[derive(Debug)]
pub(crate) enum ProofPostOutcome {
    /// 2xx, with the body text.
    Done(String),
    /// A 401 from the JWT guard (bare "Unauthorized" or no message, and no
    /// proof code): refresh the access token and send once more.
    SessionExpired,
    /// Anything else, a handler's own 401 included: the answer, never retried.
    Refused(ApiError),
}

// SEC-C1: TLS certificate pinning lives in `super::cert_pin`. It pins the
// **CA-chain SPKI** (the stable intermediate/root public keys, matching the
// Android client) via a custom rustls verifier, so Cloudflare/Google leaf
// rotations NO LONGER require a desktop release. See src/api/cert_pin.rs.

/// The `pqClientCanDecapsulate` wire value for a connect body carrying
/// `pq_client_public_key`. ONE rule for both request builders (single- and
/// multi-hop) so the twins cannot drift: uploading a key IS the promise that
/// this build decapsulates, so the flag follows the key exactly — `Some(true)`
/// with a key, absent without one (a non-PQ body stays byte-identical to
/// every earlier desktop release). Never `Some(false)`: the backend treats a
/// missing flag as the compat path already.
pub(crate) fn pq_can_decapsulate(pq_client_public_key: &Option<String>) -> Option<bool> {
    pq_client_public_key.as_ref().map(|_| true)
}

/// The `dnsFiltering` wire value for the BirdoShield preference (OPEN-WORK
/// D18). ONE rule for both request builders so the twins cannot drift:
/// `Some(true)` when the user turned BirdoShield on, ABSENT when off. Never
/// `Some(false)` — the backend treats a missing flag as off already, and an
/// untouched install keeps posting the exact body 1.4.42 did.
pub(crate) fn dns_filtering_flag(dns_filtering: bool) -> Option<bool> {
    dns_filtering.then_some(true)
}

/// The exact `/vpn/connect` body, assembled in one place so the contract test
/// (api/contract_tests.rs) validates the SAME struct `connect_vpn` posts, not
/// a hand-typed twin that could drift from it. Pure: no I/O, no async — the
/// attestation is fetched by the caller and passed in.
///
/// `device_id` is sourced HERE, not from the caller, for the same reason
/// `LoginRequest::new` does it: every path that dials — connect, quick-connect,
/// multi-hop and auto-reconnect's unattended re-dial — must present the identity
/// the login registered, or the backend cannot reclaim this machine's own slot
/// (see `ConnectRequest::device_id`). A caller-supplied parameter would be one
/// more thing a new call site can forget.
#[allow(clippy::too_many_arguments)] // mirrors the ConnectRequest wire fields 1:1
pub(crate) fn build_connect_request(
    server_id: &str,
    device_name: &str,
    client_public_key: Option<String>,
    stealth_mode: Option<bool>,
    fallback_reason: Option<&str>,
    quantum_protection: Option<bool>,
    pq_client_public_key: Option<String>,
    dns_filtering: bool,
    attestation: Option<super::attestation::DesktopAttestation>,
) -> ConnectRequest {
    // Computed before the key is moved into the literal.
    let pq_client_can_decapsulate = pq_can_decapsulate(&pq_client_public_key);
    ConnectRequest {
        server_node_id: Some(server_id.to_string()),
        device_name: Some(device_name.to_string()),
        preferred_region: None,
        device_id: Some(crate::utils::get_device_id()),
        client_public_key,
        stealth_mode,
        fallback_reason: fallback_reason.map(str::to_string),
        quantum_protection,
        pq_client_public_key,
        pq_client_can_decapsulate,
        dns_filtering: dns_filtering_flag(dns_filtering),
        rebuild: None,
        current_key_id: None,
        desktop_attest_nonce: attestation.as_ref().map(|a| a.nonce.clone()),
        desktop_attest_kid: attestation.as_ref().map(|a| a.kid.clone()),
        desktop_attest_sig: attestation.as_ref().map(|a| a.signature.clone()),
        desktop_attest_platform: attestation.as_ref().map(|a| a.platform.to_string()),
        desktop_attest_version: attestation.as_ref().map(|a| a.version.to_string()),
    }
}

/// The exact `/vpn/multi-hop/connect` body — twin of [`build_connect_request`],
/// same reasons. `device_id` is sourced here too: MultiHopService forwards it
/// into the same eviction, so a double-VPN reconnect without it burns slots
/// exactly like a single-hop one.
#[allow(clippy::too_many_arguments)] // mirrors the backend endpoint's parameter surface 1:1
pub(crate) fn build_multi_hop_request(
    entry_node_id: &str,
    exit_node_id: &str,
    device_name: &str,
    client_public_key: &str,
    stealth_mode: bool,
    fallback_reason: Option<&str>,
    quantum_protection: bool,
    pq_client_public_key: Option<String>,
    dns_filtering: bool,
    attestation: Option<super::attestation::DesktopAttestation>,
) -> MultiHopConnectRequest {
    // Computed before the key is moved into the literal.
    let pq_client_can_decapsulate = pq_can_decapsulate(&pq_client_public_key);
    MultiHopConnectRequest {
        entry_node_id: entry_node_id.to_string(),
        exit_node_id: exit_node_id.to_string(),
        device_name: Some(device_name.to_string()),
        device_id: Some(crate::utils::get_device_id()),
        client_public_key: Some(client_public_key.to_string()),
        stealth_mode: Some(stealth_mode),
        fallback_reason: fallback_reason.map(str::to_string),
        quantum_protection: Some(quantum_protection),
        pq_client_public_key,
        pq_client_can_decapsulate,
        dns_filtering: dns_filtering_flag(dns_filtering),
        rebuild: None,
        current_key_id: None,
        desktop_attest_nonce: attestation.as_ref().map(|a| a.nonce.clone()),
        desktop_attest_kid: attestation.as_ref().map(|a| a.kid.clone()),
        desktop_attest_sig: attestation.as_ref().map(|a| a.signature.clone()),
        desktop_attest_platform: attestation.as_ref().map(|a| a.platform.to_string()),
        desktop_attest_version: attestation.as_ref().map(|a| a.version.to_string()),
    }
}

/// How a refusal's status, body and `Retry-After` become an `ApiError`
/// (`BirdoApi::handle_response_from`).
type Classify = fn(StatusCode, &str, Option<u64>) -> ApiError;

/// The client a [`BirdoApi`] sends through.
#[derive(Clone)]
enum HttpClient {
    /// The app's own, one for every copy. It starts over when a tunnel comes
    /// up or goes away (`super::connections`).
    Shared(PathClient),
    /// [`BirdoApi::on_fresh_connections`]'s, which keeps none.
    Fresh(Client),
}

pub struct BirdoApi {
    client: HttpClient,
    /// F-23 FIX: Tokens wrapped in Zeroizing<String> so old values are securely
    /// wiped from memory when replaced, matching the SensitiveKey treatment
    /// of VPN private keys in wireguard_new.rs.
    access_token: Arc<RwLock<Option<Zeroizing<String>>>>,
    refresh_token: Arc<RwLock<Option<Zeroizing<String>>>>,
    /// Guard to prevent concurrent token refresh attempts (H-1 race fix)
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    /// MR-1808: the requests the server asked to hold (`Retry-After`), shared
    /// by every client built from this one so none of them sends early.
    retry_gate: Arc<super::retry_gate::RetryGate>,
    /// MR-2483: this session's last deletion attempt was answered with a 2xx
    /// whose body did not confirm it (MR-2370), so the account may already be
    /// gone. Forgotten whenever the session changes or ends.
    deletion_unconfirmed: Arc<AtomicBool>,
    /// MR-2613 (D-2, D-1): a Sign Out has begun and no sign-in has come
    /// since. While it is set nothing refreshes: a 401 is answered
    /// `NotAuthenticated` (`request_with_retry`), no refresh flies
    /// (`refresh_and_adopt`), no focus retry is due, and the keystore's pair
    /// is never restored (`restore_tokens_if_absent`). Set by
    /// [`BirdoApi::begin_sign_out`]; cleared by the next sign-in
    /// (`begin_session`).
    signing_out: Arc<AtomicBool>,
    /// How many sign-ins there have been (`begin_session`). A request notes it
    /// when it is made: sent again after a 401, it goes out only with that
    /// sign-in's token ([`BirdoApi::token_in`]), and an answer that changes
    /// the session changes only its own.
    sign_ins: Arc<AtomicU64>,
    /// Where a test's own server listens ([`scripted`]).
    #[cfg(test)]
    test_server: Option<String>,
}

/// The ONE builder every control-plane client starts from, so a second client
/// can never be built without the hardening.
///
/// SEC-C1 FIX: TLS hardening — enforce HTTPS and install the CA-chain SPKI
/// pinning rustls config (see super::cert_pin). The custom rustls
/// ServerCertVerifier does full standard validation (chain/hostname/expiry)
/// AND pins the intermediate/root public keys during the handshake — matching
/// the Android client and surviving leaf rotations. TLS 1.2 minimum + versions
/// are set by the rustls config itself.
fn hardened_client_builder() -> reqwest::ClientBuilder {
    let builder = Client::builder()
        .timeout(Duration::from_secs(30))
        // Bound the TCP handshake separately from the overall request budget.
        // Without this, ONE unreachable address (e.g. an IPv6 candidate that
        // our own leak block rejects, or a black-holing middlebox) could eat
        // the entire 30 s timeout before reqwest ever tried the next address,
        // which is what made a server switch look frozen instead of simply
        // retrying over IPv4.
        .connect_timeout(Duration::from_secs(8))
        .user_agent(USER_AGENT)
        .pool_max_idle_per_host(5)
        .https_only(true)
        // F5 FIX: resolve the control plane via the cert-pinned DoH resolver
        // (system-resolver fallback) so a censoring ISP / captive portal that
        // hijacks or blocks DNS for api.birdo.app can no longer block desktop
        // login — matching the Android client. See super::doh_resolver.
        .dns_resolver(std::sync::Arc::new(
            super::doh_resolver::DohApiResolver::new(),
        ));
    super::key_exchange::with_tls(builder, super::cert_pin::rustls_config())
}

/// A one-off hardened client whose connections are bound to `local`, the
/// PHYSICAL interface's address, so a request leaves AROUND a live tunnel
/// (REVIEW-WIN2-007). Windows' strong-host model sends from a bound address
/// only through the interface that owns it, so the tunnel's /1 routes do not
/// apply; the kill switch's control-plane permit lets this executable's HTTPS
/// through a block. `Err` when it cannot be built, which never weakens the
/// hardening: the caller keeps the ordinary client.
fn client_around_the_tunnel(local: std::net::IpAddr) -> Result<Client, ApiError> {
    hardened_client_builder()
        .local_address(local)
        .build()
        .map_err(|e| ApiError::Unknown(e.to_string()))
}

/// Whether a request that failed on the path around the tunnel never reached
/// the server, so the tunnel may carry it instead: the connection itself (TCP
/// or TLS) failed — a network that blocks the API outside the tunnel, or a
/// host setting under which the bound address does not hold. A request that
/// was SENT is never re-sent: the deletion may have happened.
pub(crate) fn never_left(error: &reqwest::Error) -> bool {
    error.is_connect()
}

/// What a request that got no answer met (MR-2537): the certificate pin
/// refusing the server's chain, or else the network.
///
/// A pin refusal fails the TLS handshake, before any byte of the request
/// (its token, its body) is written, and it used to be told exactly like a
/// network failure: `network_offline`, "Couldn't reach BirdoVPN. Check your
/// internet connection." It is now `CertificatePinningFailed`
/// (`cert_pin_failed`), recognised by the type the verifier puts in the
/// chain (`cert_pin::PinRejection::in_chain`), never by the error's text.
/// Everything after this treats the two alike: the refresh is held for the
/// same backoff (`refresh_policy`), the session is kept (`session_gate`),
/// neither is a hard refusal, and neither names another server.
///
/// The pin failure carries a fixed label, never the transport error's text:
/// that names the URL, and a heartbeat's URL carries the session's key id.
pub(crate) fn send_failed(error: reqwest::Error) -> ApiError {
    failure_without_answer(&error)
}

/// [`send_failed`] on any error, so a test can hand it the chain a failed
/// handshake comes up with (a `reqwest::Error` cannot be built by hand).
fn failure_without_answer(error: &(dyn std::error::Error + 'static)) -> ApiError {
    match super::cert_pin::PinRejection::in_chain(error) {
        Some(rejection) => ApiError::CertificatePinningFailed(rejection.label().to_owned()),
        // MR-2548: an issuer WebPKI does not trust (an antivirus's or an
        // office proxy's own root) is told apart too, by its type.
        None if super::cert_pin::untrusted_issuer_in_chain(error) => ApiError::TlsIntercepted,
        None => ApiError::Network(error.to_string()),
    }
}

/// The response's `Retry-After`, parsed and clamped
/// (`error::retry_after_header`, MR-1808). Read before the body consumes the
/// response. MR-2500 / MR-1771 (the one timing table, lead 2026-11-19
/// 21:39Z): the token refresh's answer reads delta-seconds only
/// (`error::retry_after_delta`); an HTTP-date there names no wait, as on
/// Mobile #653.
fn retry_after_of(response: &reqwest::Response) -> Option<u64> {
    let value = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?;
    if response.url().path() == endpoints::auth::REFRESH {
        return super::error::retry_after_delta(value);
    }
    super::error::retry_after_header(value, std::time::SystemTime::now())
}

/// MR-2532: how long a Sign Out waits for a refresh already on the wire
/// before it reads the tokens ([`BirdoApi::end_server_session`]). Inside
/// [`SIGN_OUT_SERVER_BOUND`], so a refresh that never ends still leaves the
/// Sign Out time to send.
const LOGOUT_REFRESH_WAIT: Duration = Duration::from_secs(10);

/// MR-2532 (review of #475, M2): the whole server half of a Sign Out's
/// `/auth/logout`, the wait for a refresh on the wire included, as Android
/// caps its own (`LOGOUT_SERVER_CALL_TIMEOUT_MS`, 15 s). Past it, the local
/// clear goes ahead. A send alone could otherwise take reqwest's 30 s, and a
/// second one after a 401 as long again.
const SIGN_OUT_SERVER_BOUND: Duration = Duration::from_secs(15);

/// What the token refresh is held under in the retry gate (MR-1808): its
/// method and path, like every route outside the credential bucket.
fn refresh_hold_key() -> String {
    super::retry_gate::hold_key(&reqwest::Method::POST, endpoints::auth::REFRESH)
}

/// `work` to its end on a task of its own, holding `lock` until it is done.
/// Dropping the caller drops neither (see `BirdoApi::refresh_detached`).
async fn run_holding<T: Send + 'static>(
    lock: tokio::sync::OwnedMutexGuard<()>,
    work: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::spawn(async move {
        let done = work.await;
        drop(lock);
        done
    })
    .await
    .unwrap_or_else(|e| {
        Err(ApiError::Unknown(format!(
            "the token refresh did not finish: {e}"
        )))
    })
}

/// The body of a POST that carries nothing: `{}`. Never `&()` — serde writes
/// the unit as `null`, which the backend's strict JSON parser answers with 400
/// before any handler runs. Every heartbeat since v1.0.0 died that way, so the
/// server never saw one and reaped each desktop session 5 minutes after it
/// connected; sign-out never reached the server either (live retest
/// 2026-10-02).
#[derive(Serialize)]
struct EmptyBody {}

impl BirdoApi {
    /// Create a new API client instance
    pub fn new() -> Self {
        let client = PathClient::on(&NETWORK_PATH, || hardened_client_builder().build());
        // SEC-C1 FIX: Do NOT fall back to Client::new() — that would silently
        // downgrade to an unpinned, un-hardened client.
        client
            .current()
            .expect("Failed to build hardened HTTP client — cannot proceed without TLS safeguards");

        Self {
            client: HttpClient::Shared(client),
            access_token: Arc::new(RwLock::new(None)),
            refresh_token: Arc::new(RwLock::new(None)),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            retry_gate: Arc::default(),
            deletion_unconfirmed: Arc::default(),
            signing_out: Arc::default(),
            sign_ins: Arc::default(),
            #[cfg(test)]
            test_server: None,
        }
    }

    /// The address of one API route.
    fn api_url(&self, path: &str) -> String {
        #[cfg(test)]
        if let Some(server) = &self.test_server {
            return format!("{server}{path}");
        }
        format!("{API_BASE_URL}{path}")
    }

    /// This API on a client that keeps no idle connection, so every request
    /// it sends opens a fresh one — bound to `local` when given, like
    /// [`client_around_the_tunnel`]. The tokens and the refresh lock are
    /// shared: a 401 is refreshed exactly as on the main client.
    ///
    /// WIN3-001: for a request sent right after a tunnel teardown. The main
    /// client's pool keeps the keep-alive connections the heartbeats opened
    /// THROUGH the tunnel, from an address the teardown has just removed, and
    /// hands one out until it notices; a request written into it fails at
    /// once.
    pub(crate) fn on_fresh_connections(
        &self,
        local: Option<std::net::IpAddr>,
    ) -> Result<Self, ApiError> {
        let client = hardened_client_builder()
            .pool_max_idle_per_host(0)
            .local_address(local)
            .build()
            .map_err(|e| ApiError::Unknown(e.to_string()))?;
        Ok(Self {
            client: HttpClient::Fresh(client),
            access_token: Arc::clone(&self.access_token),
            refresh_token: Arc::clone(&self.refresh_token),
            refresh_lock: Arc::clone(&self.refresh_lock),
            retry_gate: Arc::clone(&self.retry_gate),
            deletion_unconfirmed: Arc::clone(&self.deletion_unconfirmed),
            signing_out: Arc::clone(&self.signing_out),
            sign_ins: Arc::clone(&self.sign_ins),
            #[cfg(test)]
            test_server: self.test_server.clone(),
        })
    }

    /// Set authentication tokens
    pub async fn set_tokens(&self, access: String, refresh: String) {
        self.put_tokens(access, refresh, false).await;
    }

    /// [`Self::set_tokens`], and whether they are a sign-in's: that counts
    /// itself under the token's lock ([`Self::token_in`]).
    async fn put_tokens(&self, access: String, refresh: String, sign_in: bool) {
        let mut access_slot = self.access_token.write().await;
        if sign_in {
            self.sign_ins.fetch_add(1, Ordering::SeqCst);
        }
        *access_slot = Some(Zeroizing::new(access));
        *self.refresh_token.write().await = Some(Zeroizing::new(refresh));
        // MR-2483: a new session; the last one's unconfirmed deletion is not its.
        self.deletion_unconfirmed.store(false, Ordering::SeqCst);
    }

    /// A sign-in's pair (password, SSO, 2FA, anonymous, a new account): a NEW
    /// session, so the refresh owes nothing from before it (MR-2500 / MR-1771;
    /// L1 of the Mobile #653 review). The last session's refresh hold, its
    /// backoff step and the retry it left owed go
    /// (`RetryGate::session_started`); a sign-out already forgot them
    /// (`forget_session`), and this covers a session that started without one.
    ///
    /// Under the refresh lock, as a restore is: a refresh of the last session
    /// still in flight (it runs detached, WIN3-004, and can outlive a Sign
    /// Out) ends first, so what it records lands BEFORE this clean slate,
    /// never on the new session's. Its pair is not adopted either
    /// (`adopt_refreshed`).
    ///
    /// MR-2613: a sign-in ends a Sign Out's latch ([`Self::begin_sign_out`]),
    /// under the same lock, so a refresh or a restore that waited on it sees
    /// the new session.
    async fn begin_session(&self, access: String, refresh: String) {
        self.begin_session_if(access, refresh, || true).await;
    }

    /// [`Self::begin_session`], if it is still `wanted`: asked under the
    /// refresh lock, so no other sign-in comes between the answer and this
    /// one. Returns whether the session has begun; if not, nothing changed.
    async fn begin_session_if(
        &self,
        access: String,
        refresh: String,
        wanted: impl FnOnce() -> bool + Send,
    ) -> bool {
        let _refreshing = self.refresh_lock.lock().await;
        if !wanted() {
            return false;
        }
        self.signing_out.store(false, Ordering::SeqCst);
        self.retry_gate.session_started();
        self.put_tokens(access, refresh, true).await;
        true
    }

    /// End the session that came with sign-in number `sign_in`
    /// ([`Self::sign_ins`]), if it is still the one on file: that sign-in was
    /// cancelled after its session had begun (`commands::oauth`). As after a
    /// Sign Out, nothing refreshes or restores it from here
    /// ([`Self::begin_sign_out`]), and the server is told. Returns whether
    /// there was one to end.
    ///
    /// `forget` clears the keystore, also when the session itself has ended
    /// before: its tokens may have been stored since. It runs under the refresh
    /// lock, which a sign-in takes to begin, so what the next one stores comes
    /// after it.
    pub(crate) async fn end_sign_in(
        &self,
        sign_in: u64,
        forget: impl std::future::Future<Output = ()> + Send,
    ) -> bool {
        let revoke = |refresh| self.revoke_late_rotation(refresh);
        self.end_sign_in_with(sign_in, revoke, forget).await
    }

    /// [`Self::end_sign_in`] with `revoke` telling the server (given, so a test
    /// sends nothing).
    async fn end_sign_in_with(
        &self,
        sign_in: u64,
        revoke: impl FnOnce(Zeroizing<String>) + Send,
        forget: impl std::future::Future<Output = ()> + Send,
    ) -> bool {
        let _refreshing = self.refresh_lock.lock().await;
        if self.sign_ins() != sign_in {
            return false;
        }
        let refresh = self.refresh_token.read().await.clone();
        let ended = refresh.is_some();
        if let Some(refresh) = refresh {
            self.begin_sign_out();
            self.clear_tokens().await;
            revoke(refresh);
        }
        forget.await;
        ended
    }

    /// How many sign-ins there have been ([`Self::sign_ins`], the field).
    pub(crate) fn sign_ins(&self) -> u64 {
        self.sign_ins.load(Ordering::SeqCst)
    }

    /// The access token on file, for a request made when there had been
    /// `sign_ins` sign-ins. Compared under the token's lock, where a sign-in
    /// counts itself: `SessionReplaced` when somebody has signed in since, as
    /// the token on file is theirs, `NotAuthenticated` when there is none.
    async fn token_in(&self, sign_ins: u64) -> Result<Zeroizing<String>, ApiError> {
        let access = self.access_token.read().await;
        if self.sign_ins() != sign_ins {
            return Err(ApiError::SessionReplaced);
        }
        access.clone().ok_or(ApiError::NotAuthenticated)
    }

    /// MR-2613 (D-2; review of #475 and Mobile #666, "a process-wide signing
    /// out latch"): the Sign Out has begun. From here until the next sign-in
    /// nothing refreshes and nothing is restored from the keystore
    /// ([`Self::signing_out`]). Set at the Sign Out's first step
    /// (`commands::auth::logout`, before the teardown), and again by
    /// [`Self::logout`]. Nothing calls a Sign Out off once it has begun: the
    /// command has no early return before the tokens are cleared.
    pub fn begin_sign_out(&self) {
        self.signing_out.store(true, Ordering::SeqCst);
    }

    /// MR-2613: a Sign Out has begun and no sign-in has come since. Also read
    /// by `commands::session::end_expired`, which leaves an expiry reported
    /// meanwhile to the Sign Out.
    pub(crate) fn signing_out(&self) -> bool {
        self.signing_out.load(Ordering::SeqCst)
    }

    /// Fill the in-memory session from the keystore — ONLY if there is none.
    ///
    /// W1-028: `get_auth_state` (and every command's token restore) used to
    /// overwrite memory unconditionally and without the refresh lock. The
    /// refresh writes the ROTATED pair to memory first and to the keystore
    /// after, so a keystore read landing between the two put the consumed
    /// refresh token back in memory; the server treats reusing it as theft and
    /// revokes the session. Memory is authoritative once set, and the check
    /// runs under the same lock the refresh holds for its whole write.
    /// Returns whether the tokens were taken. A pair restored into an empty
    /// session starts the refresh over, as a sign-in does
    /// ([`Self::begin_session`]).
    ///
    /// MR-2613 (D-1; review of #475): never during a Sign Out. The command
    /// clears the keystore after [`Self::logout`] has let go of this lock, so
    /// a command that read the keystore before then (`get_servers`,
    /// `ensure_signed_in`, `get_auth_state`) would put the signed-out pair
    /// back in memory, and its next 401 would refresh the session the user
    /// ended. The latch refuses it whatever the order of the two clears.
    pub async fn restore_tokens_if_absent(&self, access: String, refresh: String) -> bool {
        let _guard = self.refresh_lock.lock().await;
        if self.signing_out() || self.access_token.read().await.is_some() {
            return false;
        }
        self.retry_gate.session_started();
        self.set_tokens(access, refresh).await;
        true
    }

    /// Clear authentication tokens. MR-2012: the session's request holds go
    /// with them (`RetryGate::forget_session`).
    ///
    /// MR-2551 (review P469-I1): both slots are cleared under ONE held access
    /// lock, in the lock order of `clear_tokens_if` and `adopt_refreshed`
    /// (access, then refresh). They used to be cleared under separate locks,
    /// so a refresh's adopt could land in between: it found the refresh
    /// token still there, wrote its access token back over the cleared slot,
    /// and a Sign Out left an access token in memory with no refresh token
    /// (`is_authenticated()` true, and `restore_tokens_if_absent` refusing
    /// the next restore).
    pub async fn clear_tokens(&self) {
        let mut access = self.access_token.write().await;
        *access = None;
        *self.refresh_token.write().await = None;
        self.retry_gate.forget_session();
        self.deletion_unconfirmed.store(false, Ordering::SeqCst);
    }

    /// Clear the tokens only while the session in memory is still the one
    /// holding `expected` (REVIEW-WIN2-021). Ending an expired session takes
    /// seconds (the tunnel comes down first) while the UI is already on Login,
    /// and a user who signs straight back in must not have the NEW session's
    /// tokens wiped by the old one's teardown. Compared and cleared under the
    /// access-token lock, so a sign-in cannot land in between. Returns whether
    /// it cleared.
    pub async fn clear_tokens_if(&self, expected: Option<&str>) -> bool {
        let mut access = self.access_token.write().await;
        if access.as_ref().map(|t| t.as_str()) != expected {
            return false;
        }
        *access = None;
        *self.refresh_token.write().await = None;
        self.retry_gate.forget_session();
        self.deletion_unconfirmed.store(false, Ordering::SeqCst);
        true
    }

    /// Check if user is authenticated
    pub async fn is_authenticated(&self) -> bool {
        self.access_token.read().await.is_some()
    }

    /// Return the current access token (for commands like the speed test that
    /// hit Bearer-authed endpoints with the shared hardened client).
    pub async fn access_token_value(&self) -> Option<String> {
        self.access_token
            .read()
            .await
            .as_ref()
            .map(|t| t.to_string())
    }

    /// The hardened reqwest Client for ONE request, sent now, by this API or by
    /// another command. This avoids creating secondary un-hardened clients that
    /// bypass TLS pinning. Ask again for the next request: a copy that is kept
    /// keeps its connections (`super::connections`).
    ///
    /// The auto-updater does not use this client, and is pinned all the same
    /// (P1-dk-updater-unpinned, fixed): tauri-plugin-updater builds its own
    /// reqwest client, and `commands::updater::pinned_updater` configures it
    /// with `configure_client` (HTTPS only, and the TLS config of
    /// `cert_pin::rustls_config_pinning_birdo_hosts_only`). The check against
    /// `https://api.birdo.app/updates/...` (tauri.conf.json `updater`) is
    /// pinned with the same pin set as this client; the installer download,
    /// a GitHub release asset, gets full WebPKI validation without the pin,
    /// and the minisign signature decides whether it may run. The plugin's
    /// own unpinned IPC commands are not granted to the webview
    /// (`capabilities/default.json`).
    pub fn http_client(&self) -> Result<Client, ApiError> {
        match &self.client {
            HttpClient::Shared(client) => client
                .current()
                .map_err(|e| ApiError::Unknown(e.to_string())),
            HttpClient::Fresh(client) => Ok(client.clone()),
        }
    }

    // ========================================================================
    // Authentication Endpoints
    // ========================================================================

    /// Login with email and password (desktop endpoint)
    /// FIX C-2: Returns LoginResult which may be either Success (with tokens)
    /// or TwoFactorChallenge (requiring TOTP code submission).
    ///
    /// A-M77 / MR-2139: during a failed-sign-in spike the server may answer
    /// 429 `pow_required` for the `login` operation; the request is then sent
    /// once more with a proof (`pow::login_with_proof`). `Cancelled` when
    /// `cancel` was set while the proof was being worked out.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        on_progress: Arc<dyn Fn(u32, u64) + Send + Sync>,
    ) -> Result<super::pow::Registered<LoginResult>, ApiError> {
        // LoginRequest::new attaches this installation's stable deviceId (plus
        // the device descriptors). Without it the backend could never honour a
        // trusted-device 2FA skip, and its User-Agent-derived fallback id
        // changed on every app update, spawning a duplicate device row each
        // release. See the type's doc comment.
        let registered = super::pow::login_with_proof(
            |proof| {
                let payload = LoginRequest::new(email, password).with_pow(proof);
                async move {
                    // Use desktop-specific endpoint that returns tokens in body
                    self.post::<_, LoginResult>(endpoints::auth::LOGIN_DESKTOP, &payload, false)
                        .await
                }
            },
            || self.fetch_login_challenge(),
            |c| Self::solve_challenge(c, cancel, on_progress),
        )
        .await?;

        // Only store tokens if login succeeded (not 2FA challenge)
        if let super::pow::Registered::Done(LoginResult::Success { ref tokens, .. }) = registered {
            self.begin_session(tokens.access_token.clone(), tokens.refresh_token.clone())
                .await;
        }

        Ok(registered)
    }

    /// Native SSO handoff exchange. Swaps the web broker's single-use, PKCE-bound
    /// code (delivered to our loopback redirect after the Google/GitHub flow) for
    /// real tokens. Returns the same LoginResult shape as password login, so a 2FA
    /// challenge is handled by the identical downstream path.
    pub async fn native_exchange(
        &self,
        code: &str,
        code_verifier: &str,
        device_id: &str,
        wanted: impl FnOnce() -> bool + Send,
    ) -> Result<LoginResult, ApiError> {
        let payload = NativeExchangeRequest {
            code: code.to_string(),
            code_verifier: code_verifier.to_string(),
            device_id: device_id.to_string(),
        };

        let result: LoginResult = self
            .post(endpoints::auth::NATIVE_EXCHANGE, &payload, false)
            .await?;

        if let LoginResult::Success { ref tokens, .. } = result {
            let begun = self
                .begin_session_if(
                    tokens.access_token.clone(),
                    tokens.refresh_token.clone(),
                    wanted,
                )
                .await;
            if !begun {
                tracing::info!("A browser sign-in was answered after it was over; not taken");
                self.revoke_late_rotation(Zeroizing::new(tokens.refresh_token.clone()));
                return Err(ApiError::SessionReplaced);
            }
        }

        Ok(result)
    }

    /// FIX C-2: Verify TOTP code for 2FA challenge.
    /// Called after login returns LoginResult::TwoFactorChallenge.
    pub async fn verify_2fa(
        &self,
        challenge_token: &str,
        totp_code: &str,
    ) -> Result<TwoFactorVerifyResponse, ApiError> {
        let payload = TwoFactorVerifyRequest {
            challenge_token: challenge_token.to_string(),
            token: totp_code.to_string(),
        };

        let response: TwoFactorVerifyResponse = self
            .post(endpoints::auth::TWO_FACTOR_VERIFY, &payload, false)
            .await?;

        // Store tokens from successful 2FA verification
        if let Some(ref tokens) = response.tokens {
            self.begin_session(tokens.access_token.clone(), tokens.refresh_token.clone())
                .await;
        }

        Ok(response)
    }

    // MR-2550 (review P469-L1): there is no start-up refresh of its own any
    // more. `get_auth_state` used to run `refresh_session` after
    // `get_profile`, whose own 401 had already run the refresh (the
    // detached, adopt-checked one `request_with_retry` runs, with the
    // "token changed while waiting" check), so a launch could send two
    // flights, or a third rotation for no reason. It now decides from
    // `get_profile`'s answer alone (`commands::auth::after_profile_failure`).

    /// Logout (invalidate tokens on server), then clear them here.
    ///
    /// MR-2532: the server half NEVER refreshes ([`Self::end_server_session`]).
    /// It went through `request_with_retry`: an expired access token's 401
    /// started a refresh, and while the refresh was held (a 429's wait, a
    /// backoff) that refresh was answered at once with the hold, nothing
    /// reached the server, and the session lived on there until it expired.
    ///
    /// MR-2673 (review of #475, D7): says whether the session it ended had a
    /// deletion whose answer was lost ([`SignedOut`]). With no refresh,
    /// MR-2517's "ended as deleted" cannot fire on the way, so the command
    /// acts on this itself (`commands::auth::logout`).
    pub async fn logout(&self) -> SignedOut {
        self.logout_with(|with| self.send_logout(with)).await
    }

    /// [`Self::logout`] with `send` doing each `POST /auth/logout` (given, so
    /// a test can script the server).
    ///
    /// Review of #475, L1: the refresh lock the server half waited on stays
    /// held until the tokens are cleared, as `begin_session` holds it. A
    /// refresh that starts meanwhile (a UI request's 401, the focus retry)
    /// waits, then finds no session; it can no longer consume the token the
    /// Sign Out just read, or rotate a session the server then keeps.
    async fn logout_with<F, Fut>(&self, send: F) -> SignedOut
    where
        F: Fn(super::sign_out::LogoutWith) -> Fut,
        Fut: std::future::Future<Output = Result<(), ApiError>>,
    {
        // MR-2613: latched already by the command; set here too, so a Sign
        // Out through this alone refreshes nothing either.
        self.begin_sign_out();
        let refreshing = self.end_server_session(send).await;
        // MR-2673: read here, before the clear forgets it, and after the
        // server half: a renewal that a refresh on the wire landed during the
        // wait (MR-2583), or a 2xx to one of the sends (review of #486, F1),
        // said the account is there and has cleared it already.
        let ended = SignedOut {
            deletion_unconfirmed: self.deletion_unconfirmed(),
        };
        self.clear_tokens().await;
        drop(refreshing);
        ended
    }

    /// MR-2532 (owner decision 2026-11-20, option a): end the session on the
    /// server without a refresh, with `send` doing each `POST /auth/logout`.
    /// Returns the refresh lock's guard, when it was had, for the caller to
    /// hold until the tokens are cleared (L1).
    ///
    /// 1. A refresh already on the wire holds the refresh lock to its end
    ///    (WIN3-004); it is waited for, at most [`LOGOUT_REFRESH_WAIT`], so
    ///    the pair read next is the one it lands, never the token it consumed.
    /// 2. With a usable access token and no refresh held or owed: the bearer,
    ///    and the refresh token only if the bearer is answered 401.
    /// 3. Otherwise: the refresh token in the body. The server revokes that
    ///    token's session and issues nothing (`sign_out::sign_out_plan`).
    ///
    /// All of it within [`SIGN_OUT_SERVER_BOUND`] (review of #475, M2).
    async fn end_server_session<F, Fut>(&self, send: F) -> Option<tokio::sync::MutexGuard<'_, ()>>
    where
        F: Fn(super::sign_out::LogoutWith) -> Fut,
        Fut: std::future::Future<Output = Result<(), ApiError>>,
    {
        let deadline = tokio::time::Instant::now() + SIGN_OUT_SERVER_BOUND;
        let refreshing = tokio::time::timeout(LOGOUT_REFRESH_WAIT, self.refresh_lock.lock())
            .await
            .ok();
        if tokio::time::timeout_at(deadline, self.send_sign_out(send))
            .await
            .is_err()
        {
            tracing::info!(
                "The server's sign-out did not answer within {} s; signing out here",
                SIGN_OUT_SERVER_BOUND.as_secs()
            );
        }
        refreshing
    }

    /// The sends of [`Self::end_server_session`], by `sign_out::sign_out_plan`.
    ///
    /// MR-2673 (review of #486, F1): a send answered with a 2xx ended a
    /// session the server still had, and the erasure deletes every session,
    /// so the account is there. An unreadable deletion 2xx (MR-2370) from
    /// before the sends was not the erasure, and its inference ends here, as
    /// a renewal ends it (MR-2583). Otherwise the Sign Out would rotate the
    /// device id under a live account (`commands::auth::logout`): an orphan
    /// device row against the device limit, 2FA again, the per-device
    /// anonymous-register cap reset. A 401, any other refusal and no answer
    /// say nothing of the sort, and keep it.
    async fn send_sign_out<F, Fut>(&self, send: F)
    where
        F: Fn(super::sign_out::LogoutWith) -> Fut,
        Fut: std::future::Future<Output = Result<(), ApiError>>,
    {
        use super::sign_out::{sign_out_plan, unix_now, LogoutWith, SignOutPlan};
        let access = self.access_token_value().await;
        let refresh = self.refresh_token.read().await.clone();
        let held = self
            .retry_gate
            .refresh_held_or_owed(&refresh_hold_key(), std::time::Instant::now());
        // As a refresh flight reads it (MR-2583): a first unreadable 2xx that
        // comes in while the sends are out is kept, since the server may have
        // answered them before that erasure.
        let unconfirmed_at_send = self.deletion_unconfirmed();
        let plan = sign_out_plan(access.as_deref(), refresh.is_some(), held, unix_now());
        let answered = match plan {
            SignOutPlan::Nothing => false,
            SignOutPlan::RefreshToken => match refresh {
                Some(refresh) => send(LogoutWith::RefreshToken(refresh)).await.is_ok(),
                None => false,
            },
            SignOutPlan::BearerThenRefreshTokenOn401 => match send(LogoutWith::Bearer).await {
                Ok(()) => true,
                Err(ApiError::Unauthorized) => match refresh {
                    Some(refresh) => send(LogoutWith::RefreshToken(refresh)).await.is_ok(),
                    None => false,
                },
                Err(_) => false,
            },
        };
        if answered && unconfirmed_at_send {
            self.deletion_unconfirmed.store(false, Ordering::SeqCst);
        }
    }

    /// MR-2532, owner decision 2026-11-24 ("never refresh at sign-out"): one
    /// request of the Sign Out flow, other than `/auth/logout` itself (the
    /// peer release, the held-deletion read, the cancel-first). Sent ONCE
    /// through `do_request` with the access token on file, and never
    /// refreshed on its 401: a refresh there could replay a token a lost
    /// refresh already consumed, which the server reads as theft and answers
    /// by revoking every session and WireGuard peer of the account. Not sent
    /// at all when that token is unusable (expired, within 30 s of it, or
    /// none): `NotAuthenticated`, and nothing reaches the network.
    async fn sign_out_request<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&(dyn erased_serde::Serialize + Sync)>,
    ) -> Result<T, ApiError> {
        use super::sign_out::{access_token_usable, unix_now};
        let usable = self
            .access_token
            .read()
            .await
            .as_ref()
            .is_some_and(|token| access_token_usable(token.as_str(), unix_now()));
        if !usable {
            return Err(ApiError::NotAuthenticated);
        }
        self.do_request::<T>(&method, path, body, Some(self.sign_ins()))
            .await
    }

    /// The Sign Out's release of the session's WireGuard peer
    /// ([`Self::sign_out_request`]). `NotAuthenticated` when nothing was sent:
    /// the server's stale-connection sweep frees the slot.
    pub async fn release_peer_for_sign_out(&self, key_id: &str) -> Result<(), ApiError> {
        self.sign_out_request::<serde_json::Value>(
            reqwest::Method::DELETE,
            &endpoints::vpn::connection(key_id),
            None,
        )
        .await
        .map(|_| ())
    }

    /// One `POST /auth/logout`, sent once through `do_request` (the retry gate
    /// holds and learns as for any request; nothing refreshes).
    async fn send_logout(&self, with: super::sign_out::LogoutWith) -> Result<(), ApiError> {
        use super::sign_out::LogoutWith;
        let post = reqwest::Method::POST;
        match with {
            LogoutWith::Bearer => self
                .do_request::<serde_json::Value>(
                    &post,
                    endpoints::auth::LOGOUT,
                    Some(&EmptyBody {}),
                    Some(self.sign_ins()),
                )
                .await
                .map(|_| ()),
            LogoutWith::RefreshToken(mut refresh_token) => {
                // Moved, not copied: RefreshRequest zeroizes it on drop.
                let payload = RefreshRequest {
                    refresh_token: std::mem::take(&mut *refresh_token),
                };
                self.do_request::<serde_json::Value>(
                    &post,
                    endpoints::auth::LOGOUT,
                    Some(&payload),
                    None,
                )
                .await
                .map(|_| ())
            }
        }
    }

    /// GDPR Art. 17: permanently delete the account.
    ///
    /// `DELETE /api/v1/gdpr/delete` with `{ "password": … }` — the route and
    /// method the backend actually serves (see `endpoints::auth::GDPR_DELETE`).
    ///
    /// Not routed through `request_with_retry`, because that helper cannot tell
    /// the two 401s this route produces apart. JwtAuthGuard answers an expired
    /// access token with a bare "Unauthorized"; the handler's own password check
    /// answers "Incorrect password" / "Password confirmation is required…". The
    /// first must refresh the token and retry once ([`Self::send_deletion`]); the
    /// second is the answer, and the user has to see it rather than a generic
    /// "Authentication failed" after a pointless token rotation.
    ///
    /// Tokens are cleared ONLY on a confirmed deletion (a 2xx other than the
    /// hold's 202 whose body says `success: true`, MR-2370): a refused or
    /// unreadable answer leaves the user signed in to an account that may
    /// still exist.
    ///
    /// MR-2483: the retry after such an unreadable 2xx. That answer may well
    /// have been the deletion, its body lost; the retry then meets an account
    /// that is gone, and that is what it says ([`AccountDeletion::AlreadyDeleted`],
    /// local state cleared as for a confirmed deletion), never "wrong
    /// password" and never "sign in again, then retry". See
    /// [`Self::after_unconfirmed`] and [`Self::refresh_says_gone`].
    ///
    /// `around_the_tunnel`: the physical interface's address while a tunnel is
    /// up (REVIEW-WIN2-007). The server removes the account's WireGuard peers
    /// BEFORE it answers, so an answer through the tunnel was dropped at the
    /// relay, and a deletion that succeeded read as failed. Sent around it,
    /// the answer arrives; see [`never_left`] for when the tunnel is used
    /// instead.
    pub async fn delete_account(
        &self,
        password: &str,
        two_factor_code: Option<&str>,
        account_number: Option<&str>,
        email_code: Option<&str>,
        around_the_tunnel: Option<std::net::IpAddr>,
    ) -> Result<AccountDeletion, ApiError> {
        let body = DeleteAccountBody {
            password,
            two_factor_code,
            account_number,
            email_code,
            step_up_method: None,
        };
        // MR-2483: read before this attempt, which may set it again.
        let unconfirmed_before = self.deletion_unconfirmed();
        let outcome = self
            .send_deletion(
                unconfirmed_before,
                |token| self.send_gdpr_delete(token, &body, around_the_tunnel),
                |lock| self.refresh_detached(lock),
            )
            .await?;
        self.conclude_gdpr_delete(unconfirmed_before, outcome).await
    }

    /// One press of the button: a deletion, or the request to hold one, sent
    /// and, when it met an expired access token, sent once more after a
    /// refresh. `send` does each request with the token it is given and
    /// `renew` the refresh, so a test can script the server.
    ///
    /// It is sent once more only when this call did that refresh itself, and
    /// with the token that is on file for the same sign-in. When another task
    /// has changed the token meanwhile, nothing is sent and nothing refreshed:
    /// the user is asked to try again ([`DELETION_NOT_SENT_AGAIN`]). An answer
    /// that comes after another sign-in is not acted on.
    ///
    /// `unconfirmed_before`, MR-2483: this session's last deletion got a 2xx
    /// that could not be read.
    async fn send_deletion<S, SF, R, RF>(
        &self,
        unconfirmed_before: bool,
        send: S,
        renew: R,
    ) -> Result<GdprDeleteOutcome, ApiError>
    where
        S: Fn(Zeroizing<String>) -> SF,
        SF: std::future::Future<Output = Result<GdprDeleteOutcome, ApiError>>,
        R: FnOnce(tokio::sync::OwnedMutexGuard<()>) -> RF,
        RF: std::future::Future<Output = Result<(), ApiError>>,
    {
        let not_again = || ApiError::Unknown(DELETION_NOT_SENT_AGAIN.into());
        let sign_ins = self.sign_ins();
        let token = self.token_in(sign_ins).await?;
        let mut outcome = send(token.clone()).await?;
        if let GdprDeleteOutcome::SessionExpired { from_api } = outcome {
            let lock = Arc::clone(&self.refresh_lock).lock_owned().await;
            if self.token_in(sign_ins).await.ok().as_ref() != Some(&token) {
                return Err(not_again());
            }
            outcome = match renew(lock).await {
                Ok(()) => {
                    let renewed = self.token_in(sign_ins).await;
                    let renewed = renewed.map_err(|_| not_again())?;
                    send(renewed).await?
                }
                // MR-2483: the session went with the account. The session gate
                // has ended it as well (the refresh reports itself); this says
                // why. MR-2533: only when BOTH 401s are the API's own JSON: a
                // responder that is not the API (the one that may have sent
                // the unreadable 2xx) answering 401 to both ends the session,
                // and says nothing about the account.
                Err(refused)
                    if unconfirmed_before && from_api && Self::refresh_says_gone(&refused) =>
                {
                    GdprDeleteOutcome::AlreadyDeleted
                }
                Err(e) => return Err(super::session_gate::error_after_failed_refresh(e)),
            };
        }
        if self.sign_ins() != sign_ins {
            tracing::info!("A deletion was answered after another sign-in, which is kept");
            return Err(ApiError::SessionReplaced);
        }
        Ok(outcome)
    }

    /// MR-2483: whether this session's last deletion attempt was answered
    /// with a 2xx whose body did not confirm it (MR-2370), and no answer
    /// since has said the account exists (MR-2583: a renewed refresh, the
    /// password check's 401).
    pub(crate) fn deletion_unconfirmed(&self) -> bool {
        self.deletion_unconfirmed.load(Ordering::SeqCst)
    }

    /// The end of a deletion attempt, once its answer is known: read in the
    /// light of an unreadable 2xx before it ([`Self::after_unconfirmed`]),
    /// remembered when it is one itself, then finished.
    ///
    /// MR-2583 (review D472-L1): the password check's 401 forgets an
    /// unreadable 2xx before it ([`Self::forget_unconfirmed_if_answered`]).
    pub(crate) async fn conclude_gdpr_delete(
        &self,
        unconfirmed_before: bool,
        outcome: GdprDeleteOutcome,
    ) -> Result<AccountDeletion, ApiError> {
        let outcome = Self::after_unconfirmed(unconfirmed_before, outcome);
        if outcome.is_unconfirmed() {
            self.deletion_unconfirmed.store(true, Ordering::SeqCst);
        }
        self.forget_unconfirmed_if_answered(&outcome);
        self.finish_gdpr_delete(outcome).await
    }

    /// MR-2583 (review D472-L1): the password check's 401 (a deletion's or a
    /// hold request's; [`GdprDeleteOutcome::is_password_refusal`]) says the
    /// account exists, so an unreadable 2xx before it was not the erasure.
    /// Without this, its inference stayed live for the rest of the session:
    /// a refresh refused hours later (a password change on the website, "sign
    /// out everywhere") ended the session as an account deleted (MR-2517:
    /// the device id rotated, the PQ state purged, Login saying "deleted").
    /// The answer itself is unchanged: it is still the error the user sees.
    fn forget_unconfirmed_if_answered(&self, outcome: &GdprDeleteOutcome) {
        if outcome.is_password_refusal() {
            self.deletion_unconfirmed.store(false, Ordering::SeqCst);
        }
    }

    /// MR-2483: what a deletion answer means when this session's last attempt
    /// was answered with a 2xx that did not confirm the deletion (MR-2370;
    /// `unconfirmed_before`). That 2xx came from the pinned control plane, so
    /// the deletion most likely happened and only its body was lost. A retry
    /// then meets an account that is gone, which reads as:
    ///
    /// - the API's own 404 ([`GdprDeleteOutcome::ApiNotFound`]): nothing left
    ///   to delete;
    /// - the handler's 401 [`IDENTITY_UNVERIFIED`]: its guard admitted the
    ///   token (a session key that outlived the erasure, a user row cached for
    ///   up to 30 s) but it found no account to check.
    ///
    /// Both are [`GdprDeleteOutcome::AlreadyDeleted`], never "wrong password".
    /// A 404 in any other shape (review L1: an HTML page, an empty body,
    /// another responder's JSON) is no proof: the unreadable 2xx may have come
    /// from that same responder, so it stays the error the user can retry.
    /// The password check's own 401s ("Incorrect password", "Password
    /// confirmation is required…") stay the answer: they read the account's
    /// password, so the account exists. The guard's bare 401 is decided after
    /// the refresh ([`Self::refresh_says_gone`]). Without an unconfirmed 2xx
    /// before, nothing changes: the API's 404 is the `Refused` it always was.
    pub(crate) fn after_unconfirmed(
        unconfirmed_before: bool,
        outcome: GdprDeleteOutcome,
    ) -> GdprDeleteOutcome {
        if !unconfirmed_before {
            return match outcome {
                GdprDeleteOutcome::ApiNotFound(error) => GdprDeleteOutcome::Refused(error),
                other => other,
            };
        }
        match outcome {
            GdprDeleteOutcome::ApiNotFound(_) => GdprDeleteOutcome::AlreadyDeleted,
            GdprDeleteOutcome::Refused(ApiError::Rejected {
                status: 401,
                ref message,
            }) if message.trim().eq_ignore_ascii_case(IDENTITY_UNVERIFIED) => {
                GdprDeleteOutcome::AlreadyDeleted
            }
            other => other,
        }
    }

    /// MR-2483: after an unreadable 2xx, the guard's bare 401 on the retry and
    /// a refresh the server refused with 401 (the refresh token itself is dead,
    /// `session_gate::StoredSession::Discard`) mean the session went with the
    /// account: the erasure deletes every session. A 403, a 429, a 5xx or no
    /// answer say nothing about the account and keep their own meaning.
    ///
    /// MR-2533: and only the API's own JSON 401. A refresh's 401 in that
    /// shape is `Rejected { status: 401 }` ([`Self::classify_refresh_error_after`]);
    /// any other 401 (an empty body, an HTML page, another responder's JSON)
    /// stays the bare `Unauthorized`: it still ends the session (the session
    /// gate reads both alike), but it says nothing about the account.
    ///
    /// MR-3300: nor does a 401 that names another reason (`SignedOut`): the
    /// session went for that reason, not with the account.
    pub(crate) fn refresh_says_gone(refused: &ApiError) -> bool {
        matches!(refused, ApiError::Rejected { status: 401, .. })
    }

    /// What `delete_account` does with its classified answer. The tokens are
    /// cleared for a confirmed deletion, and for an account a retry found
    /// already deleted (MR-2483), and for nothing else.
    pub(crate) async fn finish_gdpr_delete(
        &self,
        outcome: GdprDeleteOutcome,
    ) -> Result<AccountDeletion, ApiError> {
        match outcome {
            GdprDeleteOutcome::Deleted(response) => {
                self.clear_tokens().await;
                Ok(AccountDeletion::Deleted(response))
            }
            GdprDeleteOutcome::AlreadyDeleted => {
                self.clear_tokens().await;
                Ok(AccountDeletion::AlreadyDeleted)
            }
            // MR-2335: never sent without `stepUpMethod: "hold"`, but a held
            // deletion is not a deletion whatever asked for it: the account and
            // this sign-in stay, so nothing is cleared.
            GdprDeleteOutcome::Held(_) => Err(ApiError::Parse(
                "the server put the deletion on hold instead of deleting the account".into(),
            )),
            // `after_unconfirmed` has already made the API's 404 `Refused`
            // or `AlreadyDeleted`; were it to arrive here, it is its error.
            GdprDeleteOutcome::Refused(error) | GdprDeleteOutcome::ApiNotFound(error) => Err(error),
            GdprDeleteOutcome::SessionExpired { .. } => Err(ApiError::Unauthorized),
        }
    }

    /// MR-2335 (MR-179 hold fallback, birdo-web #883): ask the server to delete
    /// the account in 24 hours instead of now, for a user who cannot present
    /// the account number or the e-mailed code. `DELETE /api/v1/gdpr/delete`
    /// with `stepUpMethod: "hold"`; the password and the 2FA code are still
    /// checked, as the preflight says.
    ///
    /// NEVER a deletion and never a sign-out: a 202 `change_pending` and a 409
    /// `change_already_pending` both come back as the hold, and NO token is
    /// cleared on any answer. The hold is tied to this app's session (the
    /// server drops it on sign-out), so the session must outlive the request.
    /// No path around the tunnel either: a hold removes no peer, so the answer
    /// comes back through it.
    ///
    /// Same two 401s as `delete_account`: the guard's bare "Unauthorized"
    /// refreshes and retries once, the password check's sentence is the answer.
    pub async fn request_deletion_hold(
        &self,
        password: &str,
        two_factor_code: Option<&str>,
    ) -> Result<DeletionHold, ApiError> {
        let body = DeleteAccountBody {
            password,
            two_factor_code,
            account_number: None,
            email_code: None,
            step_up_method: Some("hold"),
        };
        let outcome = self
            .send_deletion(
                false,
                |token| self.send_gdpr_delete(token, &body, None),
                |lock| self.refresh_detached(lock),
            )
            .await?;
        self.finish_deletion_hold(outcome).await
    }

    /// What `request_deletion_hold` does with its classified answer: it reads
    /// it ([`Self::deletion_hold_from`]) and leaves the session alone, on every
    /// answer. A method on the client, holding the session, so a test can drive
    /// a signed-in client through it and see that nothing was cleared.
    /// MR-2583: its password check's 401 says the account exists, as a
    /// deletion's does ([`Self::forget_unconfirmed_if_answered`]).
    pub(crate) async fn finish_deletion_hold(
        &self,
        outcome: GdprDeleteOutcome,
    ) -> Result<DeletionHold, ApiError> {
        self.forget_unconfirmed_if_answered(&outcome);
        Self::deletion_hold_from(outcome)
    }

    /// What a hold request's classified answer is for the caller. Only a 202
    /// is a hold. A `Deleted` here (any other 2xx) is unexpected for a hold
    /// request: nothing is assumed deleted, nothing is wiped, and it is not
    /// shown as a hold the user could cancel. The session stays; if the
    /// account really is gone, the next request says so the ordinary way
    /// (session expired).
    pub(crate) fn deletion_hold_from(outcome: GdprDeleteOutcome) -> Result<DeletionHold, ApiError> {
        match outcome {
            GdprDeleteOutcome::Held(hold) => Ok(hold),
            // `AlreadyDeleted` is only ever `delete_account`'s; were it to
            // reach a hold request, it is no hold either.
            GdprDeleteOutcome::Deleted(_) | GdprDeleteOutcome::AlreadyDeleted => {
                Err(ApiError::Parse(
                    "an unexpected answer to the hold request; nothing is assumed deleted".into(),
                ))
            }
            // A hold request's 404 is the error it always was, whatever its shape.
            GdprDeleteOutcome::Refused(error) | GdprDeleteOutcome::ApiNotFound(error) => Err(error),
            GdprDeleteOutcome::SessionExpired { .. } => Err(ApiError::Unauthorized),
        }
    }

    /// MR-2335: `GET /auth/pending-changes`, every sensitive change waiting out
    /// its 24 hours (a held deletion is `action: "account_delete"`). Rows are
    /// read leniently (`types::pending_changes_from`); a body without the list
    /// is unreadable.
    pub async fn list_pending_changes(&self) -> Result<Vec<PendingChange>, ApiError> {
        let value: serde_json::Value = self.get(endpoints::auth::PENDING_CHANGES, true).await?;
        pending_changes_from(&value)
            .ok_or_else(|| ApiError::Parse("pendingChanges is not a list".into()))
    }

    /// [`Self::list_pending_changes`] for the Sign Out flow (the dialog's
    /// read, Profile's check before it): once, never refreshed, not sent
    /// without a usable access token ([`Self::sign_out_request`]). A read
    /// that did not answer leaves the dialog's "could not check" caution.
    pub async fn list_pending_changes_for_sign_out(&self) -> Result<Vec<PendingChange>, ApiError> {
        let value: serde_json::Value = self
            .sign_out_request(reqwest::Method::GET, endpoints::auth::PENDING_CHANGES, None)
            .await?;
        pending_changes_from(&value)
            .ok_or_else(|| ApiError::Parse("pendingChanges is not a list".into()))
    }

    /// MR-2335: `POST /auth/pending-changes/:id/cancel`. `Ok(true)`: cancelled
    /// now; `Ok(false)`: 404 `pending_change_not_found`, it is gone already
    /// (applied, cancelled elsewhere, or dropped by the server on a sign-out or
    /// a credential change). An id that could not be one is never sent.
    pub async fn cancel_pending_change(&self, id: &str) -> Result<bool, ApiError> {
        if !pending_change_id_ok(id) {
            return Err(ApiError::Unknown("not a pending change id".into()));
        }
        Self::cancelled_from(
            self.post::<_, serde_json::Value>(
                &endpoints::pending_change_cancel(id),
                &EmptyBody {},
                true,
            )
            .await,
        )
    }

    /// [`Self::cancel_pending_change`] for the Sign Out's cancel-first: once,
    /// never refreshed, not sent without a usable access token
    /// ([`Self::sign_out_request`]). A cancel that did not go through blocks
    /// the Sign Out in the dialog (Retry, or Sign out anyway).
    pub async fn cancel_pending_change_for_sign_out(&self, id: &str) -> Result<bool, ApiError> {
        if !pending_change_id_ok(id) {
            return Err(ApiError::Unknown("not a pending change id".into()));
        }
        Self::cancelled_from(
            self.sign_out_request::<serde_json::Value>(
                reqwest::Method::POST,
                &endpoints::pending_change_cancel(id),
                Some(&EmptyBody {}),
            )
            .await,
        )
    }

    fn cancelled_from(answer: Result<serde_json::Value, ApiError>) -> Result<bool, ApiError> {
        match answer {
            Ok(_) => Ok(true),
            Err(ApiError::PendingChangeNotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The exact deletion request, built without sending it so a unit test can
    /// pin method, URL, headers and body (`api/tests.rs`,
    /// `gdpr_delete_is_a_delete_to_the_api_prefixed_route`).
    pub(crate) fn gdpr_delete_request(
        &self,
        access_token: &str,
        body: &DeleteAccountBody<'_>,
    ) -> Result<reqwest::RequestBuilder, ApiError> {
        Ok(self.gdpr_delete_request_on(&self.http_client()?, access_token, body))
    }

    fn gdpr_delete_request_on(
        &self,
        client: &Client,
        access_token: &str,
        body: &DeleteAccountBody<'_>,
    ) -> reqwest::RequestBuilder {
        client
            .request(
                reqwest::Method::DELETE,
                self.api_url(endpoints::auth::GDPR_DELETE),
            )
            .header("X-Desktop-Client", DESKTOP_CLIENT_HEADER)
            .bearer_auth(access_token)
            .json(body)
    }

    /// The exact export request (`GET /api/v1/gdpr/export`), for the same test.
    #[cfg(test)]
    pub(crate) fn gdpr_export_url() -> String {
        format!("{}{}", API_BASE_URL, endpoints::auth::GDPR_EXPORT)
    }

    async fn send_gdpr_delete(
        &self,
        token: Zeroizing<String>,
        body: &DeleteAccountBody<'_>,
        around_the_tunnel: Option<std::net::IpAddr>,
    ) -> Result<GdprDeleteOutcome, ApiError> {
        let around = around_the_tunnel.and_then(|local| match client_around_the_tunnel(local) {
            Ok(client) => Some(client),
            Err(e) => {
                tracing::warn!(
                    "Could not build the client around the tunnel ({e}); using the tunnel"
                );
                None
            }
        });
        let sent = match around {
            Some(around) => {
                match self
                    .gdpr_delete_request_on(&around, token.as_str(), body)
                    .send()
                    .await
                {
                    Err(e) if never_left(&e) => {
                        tracing::info!(
                            "The path around the tunnel refused the connection — sending the \
                             deletion through the tunnel"
                        );
                        self.gdpr_delete_request(token.as_str(), body)?.send().await
                    }
                    other => other,
                }
            }
            None => self.gdpr_delete_request(token.as_str(), body)?.send().await,
        };
        let response = sent.map_err(send_failed)?;
        let status = response.status();
        // MR-1808: a refused deletion reports the server's wait. Not through
        // the retry gate: the deletion is the user's own deliberate action, so
        // a retry is never held back here, only told how long to wait.
        let retry_after = retry_after_of(&response);
        let text = response.text().await.unwrap_or_default();
        let mut outcome = Self::classify_gdpr_delete_response_after(status, &text, retry_after);
        if body.step_up_method.is_some() {
            outcome = Self::hold_refusal_keeps_its_sentence(outcome, &text);
        }
        // Same one-way latch every control-plane response gets (handle_response_from).
        if let GdprDeleteOutcome::Refused(ApiError::UpgradeRequired(info)) = &outcome {
            super::upgrade_gate::latch_from(
                super::upgrade_gate::Origin::ControlPlane,
                info.clone(),
            );
        }
        Ok(outcome)
    }

    /// Decide what one deletion response means, from status and body alone.
    ///
    /// - 202: the deletion is on hold (MR-2335), never a deletion.
    /// - any other 2xx: deleted only when the body confirms it (`success:
    ///   true`, MR-2370); an unreadable one is an error the user can retry,
    ///   and nothing is wiped (see [`DeleteAccountResponse`]).
    /// - 401 whose message is passport's bare "Unauthorized" (or no message):
    ///   the access token expired — refresh and retry (MR-2533: noting whether
    ///   the body was the API's own JSON 401).
    /// - 401 with any other message: the password check refused; that message
    ///   is the answer.
    /// - anything else: the normal mapping, which keeps the backend's message.
    ///   A 404 in the API's own JSON error shape comes back as
    ///   [`GdprDeleteOutcome::ApiNotFound`] carrying that same error (MR-2483,
    ///   review L1).
    #[cfg(test)]
    pub(crate) fn classify_gdpr_delete_response(
        status: StatusCode,
        body: &str,
    ) -> GdprDeleteOutcome {
        Self::classify_gdpr_delete_response_after(status, body, None)
    }

    /// [`Self::classify_gdpr_delete_response`], told the response's
    /// `Retry-After` (MR-1808), which a refusal carries like any other.
    pub(crate) fn classify_gdpr_delete_response_after(
        status: StatusCode,
        body: &str,
        retry_after: Option<u64>,
    ) -> GdprDeleteOutcome {
        // MR-2335: a 202 put the deletion on hold. It is checked BEFORE the
        // 2xx rule below, which reads any body as a deletion: a hold read that
        // way signed the user out of an account that still exists. A hold body
        // that cannot be read is an error, never a deletion and never a hold.
        if status == StatusCode::ACCEPTED {
            return match DeletionHold::from_body(body, false) {
                Some(hold) => GdprDeleteOutcome::Held(hold),
                None => GdprDeleteOutcome::Refused(ApiError::Parse(
                    "a deletion hold the client could not read".into(),
                )),
            };
        }
        // Any OTHER 2xx that says `pending` / `change_pending` is not the
        // contract's answer to anything: unexpected, and nothing is assumed.
        // Not a deletion (no wipe), and not a hold either (only a 202 is).
        if status.is_success() && deletion_body_says_pending(body) {
            return GdprDeleteOutcome::Refused(ApiError::Parse(
                "an unexpected answer to the deletion; nothing is assumed deleted".into(),
            ));
        }
        // MR-2370: any other 2xx is a deletion only when its body confirms one
        // (`success: true`, see `DeleteAccountResponse::confirmation`). An
        // unreadable one is an error the user can retry, never a wipe: it
        // cannot be told from an answer that never came from the account.
        if status.is_success() {
            return match DeleteAccountResponse::confirmation(body) {
                Some(confirmed) => GdprDeleteOutcome::Deleted(confirmed),
                None => GdprDeleteOutcome::Refused(ApiError::Parse(UNREADABLE_DELETION.into())),
            };
        }
        // MR-2335: 409 `change_already_pending`: a deletion is on hold already.
        // Its `stepUp` is an OBJECT (every refusal's is the factor array, and
        // none is read); see `DeletionHold` for where it can arrive.
        if status == StatusCode::CONFLICT
            && serde_json::from_str::<ApiErrorBody>(body)
                .ok()
                .and_then(|b| b.error)
                .as_deref()
                == Some("change_already_pending")
        {
            return match DeletionHold::from_body(body, true) {
                Some(hold) => GdprDeleteOutcome::Held(hold),
                None => GdprDeleteOutcome::Refused(ApiError::DeletionAlreadyOnHold(
                    serde_json::from_str::<ApiErrorBody>(body)
                        .ok()
                        .and_then(|b| b.message)
                        .map(|m| m.trim().to_string())
                        .unwrap_or_default(),
                )),
            };
        }
        if status == StatusCode::UNAUTHORIZED {
            let message = serde_json::from_str::<ApiErrorBody>(body)
                .ok()
                .and_then(|b| b.message)
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty());
            return match message {
                Some(m) if !m.eq_ignore_ascii_case("unauthorized") => {
                    GdprDeleteOutcome::Refused(ApiError::Rejected {
                        status: StatusCode::UNAUTHORIZED.as_u16(),
                        message: m,
                    })
                }
                _ => GdprDeleteOutcome::SessionExpired {
                    from_api: api_error_message(body, 401).is_some(),
                },
            };
        }
        let refused = Self::classify_error_response_after(status, body, retry_after);
        // MR-2483 (review L1): the API's own 404 is told apart from any other
        // (`is_api_not_found`); the error it carries is unchanged. Only
        // `after_unconfirmed` reads the difference.
        if status == StatusCode::NOT_FOUND
            && is_api_not_found(body)
            && matches!(
                refused,
                ApiError::NotFound | ApiError::Rejected { status: 404, .. }
            )
        {
            return GdprDeleteOutcome::ApiNotFound(refused);
        }
        GdprDeleteOutcome::Refused(refused)
    }

    /// MR-2335: a hold request's 429 keeps the server's sentence. Its `error`
    /// is `too_many_attempts` both for the daily cap on holds ("try again
    /// tomorrow") and for the 2FA lockout ("wait 15 minutes"), so only the
    /// sentence says how long to wait, and the generic "wait a moment" would
    /// send the user back too soon. It stays a rate limit by status
    /// (`IpcError::from_rejection`); the server sends no `Retry-After` here.
    pub(crate) fn hold_refusal_keeps_its_sentence(
        outcome: GdprDeleteOutcome,
        body: &str,
    ) -> GdprDeleteOutcome {
        match outcome {
            GdprDeleteOutcome::Refused(ApiError::RateLimited {
                retry_after_secs: None,
            }) => match serde_json::from_str::<ApiErrorBody>(body)
                .ok()
                .and_then(|b| b.message)
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
            {
                Some(message) => GdprDeleteOutcome::Refused(ApiError::Rejected {
                    status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    message,
                }),
                None => GdprDeleteOutcome::Refused(ApiError::RateLimited {
                    retry_after_secs: None,
                }),
            },
            other => other,
        }
    }

    /// GDPR: Export all user data (Right to Data Portability, Art. 20)
    pub async fn export_user_data(&self) -> Result<serde_json::Value, ApiError> {
        self.get(endpoints::auth::GDPR_EXPORT, true).await
    }

    /// What deleting the account would leave billing (second-pass #9).
    /// Read-only; the ordinary GET path with the usual refresh-and-retry.
    pub async fn deletion_preflight(&self) -> Result<DeletionPreflightResponse, ApiError> {
        self.get(endpoints::auth::GDPR_DELETE_PREFLIGHT, true).await
    }

    /// MR-179: e-mail the one-time deletion code to an SSO account (no
    /// password, no 2FA). The ordinary bearer POST with the usual
    /// refresh-and-retry; no body. 400 `email_code_not_used`, 429
    /// `too_many_attempts` past 3 an hour and 503 `email_code_not_sent` map
    /// like any other refusal.
    pub async fn send_deletion_code(&self) -> Result<DeletionCodeResponse, ApiError> {
        self.post(
            endpoints::auth::GDPR_DELETE_CODE,
            &serde_json::json!({}),
            true,
        )
        .await
    }

    /// MR-1707: step 1 of replacing an anonymous account number. Changes
    /// nothing on the account: the server holds the new number pending for
    /// ten minutes and returns it once. Sent through
    /// [`Self::post_proof_checked`]: a wrong proof is a 401 from the handler
    /// and must be sent ONCE (each one counts against the server's 5 per 15
    /// minutes), never refreshed and re-sent.
    pub async fn rotate_number_prepare(
        &self,
        body: &RotatePrepareBody,
    ) -> Result<RotatePrepareResponse, ApiError> {
        let text = self
            .post_proof_checked(
                self.sign_ins(),
                endpoints::auth::ROTATE_NUMBER_PREPARE,
                body,
            )
            .await?;
        serde_json::from_str(&text).map_err(|e| ApiError::Parse(e.to_string()))
    }

    /// A bearer POST whose handler can itself answer 401 (a wrong proof), like
    /// `delete_account`'s: only the JWT guard's bare "Unauthorized" (or an
    /// empty message, and no machine code) means the access token expired and
    /// is refreshed and retried once. Any other 401 is the answer and is
    /// surfaced with no refresh and no second request.
    async fn post_proof_checked<B: Serialize + Sync>(
        &self,
        sign_ins: u64,
        path: &str,
        body: &B,
    ) -> Result<String, ApiError> {
        let token_before = self.access_token_value().await;
        let mut outcome = self.send_proof_post(sign_ins, path, body).await?;
        if matches!(outcome, ProofPostOutcome::SessionExpired) {
            {
                // Same serialisation as request_with_retry: only refresh if
                // nobody else already did while we waited for the lock.
                let lock = Arc::clone(&self.refresh_lock).lock_owned().await;
                if self.access_token_value().await == token_before {
                    self.refresh_detached(lock)
                        .await
                        .map_err(super::session_gate::error_after_failed_refresh)?;
                }
            }
            outcome = self.send_proof_post(sign_ins, path, body).await?;
        }
        match outcome {
            ProofPostOutcome::Done(text) => Ok(text),
            ProofPostOutcome::Refused(error) => Err(error),
            ProofPostOutcome::SessionExpired => Err(ApiError::Unauthorized),
        }
    }

    async fn send_proof_post<B: Serialize + Sync>(
        &self,
        sign_ins: u64,
        path: &str,
        body: &B,
    ) -> Result<ProofPostOutcome, ApiError> {
        let token = self.token_in(sign_ins).await?;
        let response = self
            .http_client()?
            .post(self.api_url(path))
            .header("X-Desktop-Client", DESKTOP_CLIENT_HEADER)
            .bearer_auth(token.as_str())
            .json(body)
            .send()
            .await
            .map_err(send_failed)?;
        let status = response.status();
        let retry_after = retry_after_of(&response);
        let text = response.text().await.unwrap_or_default();
        let outcome = Self::classify_proof_post_response_after(status, &text, retry_after);
        if let ProofPostOutcome::Refused(ApiError::UpgradeRequired(info)) = &outcome {
            super::upgrade_gate::latch_from(
                super::upgrade_gate::Origin::ControlPlane,
                info.clone(),
            );
        }
        Ok(outcome)
    }

    /// Decide what one proof-checked POST response means, from status and
    /// body alone. A 401 carrying a machine `error` code (the backend sends
    /// `rotation_proof_invalid` for a wrong proof) is the handler's answer;
    /// failing that, a 401 whose message is anything but passport's bare
    /// "Unauthorized" is too. Only the bare one means "refresh and retry".
    pub(crate) fn classify_proof_post_response_after(
        status: StatusCode,
        body: &str,
        retry_after: Option<u64>,
    ) -> ProofPostOutcome {
        if status.is_success() {
            return ProofPostOutcome::Done(body.to_string());
        }
        if status == StatusCode::UNAUTHORIZED {
            let parsed = serde_json::from_str::<ApiErrorBody>(body).ok();
            let message = parsed
                .as_ref()
                .and_then(|b| b.message.as_deref())
                .map(str::trim)
                .filter(|m| !m.is_empty());
            let code = parsed
                .as_ref()
                .and_then(|b| b.error.as_deref())
                .map(str::trim)
                .filter(|c| !c.is_empty());
            let refused = |m: &str| {
                ProofPostOutcome::Refused(ApiError::Rejected {
                    status: StatusCode::UNAUTHORIZED.as_u16(),
                    message: m.to_string(),
                })
            };
            return match (code, message) {
                // A code the handler set wins, whatever the wording.
                (Some(c), m) if !c.eq_ignore_ascii_case("unauthorized") => {
                    refused(m.unwrap_or("The proof was not accepted"))
                }
                (_, Some(m)) if !m.eq_ignore_ascii_case("unauthorized") => refused(m),
                _ => ProofPostOutcome::SessionExpired,
            };
        }
        ProofPostOutcome::Refused(Self::classify_error_response_after(
            status,
            body,
            retry_after,
        ))
    }

    /// MR-1707: step 2. On success the old number is dead, every other
    /// session is signed out, and the answer carries this session's fresh
    /// tokens, which are adopted and persisted here
    /// ([`Self::adopt_rotated_number`]). Answered as [`Self::token_in`] is
    /// when the session ended while the answer was on its way.
    pub async fn rotate_number_confirm(
        &self,
        body: &RotateConfirmBody,
    ) -> Result<RotateConfirmResponse, ApiError> {
        let sign_ins = self.sign_ins();
        let text = self
            .post_proof_checked(sign_ins, endpoints::auth::ROTATE_NUMBER_CONFIRM, body)
            .await?;
        let response: RotateConfirmResponse =
            serde_json::from_str(&text).map_err(|e| ApiError::Parse(e.to_string()))?;
        if let Some(ref tokens) = response.tokens {
            let adopted = self
                .adopt_rotated_number(
                    sign_ins,
                    tokens.access_token.clone(),
                    tokens.refresh_token.clone(),
                    |access, refresh| {
                        use crate::storage::credentials::{CredentialKey, CredentialStore};
                        let keep = |key, token| {
                            if let Err(e) = CredentialStore::store(key, token) {
                                tracing::warn!(
                                    "Could not persist a token after a replacement: {e}"
                                );
                            }
                        };
                        // The refresh token first, as `refresh_token_internal`
                        // writes a renewed pair.
                        if let Some(refresh) = refresh {
                            keep(CredentialKey::RefreshToken, refresh);
                        }
                        keep(CredentialKey::AccessToken, access);
                    },
                )
                .await;
            if !adopted {
                tracing::info!(
                    "The session ended while its number changed; its tokens are dropped"
                );
                self.revoke_late_rotation(Zeroizing::new(tokens.refresh_token.clone()));
                let over = self.token_in(sign_ins).await.err();
                return Err(over.unwrap_or(ApiError::NotAuthenticated));
            }
        }
        Ok(response)
    }

    /// The fresh pair of a number change, for the session that asked for it
    /// and no other: a Sign Out that has begun, the end of that session and
    /// another sign-in each leave it aside. The same account goes on with it,
    /// so requests in flight are still this session's.
    ///
    /// Under the refresh lock, and with the refresh started over, as a
    /// sign-in is ([`Self::begin_session`]); persisted under the token locks,
    /// as a refresh is ([`Self::adopt_refreshed`]), so a Sign Out clears the
    /// keystore after it. Returns whether the pair was taken.
    async fn adopt_rotated_number(
        &self,
        sign_ins: u64,
        access: String,
        refresh: String,
        persist: impl FnOnce(&str, Option<&str>) + Send + 'static,
    ) -> bool {
        let _refreshing = self.refresh_lock.lock().await;
        let ours = |on_file: Option<&str>| {
            let same = on_file.is_some() && self.sign_ins() == sign_ins;
            let ours = same && !self.signing_out();
            if ours {
                self.retry_gate.session_started();
                self.deletion_unconfirmed.store(false, Ordering::SeqCst);
            }
            ours
        };
        self.adopt_if(ours, access, Some(refresh), persist).await
    }

    // ========================================================================
    // VPN Endpoints
    // ========================================================================

    /// Get list of available VPN servers
    pub async fn get_servers(&self) -> Result<Vec<VpnServer>, ApiError> {
        self.get(endpoints::vpn::SERVERS, true).await
    }

    /// Get a single-use nonce for the Ed25519 client attestation
    pub async fn get_attestation_nonce(&self) -> Result<AttestationNonceResponse, ApiError> {
        self.get(endpoints::vpn::ATTESTATION_NONCE, true).await
    }

    /// Best-effort desktop attestation (`BIRDO-DESKTOP-ATTEST-v1`).
    ///
    /// Returns None without a round-trip on builds compiled without the signing
    /// key (dev / fork), and swallows a failed nonce fetch: while the server
    /// policy is `off`/`log` an unreachable nonce endpoint must never be the
    /// reason a connect fails — same best-effort contract as the Android client.
    ///
    /// Called from `connect_vpn` / `connect_multi_hop` rather than the command
    /// layer so quick-connect and auto-reconnect's unattended re-dial are signed
    /// too; an unsigned re-dial would be refused under `enforce` exactly when the
    /// user is not watching.
    pub(crate) async fn desktop_attestation(
        &self,
    ) -> Option<super::attestation::DesktopAttestation> {
        if !super::attestation::is_configured() {
            return None;
        }

        // Bound this separately from the client's 30 s request budget. It is a
        // BEST-EFFORT extra round-trip that runs SERIALLY in front of every
        // connect, so on a degraded network it used to add up to the full 30 s
        // (plus DoH resolution) before the connect POST was even attempted —
        // doubling the stall on a server switch while the UI sat on
        // "Connecting…". Timing out here just means we connect unattested, which
        // is exactly what the failure branch below already does.
        const ATTESTATION_NONCE_TIMEOUT: Duration = Duration::from_secs(5);
        let nonce =
            match tokio::time::timeout(ATTESTATION_NONCE_TIMEOUT, self.get_attestation_nonce())
                .await
            {
                Ok(result) => result,
                Err(_) => {
                    tracing::debug!(
                        "Attestation nonce fetch exceeded {:?}, connecting unattested",
                        ATTESTATION_NONCE_TIMEOUT
                    );
                    return None;
                }
            };

        match nonce {
            Ok(response) => super::attestation::sign(&response.nonce),
            Err(e) => {
                tracing::warn!(
                    "Attestation nonce fetch failed, connecting unattested: {}",
                    e
                );
                None
            }
        }
    }

    /// Connect to a VPN server and get WireGuard configuration
    /// FIX-1-1: Accepts optional client_public_key for client-side keygen
    /// ADAPTIVE TRANSPORT: `fallback_reason` (see ConnectRequest) asks the
    /// server for the stealth transport on any plan after direct WireGuard
    /// observably failed. None on an ordinary connect.
    /// `riding`: the key of the tunnel this request goes out through, if there
    /// is one (`ConnectRequest::rebuild`).
    #[allow(clippy::too_many_arguments)] // mirrors the ConnectRequest wire fields 1:1
    pub async fn connect_vpn(
        &self,
        server_id: &str,
        device_name: &str,
        client_public_key: Option<String>,
        stealth_mode: Option<bool>,
        fallback_reason: Option<&str>,
        quantum_protection: Option<bool>,
        pq_client_public_key: Option<String>,
        dns_filtering: bool,
        riding: Option<&str>,
    ) -> Result<ConnectResponse, ApiError> {
        let attestation = self.desktop_attestation().await;
        let payload = build_connect_request(
            server_id,
            device_name,
            client_public_key,
            stealth_mode,
            fallback_reason,
            quantum_protection,
            pq_client_public_key,
            dns_filtering,
            attestation,
        )
        .riding(riding);

        self.post_connect_request(&payload).await
    }

    /// POST a pre-built `/vpn/connect` body. Split out of `connect_vpn` so
    /// auto-reconnect can assemble its body through a PURE, unit-tested
    /// mapping (`vpn::auto_reconnect::reconnect_connect_request`) and post the
    /// very struct the test inspected — instead of a positional argument list
    /// nothing asserts on (PR #160 review, nit 3).
    pub(crate) async fn post_connect_request(
        &self,
        payload: &ConnectRequest,
    ) -> Result<ConnectResponse, ApiError> {
        self.post(endpoints::vpn::CONNECT, payload, true).await
    }

    /// Disconnect from VPN (revoke key)
    pub async fn disconnect_vpn(&self, key_id: &str) -> Result<(), ApiError> {
        self.delete::<serde_json::Value>(&endpoints::vpn::connection(key_id), true)
            .await?;
        Ok(())
    }

    /// Report connection status to server (heartbeat)
    /// FIX-2-13: Called periodically by auto_reconnect health check loop
    /// P1-9: Now returns HeartbeatResponse so callers can act on valid/serverOnline
    pub async fn heartbeat(&self, key_id: &str) -> Result<HeartbeatResponse, ApiError> {
        self.post::<_, HeartbeatResponse>(&endpoints::vpn::heartbeat(key_id), &EmptyBody {}, true)
            .await
    }

    // P6-CLI-X-01: `report_quality` is GONE, along with the 60-second loop that
    // called it (vpn/auto_reconnect.rs) and the `QualityReport` type. It sent
    // latency, jitter, loss, byte counts, connection age and platform to the
    // backend every 60 seconds for the whole of every session, unconditionally,
    // with no way for the user to say no. Owner decision 2026-08-19: DELETE it
    // rather than make it opt-in. A VPN measuring its users continuously by
    // default is the thing they bought the VPN to avoid, and an opt-in switch
    // still leaves the code, the endpoint and the temptation in place.
    //
    // The heartbeat above is unaffected: it is the liveness signal the tunnel
    // needs to work at all, not telemetry.

    // ========================================================================
    // User Endpoints
    // ========================================================================

    /// Get current user profile
    pub async fn get_profile(&self) -> Result<UserProfile, ApiError> {
        self.get(endpoints::auth::ME, true).await
    }

    /// Get subscription status
    pub async fn get_subscription(&self) -> Result<SubscriptionStatus, ApiError> {
        self.get(endpoints::users::SUBSCRIPTION, true).await
    }

    /// Fetch `GET /api/client-config` from the WEB origin.
    ///
    /// Does not go through `request_with_retry`/`do_request`: those prefix
    /// `API_BASE_URL`, and this endpoint lives on `WEB_BASE_URL` (see the
    /// constant). It reuses `http_client`, so it keeps the pinned TLS config,
    /// the DoH resolver and the timeouts — the one thing a second client must
    /// never quietly drop. Unauthenticated by design: the payload is public and
    /// identical for every user, so a token would buy nothing and would couple a
    /// fleet-wide rollout flag to session state — a signed-out or
    /// token-refreshing client would read "unknown" for no reason. Today's only
    /// caller (`AppShell`) does run signed in; this is about what the endpoint
    /// needs, not about where it happens to be called from.
    ///
    /// No 401 retry is needed for the same reason: there is no token to refresh.
    ///
    /// Handled as `Origin::Web`: this is the first response from anywhere but
    /// `api.birdo.app` to reach `handle_response`, and a 426 from a public web
    /// route (or from the CDN in front of it) must not arm the process-wide
    /// version-floor block. See `upgrade_gate::Origin`.
    pub async fn get_client_config(&self) -> Result<ClientConfigResponse, ApiError> {
        let url = format!("{}{}", WEB_BASE_URL, endpoints::config::CLIENT_CONFIG);
        let response = self
            .http_client()?
            .get(&url)
            .send()
            .await
            .map_err(send_failed)?;
        let config: ClientConfigResponse = self
            .handle_response_from(
                response,
                super::upgrade_gate::Origin::Web,
                Self::classify_error_response_after,
            )
            .await?;
        note_dns_filtering_gate(config.dns_filtering_available);
        Ok(config)
    }

    /// Get per-user monthly bandwidth usage + cap for the data-usage meter.
    /// Distinct from `get_vpn_stats` (local live-tunnel throughput).
    pub async fn get_usage_stats(&self) -> Result<super::types::UsageStats, ApiError> {
        self.get(endpoints::vpn::USAGE_STATS, true).await
    }

    /// Redeem a voucher code (30/90-day time-extension). Authenticated.
    /// On an invalid/used/expired code the backend returns a non-2xx status,
    /// which surfaces here as an `ApiError` for the command layer to map.
    pub async fn redeem_voucher(
        &self,
        code: &str,
    ) -> Result<super::types::RedeemVoucherResponse, ApiError> {
        let payload = super::types::RedeemVoucherRequest {
            code: code.to_string(),
        };
        self.post(endpoints::vouchers::REDEEM, &payload, true).await
    }

    // ========================================================================
    // Anonymous Login
    // ========================================================================

    /// Login to an EXISTING anonymous account by its 24-digit ID (+ optional
    /// password set on the website). The endpoint never creates accounts.
    ///
    /// A-M77 / MR-2139: like `login`, a 429 `pow_required` for the `login`
    /// operation gets one retry with a solved proof.
    pub async fn login_anonymous(
        &self,
        anonymous_id: &str,
        password: Option<String>,
        device_id: &str,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        on_progress: Arc<dyn Fn(u32, u64) + Send + Sync>,
    ) -> Result<super::pow::Registered<AnonymousLoginResult>, ApiError> {
        let registered = super::pow::login_with_proof(
            |proof| {
                let payload = AnonymousLoginRequest {
                    anonymous_id: anonymous_id.to_string(),
                    password: password.clone(),
                    device_id: device_id.to_string(),
                    pow: proof,
                };
                async move {
                    self.post::<_, AnonymousLoginResult>(
                        endpoints::auth::LOGIN_ANONYMOUS,
                        &payload,
                        false,
                    )
                    .await
                }
            },
            || self.fetch_login_challenge(),
            |c| Self::solve_challenge(c, cancel, on_progress),
        )
        .await?;

        if let super::pow::Registered::Done(ref result) = registered {
            if let Some(ref tokens) = result.tokens {
                self.begin_session(tokens.access_token.clone(), tokens.refresh_token.clone())
                    .await;
            }
        }

        Ok(registered)
    }

    /// Create a BRAND-NEW anonymous account in-app (native clients). The server
    /// mints the 24-digit ID and returns tokens, so the app is signed in
    /// immediately — the no-email privacy path without a website round-trip.
    /// Requires the X-Desktop-Client header, which `do_request` adds to all POSTs.
    ///
    /// MR-2152: the server issues and checks a sign-up proof of work; without
    /// one the account lands on its stricter "legacy" tier. The proof is
    /// fetched, solved off the async threads and attached here (`api::pow`);
    /// `Registered::Cancelled` when `cancel` was set meanwhile.
    pub async fn register_anonymous(
        &self,
        device_id: &str,
        device_name: Option<String>,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        on_progress: Arc<dyn Fn(u32, u64) + Send + Sync>,
    ) -> Result<super::pow::Registered<AnonymousLoginResult>, ApiError> {
        use super::pow;
        let registered = pow::register_with_proof(
            || self.fetch_signup_challenge(),
            |c: pow::Challenge| {
                Self::solve_challenge(c, Arc::clone(&cancel), Arc::clone(&on_progress))
            },
            |proof| {
                let payload = crate::api::types::AnonymousRegisterRequest {
                    device_id: device_id.to_string(),
                    device_name: device_name.clone(),
                    device_type: "DESKTOP".to_string(),
                    // Shared with the login body via utils::device_platform so the two
                    // payloads can never label the same machine differently.
                    platform: crate::utils::device_platform().to_string(),
                    app_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    pow: proof,
                };
                async move {
                    self.post::<_, AnonymousLoginResult>(
                        endpoints::auth::REGISTER_ANONYMOUS,
                        &payload,
                        false,
                    )
                    .await
                }
            },
        )
        .await?;

        if let pow::Registered::Done(ref result) = registered {
            if let Some(ref tokens) = result.tokens {
                self.begin_session(tokens.access_token.clone(), tokens.refresh_token.clone())
                    .await;
            }
        }

        Ok(registered)
    }

    /// `POST /auth/pow/challenge` for a sign-up. `None` for ANY failure (the
    /// endpoint is down, rate limited, answered something else): the sign-up
    /// then goes out without a proof and the server decides, as before.
    async fn fetch_signup_challenge(&self) -> Option<super::pow::Challenge> {
        self.fetch_challenge("signup").await
    }

    /// `POST /auth/pow/challenge` for a sign-in (A-M77 / MR-2139), asked for
    /// only after a 429 `pow_required` naming the `login` operation. The
    /// endpoint is the fixed one: a path from a response body is not followed.
    async fn fetch_login_challenge(&self) -> Option<super::pow::Challenge> {
        self.fetch_challenge(super::pow::LOGIN_OP).await
    }

    async fn fetch_challenge(&self, op: &str) -> Option<super::pow::Challenge> {
        self.post::<_, super::pow::Challenge>(
            endpoints::auth::POW_CHALLENGE,
            &serde_json::json!({ "op": op }),
            false,
        )
        .await
        .inspect_err(|e| tracing::info!("{op} challenge not available ({e}); no proof sent"))
        .ok()
    }

    /// Work a challenge out off the async threads, reporting progress and
    /// honouring `cancel` (`None` is a cancel). One solver for every operation.
    async fn solve_challenge(
        c: super::pow::Challenge,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        on_progress: Arc<dyn Fn(u32, u64) + Send + Sync>,
    ) -> Option<super::pow::PowSolution> {
        use super::pow;
        on_progress(c.difficulty, 0);
        let token = c.challenge.clone();
        let bits = c.difficulty;
        let nonce = tokio::task::spawn_blocking(move || {
            pow::solve(&token, bits, pow::default_threads(), &cancel, |h| {
                on_progress(bits, h)
            })
        })
        .await
        .ok()?
        .ok()?;
        Some(pow::PowSolution {
            challenge: c.challenge,
            nonce,
        })
    }

    // ========================================================================
    // Multi-Hop (Double VPN)
    // ========================================================================

    /// Get available multi-hop routes (SOVEREIGN plan only)
    pub async fn get_multi_hop_routes(&self) -> Result<Vec<MultiHopRoute>, ApiError> {
        self.get(endpoints::vpn::MULTI_HOP_ROUTES, true).await
    }

    /// Connect via multi-hop (entry + exit nodes). `fallback_reason` and
    /// `riding` as in [`Self::connect_vpn`].
    #[allow(clippy::too_many_arguments)] // mirrors the backend endpoint's parameter surface 1:1
    pub async fn connect_multi_hop(
        &self,
        entry_node_id: &str,
        exit_node_id: &str,
        device_name: &str,
        client_public_key: &str,
        stealth_mode: bool,
        fallback_reason: Option<&str>,
        quantum_protection: bool,
        pq_client_public_key: Option<String>,
        dns_filtering: bool,
        riding: Option<&str>,
    ) -> Result<MultiHopConnectResponse, ApiError> {
        let attestation = self.desktop_attestation().await;
        let payload = build_multi_hop_request(
            entry_node_id,
            exit_node_id,
            device_name,
            client_public_key,
            stealth_mode,
            fallback_reason,
            quantum_protection,
            pq_client_public_key,
            dns_filtering,
            attestation,
        )
        .riding(riding);

        self.post_multi_hop_request(&payload).await
    }

    /// POST a pre-built `/vpn/multi-hop/connect` body — twin of
    /// [`Self::post_connect_request`], same reason.
    pub(crate) async fn post_multi_hop_request(
        &self,
        payload: &MultiHopConnectRequest,
    ) -> Result<MultiHopConnectResponse, ApiError> {
        self.post(endpoints::vpn::MULTI_HOP_CONNECT, payload, true)
            .await
    }

    // ========================================================================
    // Port Forwarding
    // ========================================================================

    /// List active port forwards for the current connection
    pub async fn get_port_forwards(&self) -> Result<Vec<PortForward>, ApiError> {
        self.get(endpoints::vpn::PORT_FORWARDS, true).await
    }

    /// Create a new port forward
    pub async fn create_port_forward(
        &self,
        internal_port: u16,
        protocol: &str,
        preferred_port: Option<u16>,
    ) -> Result<CreatePortForwardResponse, ApiError> {
        let payload = CreatePortForwardRequest {
            internal_port,
            protocol: protocol.to_string(),
            preferred_port,
        };

        self.post(endpoints::vpn::PORT_FORWARDS, &payload, true)
            .await
    }

    /// Delete a port forward
    pub async fn delete_port_forward(&self, id: &str) -> Result<(), ApiError> {
        self.delete::<serde_json::Value>(
            &format!("{}/{}", endpoints::vpn::PORT_FORWARDS, id),
            true,
        )
        .await?;
        Ok(())
    }

    // ========================================================================
    // HTTP Helpers
    // ========================================================================

    /// H-1 FIX: Internal helper that makes a request and handles 401 with automatic
    /// token refresh + retry. Prevents users from being silently logged out when
    /// access tokens expire mid-session.
    async fn request_with_retry<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&(dyn erased_serde::Serialize + Sync)>,
        auth: bool,
    ) -> Result<T, ApiError> {
        // Snapshot the token BEFORE the first attempt so that, after taking the
        // refresh lock, we can tell whether another task already refreshed while
        // we waited — and only then re-send the original request. Blindly
        // re-sending first tripled request volume at the exact moment every
        // session's 1 h access token expired.
        let sign_ins = auth.then(|| self.sign_ins());
        let token_before = if auth {
            self.access_token_value().await
        } else {
            None
        };
        let result = self.do_request::<T>(&method, path, body, sign_ins).await;

        // If we got a 401 and we have a refresh token, try refreshing
        if matches!(&result, Err(ApiError::Unauthorized)) && auth {
            // MR-2613 (D-2): not during a Sign Out. A heartbeat already in
            // flight, or a dial's `/vpn/connect` the teardown waits on, would
            // otherwise renew the session the Sign Out is ending. Answered as
            // a request with no session is (`NotAuthenticated`, as one that
            // runs after the clear), never as the server's refusal
            // (`Unauthorized`). A request that got past this before the latch
            // finds it under the lock (`refresh_and_adopt`).
            if self.signing_out() {
                return Err(ApiError::NotAuthenticated);
            }
            let has_refresh = self.refresh_token.read().await.is_some();
            if has_refresh {
                // H-1 FIX: Serialize token refresh attempts to prevent concurrent
                // refreshes from racing and overwriting each other's tokens.
                let lock = Arc::clone(&self.refresh_lock).lock_owned().await;
                // Re-check: another task may have already refreshed while we
                // waited on the lock. Only if the token actually CHANGED is a
                // pre-refresh retry worth a round-trip; otherwise go straight to
                // the refresh instead of re-sending a request that will 401.
                if self.access_token_value().await != token_before {
                    let retry_first = self.do_request::<T>(&method, path, body, sign_ins).await;
                    if !matches!(&retry_first, Err(ApiError::Unauthorized)) {
                        return retry_first;
                    }
                }
                tracing::info!("Got 401 — attempting transparent token refresh");
                match self.refresh_detached(lock).await {
                    Ok(_) => {
                        tracing::info!("Token refreshed successfully, retrying request");
                        // Retry the original request with the new token
                        return self.do_request::<T>(&method, path, body, sign_ins).await;
                    }
                    Err(e) => {
                        tracing::warn!("Token refresh failed: {}", e);
                        // Only the server's refusal is `Unauthorized`
                        // (session expired); a transient failure answers as
                        // itself and the session survives it (REVIEW-WIN2-003).
                        return Err(super::session_gate::error_after_failed_refresh(e));
                    }
                }
            }
        }

        result
    }

    /// Internal: perform a single HTTP request (no retry), with the token of
    /// the sign-in it is made in ([`Self::token_in`]), or with none.
    async fn do_request<T: DeserializeOwned>(
        &self,
        method: &reqwest::Method,
        path: &str,
        body: Option<&(dyn erased_serde::Serialize + Sync)>,
        sign_ins: Option<u64>,
    ) -> Result<T, ApiError> {
        let url = self.api_url(path);
        // MR-1808: a request the server asked to hold is answered here
        // (`ApiError::Held`, nothing sent), with the wait that is left, until
        // that wait is over. Never logged: a heartbeat's path carries the
        // session's key id. MR-2012: held by the backend's bucket, which for
        // the credential routes is shared (`retry_gate::hold_key`).
        let held = super::retry_gate::hold_key(method, path);
        self.retry_gate.check(&held, std::time::Instant::now())?;
        let token = match sign_ins {
            Some(sign_ins) => Some(self.token_in(sign_ins).await?),
            None => None,
        };
        // Nothing is awaited from here to the send (`http_client`).
        let mut request = self.http_client()?.request(method.clone(), &url);

        if method == reqwest::Method::POST {
            request = request.header("X-Desktop-Client", DESKTOP_CLIENT_HEADER);
        }
        // MR-197 / MR-1754: which contract this build speaks. Every method.
        request = request.header(CONTRACT_HEADER, CONTRACT_VERSION);

        if let Some(b) = body {
            request = request.json(b);
        }

        if let Some(token) = &token {
            request = request.bearer_auth(token.as_str());
        }

        let response = request.send().await.map_err(send_failed)?;
        // MR-2533: the refresh's refusals keep whether its 401 was the API's
        // own (`classify_refresh_error_after`). MR-3654: a connect's keep the
        // sentence of its own limits (`classify_connect_error_after`). Every
        // other route as before.
        let classify: Classify = if path == endpoints::auth::REFRESH {
            Self::classify_refresh_error_after
        } else if path == endpoints::vpn::CONNECT || path == endpoints::vpn::MULTI_HOP_CONNECT {
            Self::classify_connect_error_after
        } else {
            Self::classify_error_response_after
        };
        let result = self
            .handle_response_from(
                response,
                super::upgrade_gate::Origin::ControlPlane,
                classify,
            )
            .await;
        if let Err(error) = &result {
            self.retry_gate
                .note(&held, error, std::time::Instant::now());
        }
        result
    }

    /// The refresh, run to its end whatever happens to the caller: on a task
    /// of its own that holds `lock` — the refresh lock, taken by the caller —
    /// until the rotated pair is stored (WIN3-004).
    ///
    /// The refresh used to run inside the request that met the 401, and the
    /// heartbeat (10 s) and the re-dial (45 s) cap theirs. A cap that fired
    /// after `/auth/refresh` reached the server dropped the rotated pair, and
    /// the client kept the refresh token the server had just CONSUMED: the
    /// next refresh signed the user out, or, past the server's 30 s rotation
    /// grace, read as token theft and revoked every session and WireGuard
    /// peer on the account. Holding the lock to the end also stops a second
    /// refresh from presenting that consumed token while the first is out.
    async fn refresh_detached(
        &self,
        lock: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), ApiError> {
        let api = self.clone();
        run_holding(lock, async move { api.refresh_token_internal().await }).await
    }

    /// Internal: refresh the access token. Only ever run through
    /// [`refresh_detached`](Self::refresh_detached).
    async fn refresh_token_internal(&self) -> Result<(), ApiError> {
        self.refresh_and_adopt(
            move |presented| async move { self.refresh_flight(presented.as_str()).await },
            |access, rotated| {
                use crate::storage::credentials::{CredentialKey, CredentialStore};
                // The ROTATED refresh token is written FIRST (review P469-L2): a kill
                // between the two writes must never leave a fresh access token beside
                // the CONSUMED refresh token, which the next refresh would replay and
                // the server would treat as theft (every session revoked). Written in
                // this order, a kill leaves the new refresh token with an older access
                // token, which simply fails with 401 and refreshes.
                // `None` means the server did not rotate, so the stored
                // refresh token is still current and must be left alone.
                if let Some(rotated) = rotated {
                    if let Err(e) = CredentialStore::store(CredentialKey::RefreshToken, rotated) {
                        tracing::error!(
                            "Could not persist ROTATED refresh token ({e}) — the next launch \
                             will replay a consumed token and the session will be revoked"
                        );
                    }
                }
                if let Err(e) = CredentialStore::store(CredentialKey::AccessToken, access) {
                    tracing::error!("Could not persist refreshed access token ({e})");
                }
            },
            |landed| self.revoke_late_rotation(landed),
        )
        .await
    }

    /// [`Self::refresh_token_internal`] with its flight and its keystore write
    /// given, so a test can script the server's answer and watch what reaches
    /// the keystore, and when (MR-2538). `orphaned` is handed the token of a
    /// renewal no session took (MR-2613, D-6).
    async fn refresh_and_adopt<F, Fut>(
        &self,
        fly: F,
        persist: impl FnOnce(&str, Option<&str>) + Send + 'static,
        orphaned: impl FnOnce(Zeroizing<String>),
    ) -> Result<(), ApiError>
    where
        F: FnOnce(Zeroizing<String>) -> Fut,
        Fut: std::future::Future<Output = Result<RefreshResponse, ApiError>>,
    {
        // MR-2613 (D-2): no flight once a Sign Out has begun. Asked here,
        // under the refresh lock every caller holds: a 401 that waited on the
        // lock, a deletion's refresh and the focus retry all find it.
        if self.signing_out() {
            return Err(ApiError::NotAuthenticated);
        }
        let refresh = self
            .refresh_token
            .read()
            .await
            .clone()
            .ok_or(ApiError::NotAuthenticated)?;
        // MR-2583: an unreadable deletion 2xx this renewal may forget (below).
        let unconfirmed_at_flight = self.deletion_unconfirmed();

        // MR-2500 / MR-1771: one flight under the policy (a 429 or a 5xx keeps
        // the token and sends the same one again; `refresh_policy`). Only a
        // 401 is the server rejecting the refresh token: contract §3.3 ends
        // the session everywhere (see `session_gate`).
        let response: RefreshResponse = match fly(refresh.clone()).await {
            Ok(response) => response,
            Err(error) => {
                if super::session_gate::refresh_rejected(&error) {
                    // MR-2552 (review P469-I2): the session the rejection
                    // ends is read HERE, inside the flight and under the
                    // refresh lock, which a sign-in waits for. The handler
                    // used to read it when its task first ran, after the
                    // lock was gone: a new sign-in could land first, and the
                    // old session's late 401 signed THAT one out.
                    let ended = self.ended_by(&error).await;
                    super::session_gate::report_rejection(ended);
                }
                return Err(error);
            }
        };

        // REVIEW-WIN4-002: adopted only by the session that asked. A refresh
        // runs detached (WIN3-004), so it can outlive a Sign Out, or a sign-in
        // to another account, that cleared or replaced the tokens; writing
        // them back would sign the user in again at the next launch, or put
        // one account's tokens over another's.
        //
        // Persisted to the OS keystore under the same hold, so a Sign Out that
        // waits for it clears the keystore after it, never before.
        //
        // The server ROTATES refresh tokens and treats a second use of a consumed
        // one as token THEFT — which revokes the whole session server-side. This
        // path (the 401 retry interceptor) is the common in-session refresh, so if
        // the rotated token stays in memory only, the keystore keeps the CONSUMED
        // one and the next app launch replays it: the user is force-signed-out and
        // the backend records a theft event against a legitimate client.
        //
        // Best-effort: a keystore failure must not fail the request that
        // triggered the refresh — the in-memory tokens are still valid for this
        // session — but it is logged loudly because it costs the next one
        // (`refresh_token_internal`'s `persist`).
        //
        // MR-2613 (D-6): `landed` is the token the renewed session answers to
        // now: the rotated one or, when the server did not rotate, the one
        // presented.
        let landed = Zeroizing::new(
            response
                .refresh_token
                .clone()
                .unwrap_or_else(|| refresh.as_str().to_owned()),
        );
        let adopted = self
            .adopt_refreshed(
                refresh.as_str(),
                response.access_token,
                response.refresh_token,
                persist,
            )
            .await;
        if !adopted {
            tracing::info!("The session ended while a token refresh ran — its tokens are dropped");
            // MR-2613 (D-6; review of #475, L2): the session this flight
            // renewed is stored nowhere now, and the Sign Out could present
            // only the token the flight consumed. It is revoked with the one
            // it was handed (`revoke_late_rotation`).
            orphaned(landed);
            return Err(ApiError::NotAuthenticated);
        }
        // MR-2583 (review D472-L1): a renewal says the session, and so the
        // account, exists: the erasure deletes every session, and the refresh
        // reads no cached user row. So an unreadable deletion 2xx (MR-2370)
        // from before this flight was not the erasure, and its inference
        // ends here. It used to stay live for the rest of the session: a 401
        // hours later (a password change on the website, "sign out
        // everywhere") ended the session as an account deleted (MR-2517: the
        // device id rotated, the PQ state purged, Login saying "deleted").
        // A first such 2xx that came in while this flight was out is kept:
        // the server may have answered the refresh before that erasure.
        if unconfirmed_at_flight {
            self.deletion_unconfirmed.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    /// MR-2613 (D-6): revoke, on a task of its own, the session a refresh
    /// renewed after its session ended here
    /// ([`Self::revoke_late_rotation_with`]). Nothing waits for it, and it
    /// never holds the refresh lock.
    fn revoke_late_rotation(&self, landed: Zeroizing<String>) {
        let api = self.clone();
        tokio::spawn(async move {
            api.revoke_late_rotation_with(landed, |with| api.send_logout(with))
                .await;
        });
    }

    /// MR-2613 (D-6; review of #475, L2, "now safe to add"): the session a
    /// refresh renewed after a Sign Out cleared it (one the Sign Out's
    /// bounded wait gave up on) is revoked with `landed`, the refresh token
    /// that flight was handed: `send` does `POST /auth/logout` with it in the
    /// body and no bearer, since the access token on file may be a later
    /// sign-in's. The server ends exactly that session and issues nothing
    /// (owner decision 2026-11-20; web #960's lineage scoping). Skipped while
    /// a session is stored (a sign-in since), as Android's
    /// `revokeLateRotation` is. Best effort and bounded by
    /// [`SIGN_OUT_SERVER_BOUND`]: a session not revoked ends at its expiry.
    async fn revoke_late_rotation_with<F, Fut>(&self, landed: Zeroizing<String>, send: F)
    where
        F: FnOnce(super::sign_out::LogoutWith) -> Fut,
        Fut: std::future::Future<Output = Result<(), ApiError>>,
    {
        if self.refresh_token.read().await.is_some() {
            return;
        }
        let revoke = send(super::sign_out::LogoutWith::RefreshToken(landed));
        if tokio::time::timeout(SIGN_OUT_SERVER_BOUND, revoke)
            .await
            .is_err()
        {
            tracing::info!("A late renewal's revoke did not answer in time");
        }
    }

    /// MR-2500 / MR-1771: one refresh flight presenting `presented`, run by
    /// a caller that holds the refresh lock (so it is the only one in flight).
    /// It sends once, through `do_request`, so the retry gate holds and
    /// learns as for any request; see `refresh_policy` for the rule.
    async fn refresh_flight(&self, presented: &str) -> Result<RefreshResponse, ApiError> {
        let payload = RefreshRequest {
            refresh_token: presented.to_owned(),
        };
        let post = reqwest::Method::POST;
        self.fly_refresh(self.do_request::<RefreshResponse>(
            &post,
            endpoints::auth::REFRESH,
            Some(&payload),
            None,
        ))
        .await
    }

    /// [`Self::refresh_flight`] with its send given, so a test can script the
    /// server's answer. ONE send, and no wait in the call (lead decision
    /// 2026-11-19, as Mobile #653). The gate learns how it ended: a renewal
    /// or a 401 starts the backoff over; a failure that teaches a wait holds
    /// the refresh for it and leaves a retry owed (`RetryGate::refresh_failed`).
    /// The call is then answered at once with that hold, a transient error
    /// that keeps the session (`refresh_policy::told`), as every caller that
    /// waited on the refresh lock for this flight is after it, instead of
    /// each sending the same token again. The SAME token goes again with the
    /// next request that needs it once the hold is over, or when the window
    /// comes to the foreground ([`Self::retry_held_refresh`]).
    async fn fly_refresh<F>(&self, send: F) -> Result<RefreshResponse, ApiError>
    where
        F: std::future::Future<Output = Result<RefreshResponse, ApiError>>,
    {
        use super::refresh_policy;
        let error = match send.await {
            Ok(renewed) => {
                self.retry_gate.refresh_settled();
                return Ok(renewed);
            }
            Err(error) => error,
        };
        let key = refresh_hold_key();
        let now = std::time::Instant::now();
        if self
            .retry_gate
            .refresh_failed(&key, &error, now, refresh_policy::unit_random())
        {
            return Err(refresh_policy::told(
                error,
                self.retry_gate.check(&key, now),
            ));
        }
        Err(error)
    }

    /// MR-2500 / MR-1771: whether a refresh is owed and may go now: the last
    /// flight failed and held the refresh, nothing has renewed or ended the
    /// session since, and the hold is over (`RetryGate::refresh_retry_due`).
    /// Cheap: the window's focus asks it every time (`main.rs`).
    ///
    /// MR-2538 (D-I2 of the #467 review): and only while there is a session
    /// to refresh. A flight that outlives a Sign Out (it runs detached) and
    /// then fails records a retry owed for a session that is gone; focus
    /// would log a retry and find nothing to send. A token slot being
    /// written this instant is not read as signed out: the gate decides.
    ///
    /// MR-2613 (D-2): and never during a Sign Out.
    pub fn refresh_retry_due(&self) -> bool {
        let signed_out = matches!(self.refresh_token.try_read().as_deref(), Ok(None));
        !signed_out
            && !self.signing_out()
            && self
                .retry_gate
                .refresh_retry_due(&refresh_hold_key(), std::time::Instant::now())
    }

    /// MR-2500 / MR-1771 (lead decision 2026-11-19; Mobile #653's foreground
    /// retry): the refresh a failed flight left owed, sent again when the
    /// window comes to the foreground (`main.rs`, `WindowEvent::Focused`),
    /// once its hold is over. It goes the way a 401's refresh goes: under the
    /// refresh lock, run detached to its end, presenting the SAME token, and
    /// a 401 ends the session (`session_gate`). `None` when nothing is owed,
    /// the hold still runs, or a refresh is already in flight (it settles the
    /// debt itself). There is no timer: an app nobody looks at sends nothing.
    pub async fn retry_held_refresh(&self) -> Option<Result<(), ApiError>> {
        let lock = self.lock_for_held_refresh()?;
        tracing::info!("Retrying a held token refresh now that the app is in the foreground");
        Some(self.refresh_detached(lock).await)
    }

    /// The refresh lock, for [`Self::retry_held_refresh`]: only when a retry
    /// is due and no refresh is in flight, asked again under the lock (a
    /// flight that just ended may have renewed the session).
    fn lock_for_held_refresh(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if !self.refresh_retry_due() {
            return None;
        }
        let lock = Arc::clone(&self.refresh_lock).try_lock_owned().ok()?;
        self.refresh_retry_due().then_some(lock)
    }

    /// What a refresh the server rejected with `error` ended, as it stands
    /// at the rejection (MR-2552): the access token in memory now, which is
    /// the only one the teardown may clear (`clear_tokens_if`); what becomes
    /// of the keystore's copy; and (MR-2517) whether the ACCOUNT went, not
    /// just the session: this session's last deletion attempt was answered
    /// with a 2xx that did not confirm it (MR-2370), and the refresh's 401
    /// is the API's own (MR-2533, [`Self::refresh_says_gone`]). That is the
    /// heartbeat's (or any request's) twin of the deletion retry's
    /// `AlreadyDeleted` (MR-2483): the erasure deletes every session, so the
    /// first refresh after it is refused. MR-3300: and why, where the 401
    /// names it.
    async fn ended_by(&self, error: &ApiError) -> super::session_gate::EndedSession {
        super::session_gate::EndedSession {
            expired: self.access_token.read().await.clone(),
            stored: super::session_gate::stored_session_after(error),
            account_deleted: self.deletion_unconfirmed() && Self::refresh_says_gone(error),
            reason: match error {
                ApiError::SignedOut(reason) => Some(*reason),
                _ => None,
            },
        }
    }

    /// Store a refresh's result only if the refresh token it presented is
    /// still this client's, in the lock order of `clear_tokens_if` (access,
    /// then refresh). `persist` runs under both locks, on the blocking pool
    /// in line with the other keystore writes (MR-3074): the keystore may
    /// wait, and no async worker waits with it.
    ///
    /// MR-2016, accepted as it is: a keystore that asks the user first (a
    /// locked Secret Service keyring on Linux) holds every authenticated
    /// request at the token locks until it is answered. The hold is what keeps
    /// a Sign Out's keystore clear AFTER this write, never before it (a
    /// rotated token written after the clear signs the user back in at the
    /// next launch, or puts one account's tokens over another's); and the
    /// requests it holds are the ones the expired token sent into this
    /// refresh, which wait on the refresh lock until it ends anyway. Requests
    /// that need no token (the client config, a sign-in) are not held.
    async fn adopt_refreshed(
        &self,
        presented: &str,
        access: String,
        rotated: Option<String>,
        persist: impl FnOnce(&str, Option<&str>) + Send + 'static,
    ) -> bool {
        let ours = |on_file: Option<&str>| on_file == Some(presented);
        self.adopt_if(ours, access, rotated, persist).await
    }

    /// The one write of a pair a session is carried on with, for
    /// [`Self::adopt_refreshed`] and [`Self::adopt_rotated_number`]: only if
    /// `ours`, given the refresh token on file, says under both token locks
    /// that the pair is this session's.
    async fn adopt_if(
        &self,
        ours: impl FnOnce(Option<&str>) -> bool + Send,
        access: String,
        rotated: Option<String>,
        persist: impl FnOnce(&str, Option<&str>) + Send + 'static,
    ) -> bool {
        let mut access_slot = self.access_token.write().await;
        let mut refresh_slot = self.refresh_token.write().await;
        if !ours(refresh_slot.as_ref().map(|t| t.as_str())) {
            return false;
        }
        let access = Zeroizing::new(access);
        let rotated = rotated.map(Zeroizing::new);
        // In memory before the wait: the presented token is consumed, and a
        // caller that went away during the wait must not leave it here.
        *access_slot = Some(access.clone());
        if rotated.is_some() {
            *refresh_slot = rotated.clone();
        }
        let persisted = crate::storage::credentials::written(move || {
            persist(&access, rotated.as_ref().map(|t| t.as_str()))
        });
        if let Err(e) = persisted.await {
            tracing::error!("Could not persist the refreshed tokens ({e})");
        }
        true
    }

    async fn get<T: DeserializeOwned>(&self, path: &str, auth: bool) -> Result<T, ApiError> {
        self.request_with_retry(reqwest::Method::GET, path, None, auth)
            .await
    }

    async fn post<B: Serialize + Sync, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        auth: bool,
    ) -> Result<T, ApiError> {
        self.request_with_retry(reqwest::Method::POST, path, Some(body), auth)
            .await
    }

    async fn delete<T: DeserializeOwned>(&self, path: &str, auth: bool) -> Result<T, ApiError> {
        self.request_with_retry(reqwest::Method::DELETE, path, None, auth)
            .await
    }

    /// Map a non-2xx response to an `ApiError`.
    ///
    /// Split out of `handle_response` so it can be unit-tested without standing
    /// up an HTTP server: the 401 rule below is load-bearing for session
    /// survival and was silently broken for a long time precisely because
    /// nothing could assert on it.
    ///
    /// Ordering is the whole point of this function:
    ///
    ///  0. **426 Upgrade Required wins over everything.** The forced version
    ///     floor is decided by the STATUS
    ///     CODE, and its body carries a payload (`details.minVersion`,
    ///     `details.updateUrl`) that every other variant would throw away — the
    ///     UI needs that payload to name the version and, crucially, to enable
    ///     the "Download manually" button, which is a blocked user's only
    ///     escape hatch that does not rely on the in-app updater. A body we
    ///     cannot parse still blocks; it just cannot name the version.
    ///  1. (Retired 2026-09-20.) A typed `error_code` used to win here, via
    ///     ProtocolErrorCode. The server never sent the key, so the branch
    ///     never ran; see api/types.rs for the full reasoning.
    ///  2. **401 maps to `ApiError::Unauthorized` before anything else**, because
    ///     that variant is the ONLY thing `request_with_retry` keys on to run the
    ///     transparent token refresh. The backend registers GlobalExceptionFilter
    ///     globally and it puts a non-empty `message` on EVERY error
    ///     ("Unauthorized" for a 401 from JwtAuthGuard) — so when the
    ///     backend-message shortcut in step 3 ran first, every 401 collapsed into
    ///     `Unknown("Unauthorized")` and the refresh interceptor became
    ///     unreachable code. Symptom: roughly an hour after launch, when the 1h
    ///     access token expired, Connect / server list / heartbeat all failed
    ///     with "Unknown error: Unauthorized" while a valid 30-day refresh token
    ///     sat unused in the OS keystore, and only a full restart recovered.
    ///  3. Any other status keeps the backend's message, WITH its status
    ///     (`ApiError::Rejected`), so the IPC layer can classify by status and
    ///     still show the specific sentence. Deliberate: those
    ///     `ApiError` variants carry no payload, so mapping 403 to
    ///     `ApiError::Forbidden` would replace a specific, actionable explanation
    ///     ("Stealth mode requires an Operative or Sovereign subscription") with
    ///     a bare "Access denied". Two exceptions, both for the wait they carry
    ///     (MR-1808): a 429, and a 5xx that names a wait — see
    ///     [`Self::classify_error_response_after`].
    ///  4. A 403 the API did not write (MR-3169) is `ApiError::Forbidden`,
    ///     whatever it says: the API was not asked, so its words are not an
    ///     explanation and no plan was refused.
    ///
    /// The tests' entry point: every response is classified through
    /// [`Self::classify_error_response_after`], which also knows its `Retry-After`.
    #[cfg(test)]
    pub(crate) fn classify_error_response(status: StatusCode, error_text: &str) -> ApiError {
        Self::classify_error_response_after(status, error_text, None)
    }

    /// The token refresh's refusals (`do_request` on `/auth/refresh`):
    /// [`Self::classify_error_response_after`], except that a 401 in the API's
    /// own JSON error shape ([`api_error_message`]) is `Rejected { status:
    /// 401, message }` (MR-2533). Every other 401 stays the bare
    /// `Unauthorized`. Both are the server rejecting the refresh token to the
    /// session gate, the refresh policy and the retry gate
    /// (`session_gate::refresh_rejected`), and both reach a caller as
    /// `Unauthorized` (`session_gate::error_after_failed_refresh`). Only
    /// [`Self::refresh_says_gone`] reads the difference.
    ///
    /// MR-3300: and where that JSON names why the session was ended
    /// ([`signed_out_reason`]), it is `SignedOut`, the same refusal with the
    /// reason, for Login's banner ([`Self::ended_by`]).
    pub(crate) fn classify_refresh_error_after(
        status: StatusCode,
        error_text: &str,
        retry_after: Option<u64>,
    ) -> ApiError {
        if status == StatusCode::UNAUTHORIZED {
            if let Some(message) = api_error_message(error_text, 401) {
                if let Some(reason) = signed_out_reason(error_text) {
                    return ApiError::SignedOut(reason);
                }
                return ApiError::Rejected {
                    status: 401,
                    message,
                };
            }
        }
        Self::classify_error_response_after(status, error_text, retry_after)
    }

    /// The refusals of the two connects (`do_request` on `/vpn/connect` and
    /// `/vpn/multi-hop/connect`): [`Self::classify_error_response_after`],
    /// except that a 429 with a sentence of its own is `ConnectLimited`
    /// (MR-3654). The connect limits count an account's connects and a
    /// server's, and only the sentence says which one was reached. The limits
    /// in front of the route answer 429 as well, and always name a wait: they
    /// stay `RateLimited`, like a 429 with a `details.code` or one that is not
    /// the API's own JSON ([`api_error_message`]). The sentence is shown,
    /// never read.
    pub(crate) fn classify_connect_error_after(
        status: StatusCode,
        error_text: &str,
        retry_after: Option<u64>,
    ) -> ApiError {
        let error = Self::classify_error_response_after(status, error_text, retry_after);
        let names_no_wait = matches!(
            error,
            ApiError::RateLimited {
                retry_after_secs: None
            }
        );
        let has_code = serde_json::from_str::<serde_json::Value>(error_text)
            .is_ok_and(|body| body.pointer("/details/code").is_some());
        match api_error_message(error_text, 429) {
            Some(sentence) if names_no_wait && !has_code => ApiError::ConnectLimited(sentence),
            _ => error,
        }
    }

    /// [`Self::classify_error_response`], told the response's `Retry-After`
    /// (already parsed and clamped by `error::retry_after_header`; MR-1808).
    ///
    ///  * Every **429** is `RateLimited` carrying that wait, after the 401
    ///    rule and the typed codes but BEFORE the backend-message shortcut:
    ///    the UI words a 429 by its code, and the wait has to travel with it.
    ///  * A **5xx that names a wait** is `ServerBusy`: busy or in maintenance,
    ///    worth the SAME request again after the wait. A 5xx without one
    ///    keeps today's mapping.
    ///  * A typed retryable refusal (`quota_check_unavailable`, …) prefers its
    ///    `details.retryAfterSeconds` and falls back to the header.
    pub(crate) fn classify_error_response_after(
        status: StatusCode,
        error_text: &str,
        retry_after: Option<u64>,
    ) -> ApiError {
        if status == StatusCode::UPGRADE_REQUIRED {
            // A body we cannot parse yields the default (all-None) struct rather
            // than skipping the branch: the 426 must still block.
            let upgrade = serde_json::from_str::<super::types::UpgradeRequiredBody>(error_text)
                .unwrap_or_default();
            return ApiError::UpgradeRequired(super::upgrade_gate::RequiredUpdate {
                required_version: upgrade.resolved_min_version(),
                download_url: upgrade.resolved_update_url(),
                // `message` first, `error` only if it is prose. This slot used to
                // be filled from `error` unconditionally, so a blocked user's
                // entire explanation was the machine token "update_required".
                message: upgrade.human_message(),
            });
        }

        let body = serde_json::from_str::<super::types::ApiErrorBody>(error_text).ok();

        if status == StatusCode::UNAUTHORIZED {
            return ApiError::Unauthorized;
        }

        // A machine-readable reason the client acts on (Account API contract
        // item 85), mapped by `error`, never by the wording of `message`.
        let message = || {
            body.as_ref()
                .and_then(|b| b.message.clone())
                .unwrap_or_default()
        };
        let retry_after_secs = || {
            super::error::retry_after_secs(body.as_ref().and_then(|b| b.details.as_ref()))
                .or(retry_after)
        };
        // The sign-up gate's refusals carry their reason in `details.code`
        // (`refusal()` in birdo-web's registration-gate.service.ts), not in
        // `error`. A bare 403 reads as "your plan does not include this",
        // wrong advice for a country the account cannot be created from.
        if status == StatusCode::FORBIDDEN
            && body
                .as_ref()
                .and_then(|b| b.details.as_ref())
                .and_then(|d| d.get("code"))
                .and_then(|c| c.as_str())
                == Some("registration_country_not_allowed")
        {
            return ApiError::RegistrationNotAllowed(message().trim().to_string());
        }
        if status == StatusCode::FORBIDDEN
            && body
                .as_ref()
                .and_then(|b| b.details.as_ref())
                .and_then(|d| d.get("code"))
                .and_then(|c| c.as_str())
                == Some("email_not_verified")
        {
            return ApiError::EmailNotVerified;
        }
        // MR-3169: the API's own block of an address after a flood. Everybody
        // behind a shared address (a hotel, an office) meets it. A server
        // that sends no code keeps the mapping by status below.
        if status == StatusCode::FORBIDDEN
            && body
                .as_ref()
                .and_then(|b| b.details.as_ref())
                .and_then(|d| d.get("code"))
                .and_then(|c| c.as_str())
                == Some("address_blocked")
        {
            return ApiError::AddressBlocked;
        }
        match body.as_ref().and_then(|b| b.error.as_deref()) {
            Some("two_factor_required") => return ApiError::TwoFactorRequired(message()),
            Some("two_factor_invalid") => return ApiError::TwoFactorInvalid(message()),
            // MR-2335: cancelling a pending change that is gone already.
            Some("pending_change_not_found") if status == StatusCode::NOT_FOUND => {
                return ApiError::PendingChangeNotFound;
            }
            // MR-179: the deletion step-up refusals (birdo-web
            // deletion-step-up.ts), by `error`, never by the sentence. A 429
            // `too_many_attempts` is not one of these: it stays a rate limit.
            Some(code) if StepUpKind::from_code(code).is_some() => {
                return ApiError::StepUp {
                    kind: StepUpKind::from_code(code).expect("checked above"),
                    message: message(),
                };
            }
            // MR-1707: the anonymous-number replacement's own refusals. The
            // two 409s share a status, and a bare 403 would read as a plan
            // refusal.
            Some(
                code @ ("anon_number_rotation_disabled"
                | "rotation_not_pending"
                | "rotation_account_changed"),
            ) => return ApiError::AnonNumberRefused(code.to_string()),
            // MR-1944: the attestation policy refused this build. A bare 403
            // reads as `subscription_required`, whose "upgrade your plan" is
            // wrong advice here.
            Some("client_attestation_required") => {
                return ApiError::ClientAttestationRequired(message());
            }
            // birdo-web #590: a Free connect while the allowance check is
            // down. Without this it read as a 503 "server unavailable", whose
            // advice (try another location) cannot help.
            Some("quota_check_unavailable") => {
                return ApiError::QuotaCheckUnavailable {
                    retry_after_secs: retry_after_secs(),
                };
            }
            // MR-1639: the peer was rolled back because its pre-shared key
            // could only have travelled over the backend's SSH fallback (a
            // temporary, server-side condition). Same shape and semantics as
            // the allowance check: retry the same request.
            Some("psk_delivery_unavailable") => {
                return ApiError::PskDeliveryUnavailable {
                    retry_after_secs: retry_after_secs(),
                };
            }
            // MR-2057 (birdo-web #711): the allocator could not prove a
            // tunnel address free and failed closed. Same shape and
            // semantics again: retry the same request after the wait. It
            // used to fall through to `Rejected` (503: "server unavailable,
            // try another location") with no retry at all.
            Some("tunnel_address_unavailable") => {
                return ApiError::TunnelAddressUnavailable {
                    retry_after_secs: retry_after_secs(),
                };
            }
            // MR-2672 (birdo-web #999, MR-2588): the subscription changed
            // under every guarded write and nothing was applied. The voucher
            // route's other 409s (a code already redeemed, a plan it cannot
            // apply) share the status, and only this code says a retry can
            // work. It used to be `Rejected { 409 }` like them.
            Some("subscription_changed") if status == StatusCode::CONFLICT => {
                return ApiError::SubscriptionChanged;
            }
            // Review of #485, L1: two more of the route's 409s that are not a
            // code used up, and so not "already redeemed / would downgrade".
            // Polar could not say when the card subscription's period ends
            // (MR-2424; worth a retry), or the card subscription sets the
            // plan and the voucher is above it (MR-1906).
            Some("polar_period_unknown") if status == StatusCode::CONFLICT => {
                return ApiError::PolarPeriodUnknown;
            }
            Some("card_subscription_upgrade") if status == StatusCode::CONFLICT => {
                return ApiError::CardSubscriptionUpgrade;
            }
            // Any other code, known or not, falls through to the status
            // mapping below: `Rejected` with the server's sentence, or the
            // bare status. An unknown code never fails the decode.
            _ => {}
        }

        // MR-1808: the waits the server names, by status — see the doc above.
        // The sign-up proof of work (`details.code`, birdo-web
        // `SignupPowService`): 400 invalid/expired, 409 replayed, 428 raised
        // or required. `pow_rate_limited` is a 429 and stays RateLimited.
        if let Some(code) = body
            .as_ref()
            .and_then(|b| b.details.as_ref())
            .and_then(|d| d.get("code"))
            .and_then(|c| c.as_str())
            .filter(|c| super::pow::is_retryable_code(c) || *c == "pow_required")
        {
            return ApiError::PowRefused {
                code: code.to_string(),
                message: message().trim().to_string(),
                pow_op: body
                    .as_ref()
                    .and_then(|b| b.details.as_ref())
                    .and_then(|d| d.get("pow"))
                    .and_then(|p| p.get("op"))
                    .and_then(|o| o.as_str())
                    .map(str::to_string),
            };
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            // MR-1771: the header's wait, else the body's `details.retryAfter`
            // (birdo-web #912 puts `{code: "rate_limited", retryAfter}` on
            // every refresh 429; a plain-text 429 from in front has neither).
            return ApiError::RateLimited {
                retry_after_secs: retry_after.or_else(|| {
                    super::error::retry_after_detail(body.as_ref().and_then(|b| b.details.as_ref()))
                }),
            };
        }
        if let (true, Some(secs)) = (status.is_server_error(), retry_after) {
            return ApiError::ServerBusy {
                status: status.as_u16(),
                retry_after_secs: secs,
            };
        }

        // MR-3169: the API writes `statusCode: 403` and a sentence on each of
        // its own 403s ([`api_error_message`]). One without them (a block or
        // challenge page of the network in front of the API, an empty body,
        // another responder's JSON) is not the API's answer, with a `message`
        // or without one, and says nothing about the plan: auto-reconnect goes
        // on. The typed codes above are the API's whatever else the body has.
        if status == StatusCode::FORBIDDEN && api_error_message(error_text, 403).is_none() {
            return ApiError::Forbidden;
        }

        if let Some(message) = body.as_ref().and_then(|b| b.message.as_deref()) {
            let message = message.trim();
            if !message.is_empty() {
                return ApiError::Rejected {
                    status: status.as_u16(),
                    message: message.to_string(),
                };
            }
        }

        match status {
            StatusCode::NOT_FOUND => ApiError::NotFound,
            StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE => ApiError::ServerError(status.as_u16()),
            _ => {
                tracing::debug!("Unhandled HTTP {}: {}", status, error_text);
                ApiError::Unknown(format!("HTTP {}", status.as_u16()))
            }
        }
    }

    /// Control-plane responses, read as `do_request` reads every route but
    /// the token refresh and the two connects. The tests' way in.
    #[cfg(test)]
    async fn handle_response<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
    ) -> Result<T, ApiError> {
        self.handle_response_from(
            response,
            super::upgrade_gate::Origin::ControlPlane,
            Self::classify_error_response_after,
        )
        .await
    }

    /// `handle_response`, told which origin produced the response.
    ///
    /// The origin only matters for HTTP 426: latching the forced-version floor
    /// is a one-way, process-wide block, and it is a contract of the NestJS
    /// control plane. `get_client_config` reuses this handler against the WEB
    /// origin, so the origin has to travel with the response -- see
    /// `upgrade_gate::Origin`.
    ///
    /// `classify` maps a refusal: [`Self::classify_error_response_after`],
    /// for the token refresh [`Self::classify_refresh_error_after`]
    /// (MR-2533), or for a connect [`Self::classify_connect_error_after`]
    /// (MR-3654). `do_request` chooses.
    async fn handle_response_from<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
        origin: super::upgrade_gate::Origin,
        classify: Classify,
    ) -> Result<T, ApiError> {
        // SEC-C1: certificate pinning now happens during the TLS handshake
        // (see super::cert_pin) — no post-response check is required.
        let status = response.status();

        if status.is_success() {
            // Treat the WHOLE 2xx range as success, not just 200/201: any
            // endpoint that answers (or starts answering) 202/204 must not
            // silently be read as a failure. An empty body
            // deserializes as JSON `null` (fits `serde_json::Value` and any
            // `Option<T>`-shaped response).
            let bytes = response
                .bytes()
                .await
                .map_err(|e| ApiError::Parse(e.to_string()))?;
            let payload: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
            return serde_json::from_slice(payload).map_err(|e| ApiError::Parse(e.to_string()));
        }

        // MR-1808: read before the body consumes the response.
        let retry_after = retry_after_of(&response);
        // Parse the body once for typed protocol errors and backend-provided messages.
        let error_text = response.text().await.unwrap_or_else(|e| {
            // The body read itself failed (broken stream/timeout). We still fall
            // through to status-based mapping, but surface the underlying I/O
            // error so it is not silently masked as a bare "HTTP {status}".
            tracing::warn!(
                "Failed to read error response body for HTTP {}: {}",
                status,
                e
            );
            String::new()
        });
        let error = classify(status, &error_text, retry_after);
        // Latch the forced-version floor process-wide the FIRST time any request
        // is refused. Done here rather than in `classify_error_response` so that
        // function stays pure and unit-testable; the latch is what stops
        // auto-reconnect and raises the blocking UI (see api::upgrade_gate).
        if let ApiError::UpgradeRequired(info) = &error {
            super::upgrade_gate::latch_from(origin, info.clone());
        }
        Err(error)
    }
}

impl Default for BirdoApi {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for BirdoApi {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            access_token: Arc::clone(&self.access_token),
            refresh_token: Arc::clone(&self.refresh_token),
            refresh_lock: Arc::clone(&self.refresh_lock),
            retry_gate: Arc::clone(&self.retry_gate),
            deletion_unconfirmed: Arc::clone(&self.deletion_unconfirmed),
            signing_out: Arc::clone(&self.signing_out),
            sign_ins: Arc::clone(&self.sign_ins),
            #[cfg(test)]
            test_server: self.test_server.clone(),
        }
    }
}

/// REVIEW-WIN2-007, the client half. Local sockets only: nothing here reaches
/// beyond 127.0.0.1.
#[cfg(test)]
mod control_plane_hosts_tests {
    use super::*;

    fn host(url: &str) -> &str {
        url.strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
            .expect("an https base URL")
    }

    /// N9: the kill switch's allowlist is exactly the hosts this client
    /// dials. A new base URL that is not on it fails here, not in the field.
    #[test]
    fn the_allowlist_is_exactly_the_hosts_the_client_dials() {
        let mut dialled = vec![host(API_BASE_URL), host(WEB_BASE_URL)];
        let mut listed = CONTROL_PLANE_HOSTS.to_vec();
        dialled.sort_unstable();
        listed.sort_unstable();
        assert_eq!(dialled, listed);
    }
}

#[cfg(test)]
mod empty_body_tests {
    #[test]
    fn a_bodiless_post_sends_an_empty_object_never_null() {
        assert_eq!(serde_json::to_string(&super::EmptyBody {}).unwrap(), "{}");
        let source = include_str!("client.rs");
        let unit_body = ["&()", ", true)"].concat();
        assert!(!source.contains(&unit_body), "a POST sends `null`");
    }
}

#[cfg(test)]
mod around_the_tunnel_tests {
    use super::{client_around_the_tunnel, never_left};

    /// The deletion falls back to the tunnel only when the request around it
    /// never reached the server (the connection was refused) — never when it
    /// was sent and its answer was lost, because the account may already be
    /// gone and a second delete would answer 401 and read as an expired
    /// session.
    #[tokio::test]
    async fn only_a_request_that_never_left_falls_back_to_the_tunnel() {
        let plain = reqwest::Client::new();

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let refused = plain
            .post(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(never_left(&refused), "{refused:?}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut request).await;
            // The request arrived; the answer never does.
        });
        let lost = plain
            .post(format!("http://{addr}/"))
            .body("{}")
            .send()
            .await
            .unwrap_err();
        assert!(!never_left(&lost), "{lost:?}");
        server.await.unwrap();
    }

    /// WIN3-001: the old-key probe's client is the hardened one with nothing
    /// kept idle, so no request on it can be handed a connection the tunnel
    /// teardown left dead; and it is the same session, so a refresh on one is
    /// seen by the other.
    #[tokio::test]
    async fn fresh_connections_share_the_session_and_keep_nothing_idle() {
        let api = super::BirdoApi::new();
        let fresh = api
            .on_fresh_connections(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)))
            .expect("bound");
        assert!(api.on_fresh_connections(None).is_ok());
        api.set_tokens("access".into(), "refresh".into()).await;
        assert_eq!(fresh.access_token_value().await.as_deref(), Some("access"));
        assert!(std::sync::Arc::ptr_eq(
            &api.refresh_lock,
            &fresh.refresh_lock
        ));

        assert!(matches!(fresh.client, super::HttpClient::Fresh(_)));

        let source = include_str!("client.rs");
        let fresh = &source[source.find("fn on_fresh_connections(").unwrap()..];
        let fresh = &fresh[..fresh.find("\n    }").unwrap()];
        assert!(fresh.contains("hardened_client_builder()"), "{fresh}");
        assert!(fresh.contains(".pool_max_idle_per_host(0)"), "{fresh}");
    }

    /// Every copy of the API sends through the one client that starts over
    /// when a tunnel comes up or goes away.
    #[test]
    fn every_copy_starts_over_with_the_network_path() {
        let api = super::BirdoApi::new();
        let copy = api.clone();
        assert!(copy.http_client().is_ok());
        super::NETWORK_PATH.changed();
        for api in [&api, &copy] {
            let super::HttpClient::Shared(client) = &api.client else {
                panic!("not the shared client");
            };
            assert!(!client.is_built(), "it kept its connections");
        }
        assert!(api.http_client().is_ok(), "the next request builds it");
    }

    /// A request takes its client once nothing is left to wait for. One taken
    /// earlier could be sent after the clients started over.
    #[test]
    fn a_request_takes_its_client_last() {
        let source = include_str!("client.rs");
        let request = &source[source.find("async fn do_request<").unwrap()..];
        let taken = &request[request.find("self.http_client()?").unwrap()..];
        let taken = &taken[..taken.find(".send()").unwrap()];
        assert!(!taken.contains(".await"), "{taken}");
    }

    /// A deletion that cannot leave around the tunnel goes through it, and the
    /// refusal of one that waits keeps the server's sentence. Read from the
    /// source: the client around the tunnel speaks https only, and a test's own
    /// server does not.
    #[test]
    fn a_deletion_that_never_left_goes_through_the_tunnel() {
        let source = include_str!("client.rs").replace('\r', "");
        let mut rest = &source[source.find("async fn send_gdpr_delete(").unwrap()..];
        rest = &rest[..rest.find("\n    }\n").unwrap()];
        for step in [
            ".gdpr_delete_request_on(&around, token.as_str(), body)",
            "Err(e) if never_left(&e) => {",
            "self.gdpr_delete_request(token.as_str(), body)?.send().await",
            "other => other,",
            "if body.step_up_method.is_some() {",
            "Self::hold_refusal_keeps_its_sentence(outcome, &text)",
        ] {
            let at = rest.find(step).unwrap_or_else(|| panic!("{step}"));
            rest = &rest[at + step.len()..];
        }
    }

    /// The client around the tunnel is the hardened one, only bound.
    #[test]
    fn the_client_around_the_tunnel_builds_from_the_hardened_builder() {
        assert!(
            client_around_the_tunnel(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).is_ok()
        );
        let source = include_str!("client.rs");
        let around = &source[source.find("fn client_around_the_tunnel(").unwrap()..];
        let around = &around[..around.find("\n}").unwrap()];
        assert!(around.contains("hardened_client_builder()"), "{around}");
        assert!(around.contains(".local_address(local)"), "{around}");
    }
}

/// MR-2537: a request that got no answer is told as what it met.
#[cfg(test)]
mod send_failed_tests {
    use super::{failure_without_answer, hardened_client_builder, send_failed, ApiError};
    use crate::api::cert_pin::{failed_handshake, PinRejection};
    use crate::commands::ipc_error::{IpcError, IpcErrorCode};
    use rustls::{CertificateError, Error as TlsError};

    /// A handshake the pin refused, in the chain reqwest hands it up in, is
    /// a pin failure, `cert_pin_failed`, never `network_offline`. Like the
    /// network failure it is retryable, no hard refusal and no ending the
    /// server decided (auto-reconnect keeps re-dialling the same server),
    /// and it carries nothing of the URL (a heartbeat's names its key id).
    #[test]
    fn a_pin_refusal_is_told_as_a_pin_failure_not_as_no_network() {
        for (case, rejection) in [
            ("mismatch", PinRejection::Mismatch),
            ("unparseable", PinRejection::Unparseable),
        ] {
            let error = failure_without_answer(&*failed_handshake(rejection.into_tls_error()));
            let ApiError::CertificatePinningFailed(reason) = &error else {
                panic!("{case}: not told as a pin failure");
            };
            assert_eq!(reason.as_str(), rejection.label(), "{case}");
            let told = IpcError::from_api(&error);
            assert_eq!(told.code, IpcErrorCode::CertPinFailed, "{case}");
            assert!(told.retryable, "{case}");
            assert!(!told.code.is_hard_refusal(), "{case}");
            assert!(
                !crate::vpn::reconnect_policy::server_ended(told.code),
                "{case}"
            );
            assert!(
                !told.message.contains("key-123") && !told.message.contains("http"),
                "{case}: the URL is in it"
            );
        }
    }

    /// A connection that failed with no pin refusal in it is the network
    /// failure, as before. A real one, from the hardened (pinned) client:
    /// nothing listens on the port, so the connection is refused.
    #[tokio::test]
    async fn a_refused_connection_is_still_the_network() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let Ok(client) = hardened_client_builder().build() else {
            panic!("the hardened client");
        };
        let Err(refused) = client.get(format!("https://{addr}/")).send().await else {
            panic!("nothing listens there");
        };
        let error = send_failed(refused);
        assert!(
            matches!(error, ApiError::Network(_)),
            "refused: not the network"
        );
        assert_eq!(
            IpcError::from_api(&error).code,
            IpcErrorCode::NetworkOffline
        );
    }

    /// TEST-ONLY fixtures for the real handshakes below (review D468-L1),
    /// made once with OpenSSL 3.5, valid 2026-01-01 to 2126-01-01:
    /// - a P-256 CA, "BirdoVPN TEST-ONLY pin-refusal CA" (its key was
    ///   discarded);
    /// - a leaf it signed for IP 127.0.0.1 (serverAuth);
    /// - that leaf's PKCS#8 key, which serves only the loopback handshake in
    ///   these tests.
    ///
    /// Nothing in the app trusts or pins any of them.
    const TEST_CA: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-ca.der");
    const TEST_LEAF: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf.der");
    const TEST_LEAF_KEY: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf-key.pkcs8.der");

    /// A TLS server on 127.0.0.1 that presents the test leaf for one
    /// handshake, run to its end (the client refuses the leaf and hangs up).
    fn serve_the_test_leaf_once() -> std::net::SocketAddr {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let provider = std::sync::Arc::new(crate::api::cert_pin::tls_provider());
        let Ok(versions) = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        else {
            panic!("the server's TLS versions");
        };
        let Ok(config) = versions.with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(TEST_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY)),
        ) else {
            panic!("the server's certificate");
        };
        let config = std::sync::Arc::new(config);
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let bound = Some(std::time::Duration::from_secs(10));
            let _ = socket.set_read_timeout(bound);
            let _ = socket.set_write_timeout(bound);
            let Ok(mut tls) = rustls::ServerConnection::new(config) else {
                return;
            };
            while tls.is_handshaking() {
                if tls.complete_io(&mut socket).is_err() {
                    break;
                }
            }
        });
        addr
    }

    /// A request to the test server from the API client's own builder
    /// (`hardened_client_builder`: its timeouts, HTTPS only, the DoH
    /// resolver), with the API client's TLS config, the real pinning
    /// verifier over every host, trusting `root` alone
    /// (`cert_pin::rustls_config_trusting`, the one test-only seam).
    async fn dial_the_test_leaf(root: &[u8]) -> reqwest::Error {
        let mut roots = rustls::RootCertStore::empty();
        assert!(
            roots
                .add(rustls::pki_types::CertificateDer::from(root))
                .is_ok(),
            "the test root"
        );
        let Ok(client) = hardened_client_builder()
            .use_preconfigured_tls(crate::api::cert_pin::rustls_config_trusting(roots))
            .build()
        else {
            panic!("the client");
        };
        let addr = serve_the_test_leaf_once();
        let Err(failed) = client.get(format!("https://{addr}/")).send().await else {
            panic!("the handshake went through");
        };
        failed
    }

    /// Review D468-L1: a REAL pin refusal, end to end, over loopback. WebPKI
    /// accepts the test leaf (its CA is the one root), the pin does not
    /// (nothing in the chain is pinned), rustls aborts the handshake, and the
    /// error comes up through the real tokio-rustls, hyper-rustls,
    /// hyper-util and reqwest layers. It must be told as a pin failure. A
    /// bump that rewraps any of those layers so the refusal can no longer be
    /// found turns this red, instead of quietly bringing back
    /// `network_offline`.
    #[tokio::test]
    async fn a_real_pin_refusal_through_reqwest_is_told_as_a_pin_failure() {
        let failed = dial_the_test_leaf(TEST_CA).await;
        assert!(super::never_left(&failed), "pin: the request left");
        let error = send_failed(failed);
        let ApiError::CertificatePinningFailed(reason) = &error else {
            panic!("a real pin refusal was not told as a pin failure");
        };
        assert_eq!(reason.as_str(), PinRejection::Mismatch.label());
        assert_eq!(IpcError::from_api(&error).code, IpcErrorCode::CertPinFailed);
    }

    /// MR-2548 (D468-I3 of the #468 review): the same server with its CA not
    /// trusted (the one root is ISRG Root X1), which is what an antivirus's
    /// or an office proxy's own root looks like to this app: WebPKI refuses
    /// the leaf (`UnknownIssuer`) before the pin is asked. Over the real
    /// reqwest stack it is told as an interception (`tls_intercepted`), not
    /// as "No internet connection". At 6ddfdc8 it was `network_offline`.
    #[tokio::test]
    async fn a_real_untrusted_issuer_through_reqwest_is_told_as_an_interception() {
        let failed = dial_the_test_leaf(include_bytes!("isrg_root_x1.der")).await;
        assert!(super::never_left(&failed), "untrusted: the request left");
        let error = send_failed(failed);
        assert!(
            matches!(error, ApiError::TlsIntercepted),
            "untrusted issuer: not told as an interception"
        );
        assert_eq!(
            IpcError::from_api(&error).code,
            IpcErrorCode::TlsIntercepted
        );
    }

    /// Only the pin's own refusal and (MR-2548) an issuer WebPKI does not
    /// trust are told apart. A handshake that failed on anything else
    /// (another WebPKI refusal; a rustls error that merely has the pin's or
    /// the issuer's words) is the network failure, as before.
    #[test]
    fn only_the_pins_own_refusal_is_told_apart() {
        let untrusted = failure_without_answer(&*failed_handshake(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        )));
        assert!(matches!(untrusted, ApiError::TlsIntercepted));
        for (case, tls) in [
            (
                "the pin's words",
                TlsError::General(PinRejection::Mismatch.label().to_string()),
            ),
            (
                "the issuer's words",
                TlsError::General("invalid peer certificate: UnknownIssuer".into()),
            ),
            (
                "an expired certificate",
                TlsError::InvalidCertificate(CertificateError::Expired),
            ),
        ] {
            let error = failure_without_answer(&*failed_handshake(tls));
            assert!(matches!(error, ApiError::Network(_)), "{case}");
        }
    }

    /// The wiring: the one `Network` error this file builds outside its tests
    /// is the one `failure_without_answer` falls back to, after it looked
    /// for the pin; every send goes through it (`send_failed`).
    #[test]
    fn every_send_looks_for_the_pin_first() {
        const SOURCE: &str = include_str!("client.rs");
        let code = &SOURCE[..SOURCE.find("mod control_plane_hosts_tests").unwrap()];
        assert_eq!(code.matches("ApiError::Network(").count(), 1);
        let fallback = &code[code.find("fn failure_without_answer(").unwrap()..];
        let fallback = &fallback[..fallback.find("\n}").unwrap()];
        assert!(fallback.contains("PinRejection::in_chain(error)"));
        assert!(fallback.contains("untrusted_issuer_in_chain(error) => ApiError::TlsIntercepted"));
        assert!(fallback.contains("ApiError::Network(error.to_string())"));
        assert!(code.matches(".map_err(send_failed)").count() >= 4);
        assert!(!code.contains("Network(e.to_string())"));
    }
}

#[cfg(test)]
mod token_restore_tests {
    use super::{ApiError, BirdoApi};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use zeroize::Zeroizing;

    async fn refresh_in_memory(api: &BirdoApi) -> Option<String> {
        api.refresh_token
            .read()
            .await
            .as_ref()
            .map(|t| t.as_str().to_string())
    }

    /// W1-028: a session already in memory is authoritative — it may hold a
    /// rotated refresh token the keystore does not have yet.
    #[tokio::test]
    async fn restore_never_overwrites_a_session_in_memory() {
        let api = BirdoApi::new();
        api.set_tokens("rotated-access".into(), "rotated-refresh".into())
            .await;
        assert!(
            !api.restore_tokens_if_absent("stale-access".into(), "consumed-refresh".into())
                .await
        );
        assert_eq!(
            refresh_in_memory(&api).await.as_deref(),
            Some("rotated-refresh")
        );
    }

    /// W1-028's interleaving: a restore that starts while a refresh holds the
    /// lock waits for it, then finds the rotated pair and leaves it alone.
    #[tokio::test]
    async fn restore_waits_for_an_in_flight_refresh() {
        let api = BirdoApi::new();
        let refreshing = api.refresh_lock.lock().await;
        let restorer = api.clone();
        let restore = tokio::spawn(async move {
            restorer
                .restore_tokens_if_absent("stale-access".into(), "consumed-refresh".into())
                .await
        });
        tokio::task::yield_now().await;
        assert!(!restore.is_finished(), "restore ran inside a refresh");
        // The refresh writes the rotated pair to memory, then releases.
        api.set_tokens("rotated-access".into(), "rotated-refresh".into())
            .await;
        drop(refreshing);
        assert!(!restore.await.unwrap());
        assert_eq!(
            refresh_in_memory(&api).await.as_deref(),
            Some("rotated-refresh")
        );
    }

    /// WIN3-004: the refresh outlives a caller whose cap fired (the
    /// heartbeat's 10 s, the re-dial's 45 s) while `/auth/refresh` was out:
    /// the server's answer, which carries the rotated pair, is still stored.
    /// And it keeps the refresh lock until then, so no second refresh
    /// presents the token the first one is consuming.
    #[tokio::test]
    async fn a_refresh_outlives_a_caller_that_gave_up_on_it() {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let stored = Arc::new(AtomicBool::new(false));
        let (server, answer) = tokio::sync::oneshot::channel::<()>();
        let refresh = {
            let stored = Arc::clone(&stored);
            async move {
                let _ = answer.await;
                stored.store(true, Ordering::SeqCst);
                Ok(())
            }
        };
        let caller = super::run_holding(Arc::clone(&lock).lock_owned().await, refresh);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), caller)
                .await
                .is_err(),
            "the cap fires first"
        );
        assert!(lock.try_lock().is_err(), "the lock went with the caller");

        let _ = server.send(());
        let _next = tokio::time::timeout(Duration::from_secs(5), lock.lock())
            .await
            .expect("the refresh never finished");
        assert!(
            stored.load(Ordering::SeqCst),
            "the rotated pair was dropped"
        );
    }

    /// WIN3-004, the wiring: every refresh after a 401 goes through the
    /// detached runner, with the lock handed to it, and there is no other way
    /// to run one: the public `refresh_token()`, which ran inline and wrote
    /// memory without the adopt check, is gone (MR-2538), and so is the
    /// start-up refresh (`refresh_session`, MR-2550: `get_auth_state` runs
    /// none of its own); the one flight and the one adopt are
    /// `refresh_token_internal`'s.
    #[test]
    fn every_refresh_after_a_401_is_detached() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        for signature in ["async fn request_with_retry<", "async fn send_deletion<"] {
            assert!(
                fn_body(signature).contains("Arc::clone(&self.refresh_lock).lock_owned().await"),
                "{signature}"
            );
        }
        for signature in [
            "async fn request_with_retry<",
            "pub async fn delete_account(",
            "pub async fn request_deletion_hold(",
        ] {
            let body = fn_body(signature);
            assert!(body.contains("self.refresh_detached(lock)"), "{signature}");
        }
        assert!(fn_body("async fn refresh_detached(")
            .contains("run_holding(lock, async move { api.refresh_token_internal().await })"));
        let code = &SOURCE[..SOURCE.find("mod empty_body_tests").unwrap()];
        assert_eq!(
            code.matches(".refresh_token_internal()").count(),
            1,
            "a refresh run inline"
        );
        assert!(
            !code.contains("pub async fn refresh_token("),
            "the old refresh"
        );
        assert!(
            !code.contains("pub async fn refresh_session("),
            "a start-up refresh of its own"
        );
        assert_eq!(
            code.matches(".refresh_and_adopt(").count(),
            1,
            "a second adopt"
        );
        assert_eq!(
            code.matches(".refresh_flight(").count(),
            1,
            "a flight outside it"
        );
        let internal = fn_body("async fn refresh_token_internal(");
        assert!(internal.contains("self.refresh_and_adopt("));
        assert!(internal.contains("self.refresh_flight(presented.as_str())"));
        assert!(internal.contains("CredentialStore::store(CredentialKey::RefreshToken, rotated)"));
        // Review P469-L2: the rotated refresh token is persisted BEFORE the access
        // token, here and in CredentialStore::store_tokens, so a kill between the
        // two writes never leaves a new access token beside a consumed refresh token.
        let refresh_at = internal
            .find("CredentialStore::store(CredentialKey::RefreshToken, rotated)")
            .expect("the rotated refresh token is persisted");
        let access_at = internal
            .find("CredentialStore::store(CredentialKey::AccessToken, access)")
            .expect("the access token is persisted");
        assert!(refresh_at < access_at, "P469-L2: refresh token first");
        const CREDS: &str = include_str!("../storage/credentials.rs");
        let store_tokens = &CREDS[CREDS
            .find("pub async fn store_tokens(")
            .expect("store_tokens")..];
        let store_tokens =
            &store_tokens[..store_tokens.find("\n    }").expect("end of store_tokens")];
        assert!(
            store_tokens
                .find("CredentialKey::RefreshToken")
                .expect("refresh stored")
                < store_tokens
                    .find("CredentialKey::AccessToken")
                    .expect("access stored"),
            "P469-L2: store_tokens writes the refresh token first"
        );
        let adopt = fn_body("async fn refresh_and_adopt<");
        // MR-2552: a rejection is reported with the session it ended, read
        // inside the flight (under the refresh lock), before it returns.
        let rejected = adopt
            .find("if super::session_gate::refresh_rejected(&error) {")
            .expect("the rejection");
        let named = adopt
            .find("let ended = self.ended_by(&error).await;")
            .expect("named at the rejection");
        let reported = adopt
            .find("super::session_gate::report_rejection(ended);")
            .expect("reported");
        assert!(rejected < named && named < reported);
        assert!(adopt.contains(".adopt_refreshed("));
    }

    /// REVIEW-WIN4-002: a refresh that outlived its session never puts the
    /// tokens back: not after a Sign Out cleared them, not over another
    /// account's. The one that still matches is stored, and persisted.
    #[tokio::test]
    async fn a_refresh_is_adopted_only_by_the_session_that_asked() {
        let api = BirdoApi::new();
        let persisted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let keystore = || {
            let persisted = Arc::clone(&persisted);
            move |a: &str, r: Option<&str>| {
                let pair = (a.to_owned(), r.map(str::to_owned));
                persisted.lock().unwrap().push(pair);
            }
        };

        // Signed out while the refresh ran.
        assert!(
            !api.adopt_refreshed("r1", "a2".into(), Some("r2".into()), keystore())
                .await
        );
        assert!(!api.is_authenticated().await);

        // Another account signed in meanwhile.
        api.set_tokens("b-access".into(), "b-refresh".into()).await;
        assert!(
            !api.adopt_refreshed("r1", "a2".into(), Some("r2".into()), keystore())
                .await
        );
        assert_eq!(api.access_token_value().await.as_deref(), Some("b-access"));
        assert!(
            persisted.lock().unwrap().is_empty(),
            "a dropped refresh reached the keystore"
        );

        // Still the session that asked.
        api.set_tokens("a1".into(), "r1".into()).await;
        assert!(
            api.adopt_refreshed("r1", "a2".into(), Some("r2".into()), keystore())
                .await
        );
        assert_eq!(api.access_token_value().await.as_deref(), Some("a2"));
        assert_eq!(
            *persisted.lock().unwrap(),
            vec![("a2".to_owned(), Some("r2".to_owned()))]
        );
    }

    /// MR-3074: a keystore that waits (it asks the user first) holds no async
    /// worker while a refresh is stored. This test's runtime has ONE worker,
    /// and the keystore waits for a task only that worker can run: called
    /// inline, as it was, it waited out its time. Until the keystore has
    /// answered, the token locks stay held, so a Sign Out's clear comes after.
    #[tokio::test]
    async fn a_keystore_that_waits_holds_no_async_worker() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let answered = Arc::new(AtomicBool::new(false));
        let (answer, question) = std::sync::mpsc::channel();
        let user = tokio::spawn({
            let api = api.clone();
            async move {
                let held = api.access_token.try_read().is_err();
                answer.send(held).unwrap();
            }
        });
        let adopted = api
            .adopt_refreshed("r1", "a2".into(), None, {
                let answered = Arc::clone(&answered);
                move |_, _| {
                    let held = question.recv_timeout(Duration::from_secs(10));
                    answered.store(held == Ok(true), Ordering::SeqCst);
                }
            })
            .await;
        assert!(adopted);
        user.await.unwrap();
        assert!(
            answered.load(Ordering::SeqCst),
            "the keystore held the async worker, or the token lock was let go before it answered"
        );
    }

    /// A request is sent with the token of the sign-in it was made in, a
    /// renewed one included, and never with the next one's.
    #[tokio::test]
    async fn a_request_takes_only_its_own_sign_ins_token() {
        let api = BirdoApi::new();
        let token = |asked| {
            let api = api.clone();
            async move { api.token_in(asked).await.map(|t| t.to_string()) }
        };
        api.begin_session("a1".into(), "a-refresh-1".into()).await;
        let asked = api.sign_ins();
        assert_eq!(token(asked).await.unwrap(), "a1");

        // A refresh carries the session on.
        assert!(
            api.adopt_refreshed("a-refresh-1", "a2".into(), None, |_, _| {})
                .await
        );
        assert_eq!(token(asked).await.unwrap(), "a2");

        // Its end, by either way, leaves no token; what the keystore still
        // held of it is the same sign-in's.
        assert!(api.clear_tokens_if(Some("a2")).await);
        assert!(matches!(
            token(asked).await,
            Err(ApiError::NotAuthenticated)
        ));
        assert!(
            api.restore_tokens_if_absent("a2".into(), "a-refresh-1".into())
                .await
        );
        assert_eq!(token(asked).await.unwrap(), "a2");
        api.clear_tokens().await;
        assert!(matches!(
            token(asked).await,
            Err(ApiError::NotAuthenticated)
        ));

        // Another sign-in, after the end or straight over it.
        for next in ["b1", "c1"] {
            let asked = api.sign_ins();
            api.begin_session(next.into(), "refresh".into()).await;
            assert!(matches!(token(asked).await, Err(ApiError::SessionReplaced)));
            assert_eq!(token(api.sign_ins()).await.unwrap(), next);
        }
    }

    /// The wiring of it: every authenticated send takes its token through
    /// `token_in`, and what sends again after a 401 names the sign-in it
    /// noted before its first send.
    #[test]
    fn a_request_sent_again_names_the_sign_in_it_was_made_in() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        for signature in ["async fn do_request<", "async fn send_proof_post<"] {
            let body = fn_body(signature);
            assert_eq!(
                body.matches("self.token_in(sign_ins).await?").count(),
                1,
                "{signature}"
            );
            assert!(!body.contains("self.access_token"), "{signature}");
            assert!(!body.contains("self.sign_ins()"), "{signature}");
        }
        for (signature, noted, send, again) in [
            (
                "async fn request_with_retry<",
                "let sign_ins = auth.then(|| self.sign_ins());",
                "do_request::<T>(&method, path, body, sign_ins)",
                3,
            ),
            (
                "async fn post_proof_checked<",
                "sign_ins: u64,",
                "send_proof_post(sign_ins, path, body)",
                2,
            ),
        ] {
            let body = fn_body(signature);
            assert_eq!(body.matches(send).count(), again, "{signature}");
            let noted = body.find(noted).expect(signature);
            assert!(noted < body.find(send).expect(signature), "{signature}");
            let sends =
                body.matches("do_request::<").count() + body.matches("send_proof_post(").count();
            assert_eq!(sends, again, "{signature} sends without its sign-in");
            assert!(
                body.matches("self.sign_ins()").count() <= 1,
                "{signature} notes the sign-in again"
            );
        }
    }

    /// A number change's fresh pair is taken, and stored, only by the session
    /// that asked for it. A renewal since is that session still; a Sign Out,
    /// the session's end and another sign-in are not.
    #[tokio::test]
    async fn a_number_changes_tokens_go_only_to_the_session_that_asked() {
        type Stored = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;
        async fn answered(api: &BirdoApi, asked: u64, stored: &Stored) -> bool {
            let stored = Arc::clone(stored);
            api.adopt_rotated_number(asked, "new".into(), "new-refresh".into(), move |a, r| {
                let pair = (a.to_owned(), r.map(str::to_owned));
                stored.lock().unwrap().push(pair);
            })
            .await
        }
        async fn signed_in() -> (BirdoApi, u64) {
            let api = BirdoApi::new();
            api.begin_session("a1".into(), "a-refresh-1".into()).await;
            let asked = api.sign_ins();
            (api, asked)
        }
        let stored = Stored::default();

        // A Sign Out has begun; then it is done.
        let (api, asked) = signed_in().await;
        api.begin_sign_out();
        assert!(!answered(&api, asked, &stored).await, "during a Sign Out");
        api.clear_tokens().await;
        assert!(!answered(&api, asked, &stored).await, "after a Sign Out");
        assert!(!api.is_authenticated().await);
        assert!(api.signing_out(), "the Sign Out was called off");

        // Another sign-in since.
        api.begin_session("b1".into(), "b-refresh".into()).await;
        assert!(!answered(&api, asked, &stored).await, "another sign-in");
        assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));
        assert_eq!(refresh_in_memory(&api).await.as_deref(), Some("b-refresh"));

        // The account was deleted: no Sign Out, and nobody signed in.
        let (api, asked) = signed_in().await;
        api.clear_tokens().await;
        assert!(!answered(&api, asked, &stored).await, "after a deletion");
        assert!(!api.is_authenticated().await);

        // The session expired.
        let (api, asked) = signed_in().await;
        assert!(api.clear_tokens_if(Some("a1")).await);
        assert!(!answered(&api, asked, &stored).await, "after its end");
        assert!(!api.is_authenticated().await);
        assert!(stored.lock().unwrap().is_empty(), "stored all the same");

        // The session that asked, renewed on the way. It goes on: what it has
        // in flight is still its own.
        let (api, asked) = signed_in().await;
        assert!(
            api.adopt_refreshed("a-refresh-1", "a2".into(), None, |_, _| {})
                .await
        );
        api.deletion_unconfirmed.store(true, Ordering::SeqCst);
        assert!(answered(&api, asked, &stored).await);
        assert_eq!(
            api.token_in(asked).await.ok().map(|t| t.to_string()),
            Some("new".to_owned())
        );
        assert_eq!(
            refresh_in_memory(&api).await.as_deref(),
            Some("new-refresh")
        );
        assert!(!api.deletion_unconfirmed());
        assert_eq!(
            *stored.lock().unwrap(),
            vec![("new".to_owned(), Some("new-refresh".to_owned()))]
        );
    }

    /// The wiring of it: the session is noted before the request, a pair that
    /// was not taken is answered as no session and revoked (unless a session is
    /// on file, `revoke_late_rotation_with`), and the command stores nothing
    /// beside the token locks.
    #[test]
    fn a_number_change_stores_its_tokens_in_one_place() {
        const SOURCE: &str = include_str!("client.rs");
        let start = SOURCE
            .find("pub async fn rotate_number_confirm(")
            .expect("the confirm");
        let confirm = &SOURCE[start..];
        let confirm = &confirm[..confirm.find("\n    }").expect("end of fn")];
        let squashed: String = confirm.split_whitespace().collect();
        let noted = squashed
            .find("letsign_ins=self.sign_ins();")
            .expect("the sign-in is noted");
        let sent = squashed
            .find(".post_proof_checked(sign_ins,")
            .expect("the request");
        let adopted = squashed
            .find(".adopt_rotated_number(sign_ins,")
            .expect("the adopt");
        let refused = squashed
            .find("if!adopted{")
            .expect("a pair that was not taken");
        assert!(noted < sent && sent < adopted && adopted < refused);
        let refused = &squashed[refused..];
        assert!(refused.contains(
            "self.revoke_late_rotation(Zeroizing::new(tokens.refresh_token.clone()));letover=self.token_in(sign_ins).await.err();returnErr(over.unwrap_or(ApiError::NotAuthenticated));"
        ));
        assert!(!confirm.contains("begin_session("));

        const COMMANDS: &str = include_str!("../commands/auth.rs");
        let start = COMMANDS
            .find("pub async fn rotate_anonymous_number_confirm(")
            .expect("the command");
        let command = &COMMANDS[start..];
        let command = &command[..command.find("\n}").expect("end of fn")];
        assert!(command.contains("api.rotate_number_confirm(&body).await"));
        assert!(!command.contains("store_tokens("));
    }

    /// A sign-in that is no longer wanted when its turn comes changes nothing:
    /// not the session on file, not a Sign Out, not the count.
    #[tokio::test]
    async fn a_sign_in_that_is_over_takes_no_session() {
        let api = BirdoApi::new();
        api.begin_session("a1".into(), "a-refresh-1".into()).await;
        api.begin_sign_out();
        let sign_ins = api.sign_ins();
        // It waits for the refresh lock, and is over by then.
        let wanted = Arc::new(AtomicBool::new(true));
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let late = tokio::spawn({
            let (api, wanted) = (api.clone(), Arc::clone(&wanted));
            async move {
                api.begin_session_if("late".into(), "late-refresh".into(), move || {
                    wanted.load(Ordering::SeqCst)
                })
                .await
            }
        });
        tokio::task::yield_now().await;
        wanted.store(false, Ordering::SeqCst);
        drop(lock);
        assert!(!late.await.unwrap());
        assert_eq!(api.access_token_value().await.as_deref(), Some("a1"));
        assert_eq!(api.sign_ins(), sign_ins);
        assert!(api.signing_out());

        assert!(
            api.begin_session_if("b1".into(), "b-refresh".into(), || true)
                .await
        );
        assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));
        // The next number: `commands::oauth` names its session by it.
        assert_eq!(api.sign_ins(), sign_ins + 1);
    }

    /// A sign-in cancelled after its session had begun: that session ends, in
    /// memory, in the keystore and on the server, and what a command had read
    /// from the keystore before does not bring it back.
    #[tokio::test]
    async fn a_sign_in_cancelled_after_it_began_ends_its_session() {
        let api = BirdoApi::new();
        api.begin_session("a1".into(), "a-refresh-1".into()).await;
        // Renewed meanwhile: the token on file is the one the server ends.
        api.set_tokens("a2".into(), "a-refresh-2".into()).await;
        let revoked = std::sync::Mutex::new(Vec::new());
        let revoke = |refresh: Zeroizing<String>| revoked.lock().unwrap().push(refresh.to_string());
        let begins_meanwhile = AtomicBool::new(true);
        let forget = async {
            begins_meanwhile.store(api.refresh_lock.try_lock().is_ok(), Ordering::SeqCst);
        };
        assert!(
            api.end_sign_in_with(api.sign_ins(), revoke, forget).await,
            "it goes on"
        );
        assert!(!api.is_authenticated().await);
        assert_eq!(*revoked.lock().unwrap(), ["a-refresh-2"]);
        assert!(
            !begins_meanwhile.load(Ordering::SeqCst),
            "the keystore is not cleared, or while the next sign-in begins"
        );
        assert!(
            !api.restore_tokens_if_absent("a1".into(), "a-refresh-1".into())
                .await
        );

        // Nothing is on file any more, so nothing ends a second time. What was
        // stored since is cleared: the keystore answered after the Cancel.
        let again = |_| panic!("revoked again");
        let cleared = AtomicBool::new(false);
        let forget = async { cleared.store(true, Ordering::SeqCst) };
        assert!(!api.end_sign_in_with(api.sign_ins(), again, forget).await);
        assert!(cleared.load(Ordering::SeqCst), "the stored tokens stay");
    }

    /// The session of somebody who has signed in since is not the cancelled
    /// one: it goes on, and so does its keystore entry.
    #[tokio::test]
    async fn a_cancelled_sign_in_leaves_the_next_session_alone() {
        let api = BirdoApi::new();
        api.begin_session("a1".into(), "a-refresh".into()).await;
        let cancelled = api.sign_ins();
        api.begin_session("b1".into(), "b-refresh".into()).await;
        let cleared = AtomicBool::new(false);
        let forget = async { cleared.store(true, Ordering::SeqCst) };
        let revoke = |_| panic!("the next session is revoked");
        assert!(!api.end_sign_in_with(cancelled, revoke, forget).await);
        assert!(!cleared.load(Ordering::SeqCst), "the next one's tokens");
        assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));
        assert!(!api.signing_out());
    }

    /// The wiring: a browser sign-in's session is taken only if it is still
    /// wanted; if not, it is answered as no sign-in, and revoked unless
    /// somebody is signed in (`revoke_late_rotation_with`).
    #[test]
    fn a_browser_sign_ins_session_is_taken_only_if_it_is_still_wanted() {
        const SOURCE: &str = include_str!("client.rs");
        let start = SOURCE
            .find("pub async fn native_exchange(")
            .expect("the exchange");
        let body = &SOURCE[start..];
        let body: String = body[..body.find("\n    }").expect("end of fn")]
            .split_whitespace()
            .collect();
        let taken = body
            .find(".begin_session_if(tokens.access_token.clone(),tokens.refresh_token.clone(),wanted,)")
            .expect("asked before it is taken");
        let refused = &body[taken..];
        assert!(refused.contains("if!begun{"));
        assert!(refused.contains(
            "self.revoke_late_rotation(Zeroizing::new(tokens.refresh_token.clone()));returnErr(ApiError::SessionReplaced);}"
        ));
        assert!(!body.contains("self.begin_session("));
    }

    #[tokio::test]
    async fn restore_fills_an_empty_session() {
        let api = BirdoApi::new();
        assert!(
            api.restore_tokens_if_absent("access".into(), "refresh".into())
                .await
        );
        assert!(api.is_authenticated().await);
    }

    /// WIN-FIX-3: every control-plane request has a hard cap, because the
    /// refresh (and the deletion's refresh) runs under `refresh_lock`, which
    /// every other request's refresh waits for. One builder makes every
    /// client, the deletion's around-the-tunnel one included, and it sets
    /// both the total timeout and the connect timeout.
    #[test]
    fn every_control_plane_request_is_capped() {
        const SOURCE: &str = include_str!("client.rs");
        let builder = &SOURCE[SOURCE
            .find("fn hardened_client_builder() -> reqwest::ClientBuilder {")
            .unwrap()..];
        let builder = &builder[..builder.find("\n}").unwrap()];
        assert!(
            builder.contains(".timeout(Duration::from_secs(30))"),
            "{builder}"
        );
        assert!(
            builder.contains(".connect_timeout(Duration::from_secs(8))"),
            "{builder}"
        );
        assert_eq!(
            // Split, or this line would be the second match.
            SOURCE.matches(concat!("Client::", "builder()")).count(),
            1,
            "a second builder"
        );
    }

    /// REVIEW-WIN2-003: both refresh-and-retry paths answer a failed refresh
    /// through the gate's classification (tested in `session_gate`), never a
    /// blanket `Unauthorized` — which the UI reads as "session expired" and
    /// signs the user out over.
    #[test]
    fn a_failed_refresh_is_classified_not_collapsed() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            // The fn's own closing brace: the only line in it indented 4.
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        for signature in ["async fn request_with_retry<", "async fn send_deletion<"] {
            let body = fn_body(signature);
            assert!(
                body.contains("session_gate::error_after_failed_refresh"),
                "{signature}"
            );
            assert!(!body.contains("|_| ApiError::Unauthorized"), "{signature}");
            assert!(
                !body.contains("Err(ApiError::Unauthorized);"),
                "{signature}"
            );
        }
    }

    /// MR-2551 (review P469-I1): a Sign Out clears both token slots under ONE
    /// held access lock, as `clear_tokens_if` does. Here the refresh slot is
    /// busy (a reader holds it), so `clear_tokens` parks on it with the
    /// access slot already cleared: the access lock must still be held then,
    /// or a refresh's adopt (access, then refresh) could take both locks in
    /// between, find the refresh token still there and write its access token
    /// back. On main the access lock was let go after the first slot.
    #[tokio::test]
    async fn a_sign_out_holds_the_access_lock_until_both_slots_are_clear() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let reading = api.refresh_token.read().await;
        let clearing = tokio::spawn({
            let api = api.clone();
            async move { api.clear_tokens().await }
        });
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(
            !clearing.is_finished(),
            "the refresh slot was not waited for"
        );
        assert!(
            api.access_token.try_read().is_err(),
            "the access lock was let go before the refresh slot was clear"
        );
        drop(reading);
        clearing.await.expect("the clear");
        assert!(!api.is_authenticated().await);
        assert_eq!(refresh_in_memory(&api).await, None);
        assert!(api.access_token.try_read().is_ok());
    }

    /// REVIEW-WIN2-021: the expired session's teardown clears ITS tokens, and
    /// leaves a session signed in while it ran.
    #[tokio::test]
    async fn an_expiry_clears_only_the_session_that_expired() {
        let api = BirdoApi::new();
        api.set_tokens("expired-access".into(), "expired-refresh".into())
            .await;
        let expired = api.access_token_value().await;

        // The user signs straight back in while the old session ends.
        api.set_tokens("new-access".into(), "new-refresh".into())
            .await;
        assert!(!api.clear_tokens_if(expired.as_deref()).await);
        assert_eq!(
            refresh_in_memory(&api).await.as_deref(),
            Some("new-refresh")
        );

        // Nobody signed in: the expired session's tokens go.
        let current = api.access_token_value().await;
        assert!(api.clear_tokens_if(current.as_deref()).await);
        assert!(!api.is_authenticated().await);
        assert_eq!(refresh_in_memory(&api).await, None);
    }
}

/// MR-1808: `Retry-After` is read off the response, and a request the server
/// asked to hold is not sent again until its wait is over.
#[cfg(test)]
mod retry_after_tests {
    use super::*;

    /// A response as reqwest hands it to `handle_response`.
    fn answer(status: u16, retry_after: Option<&str>) -> reqwest::Response {
        let mut response = tauri::http::Response::builder().status(status);
        if let Some(value) = retry_after {
            response = response.header("Retry-After", value);
        }
        reqwest::Response::from(
            response
                .body(r#"{"statusCode":0,"message":"Slow down"}"#.to_string())
                .unwrap(),
        )
    }

    async fn error_for(status: u16, retry_after: Option<&str>) -> ApiError {
        BirdoApi::new()
            .handle_response::<serde_json::Value>(answer(status, retry_after))
            .await
            .unwrap_err()
    }

    /// Through `handle_response` itself: seconds or an HTTP-date, clamped
    /// like every server-named wait; anything unreadable is no wait (the
    /// status still decides the error).
    #[tokio::test]
    async fn the_retry_after_header_is_read_off_the_response() {
        let in_90s = chrono::Utc::now() + chrono::TimeDelta::seconds(90);
        let http_date = in_90s.format("%a, %d %b %Y %H:%M:%S GMT").to_string();

        assert!(matches!(
            error_for(429, Some("30")).await,
            ApiError::RateLimited {
                retry_after_secs: Some(30)
            }
        ));
        assert!(matches!(
            error_for(429, Some(&http_date)).await,
            ApiError::RateLimited {
                retry_after_secs: Some(super::super::error::RETRY_AFTER_MAX_SECS)
            }
        ));
        for unreadable in [Some("soon"), Some(""), None] {
            assert!(
                matches!(
                    error_for(429, unreadable).await,
                    ApiError::RateLimited {
                        retry_after_secs: None
                    }
                ),
                "{unreadable:?}"
            );
        }
        assert!(matches!(
            error_for(503, Some("20")).await,
            ApiError::ServerBusy {
                status: 503,
                retry_after_secs: 20
            }
        ));
        assert!(matches!(
            error_for(500, Some("5")).await,
            ApiError::ServerBusy {
                status: 500,
                retry_after_secs: 5
            }
        ));
        // Without one, a 5xx maps exactly as before.
        assert!(matches!(
            error_for(503, None).await,
            ApiError::Rejected { status: 503, .. }
        ));
        // A 401 is the token's business whatever else it carries.
        assert!(matches!(
            error_for(401, Some("30")).await,
            ApiError::Unauthorized
        ));
    }

    /// The account deletion reports the server's wait like every other
    /// refusal, but is never held back locally: it is the user's own
    /// deliberate action (review of #289).
    #[test]
    fn a_refused_deletion_reports_its_wait_and_is_never_held() {
        assert!(matches!(
            BirdoApi::classify_gdpr_delete_response_after(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"statusCode":429,"message":"Slow down"}"#,
                Some(30),
            ),
            GdprDeleteOutcome::Refused(ApiError::RateLimited {
                retry_after_secs: Some(30)
            })
        ));
        const SOURCE: &str = include_str!("client.rs");
        let start = SOURCE.find("async fn send_gdpr_delete(").unwrap();
        let body = &SOURCE[start..];
        let body = &body[..body
            .find(
                "
    }",
            )
            .unwrap()];
        let read = body
            .find("let retry_after = retry_after_of(&response);")
            .expect("the header is read");
        let text = body.find("response.text()").expect("the body is read");
        assert!(read < text, "read before the body consumes the response");
        assert!(body.contains("classify_gdpr_delete_response_after(status, &text, retry_after)"));
        assert!(!body.contains("retry_gate"), "a deletion is never held");
    }

    /// Every client made from this one shares the holds: the re-dial's and
    /// the old-key probe's clients (`on_fresh_connections`) must not send
    /// what the main one was told to hold, and vice versa.
    #[test]
    fn every_client_made_from_one_shares_its_holds() {
        let api = BirdoApi::new();
        let fresh = api.on_fresh_connections(None).expect("built");
        let cloned = api.clone();
        assert!(Arc::ptr_eq(&api.retry_gate, &fresh.retry_gate));
        assert!(Arc::ptr_eq(&api.retry_gate, &cloned.retry_gate));
        let now = std::time::Instant::now();
        api.retry_gate.note(
            "POST /auth/refresh",
            &ApiError::RateLimited {
                retry_after_secs: Some(60),
            },
            now,
        );
        assert!(fresh.retry_gate.check("POST /auth/refresh", now).is_err());
    }

    /// MR-2012: signing out forgets the session's holds, whichever way the
    /// session ends (`clear_tokens`, `clear_tokens_if`).
    #[tokio::test]
    async fn signing_out_forgets_the_sessions_holds() {
        let api = BirdoApi::new();
        let now = std::time::Instant::now();
        let servers = super::super::retry_gate::hold_key(&reqwest::Method::GET, "/vpn/servers");
        let hold = || {
            api.retry_gate.note(
                &servers,
                &ApiError::RateLimited {
                    retry_after_secs: Some(60),
                },
                now,
            )
        };
        hold();
        api.clear_tokens().await;
        assert!(api.retry_gate.check(&servers, now).is_ok());

        api.set_tokens("a1".into(), "r1".into()).await;
        hold();
        assert!(!api.clear_tokens_if(Some("someone else")).await);
        assert!(
            api.retry_gate.check(&servers, now).is_err(),
            "not this session's end"
        );
        assert!(api.clear_tokens_if(Some("a1")).await);
        assert!(api.retry_gate.check(&servers, now).is_ok());
    }

    /// MR-1771: a 429 from `/auth/refresh` keeps the session, through what
    /// the refresh runs on its answer: `handle_response`, the hold
    /// `do_request` notes under the refresh's key, and the session gate's
    /// verdict (`report_rejection` ends a session only on what
    /// `refresh_rejected` accepts, and the rotated pair is adopted only on
    /// `Ok`). It is never `session_expired`, the caller is told
    /// `rate_limited`, and the next refresh is not sent until the wait is
    /// over: the server's `Retry-After`, or 60 s when it named none
    /// (MR-2500 / MR-1771; it was 30). Then it goes out.
    #[tokio::test]
    async fn a_refresh_429_keeps_the_session_and_holds_the_next_refresh() {
        use super::super::retry_gate::{hold_key, REFRESH_DEFAULT_HOLD_SECS};
        use super::super::session_gate::{self, RefreshOutcome};
        use crate::commands::ipc_error::{IpcError, IpcErrorCode};
        let refresh = hold_key(&reqwest::Method::POST, endpoints::auth::REFRESH);
        for (retry_after, wait) in [
            (Some("60"), 60),
            (Some("soon"), REFRESH_DEFAULT_HOLD_SECS),
            (None, REFRESH_DEFAULT_HOLD_SECS),
        ] {
            let api = BirdoApi::new();
            let t0 = std::time::Instant::now();
            let answered = api
                .handle_response::<RefreshResponse>(answer(429, retry_after))
                .await;
            api.retry_gate
                .note(&refresh, answered.as_ref().unwrap_err(), t0);
            assert_eq!(
                session_gate::refresh_outcome(&answered),
                RefreshOutcome::Transient,
                "{retry_after:?}"
            );
            let told = IpcError::from_api(&session_gate::error_after_failed_refresh(
                answered.unwrap_err(),
            ));
            assert_eq!(told.code, IpcErrorCode::RateLimited, "{retry_after:?}");

            // The next refresh, inside the wait: not sent, and still not a
            // verdict on the session.
            let held = api.retry_gate.check(&refresh, t0 + Duration::from_secs(1));
            assert!(
                matches!(
                    &held,
                    Err(ApiError::Held { status: 429, retry_after_secs }) if *retry_after_secs == wait - 1
                ),
                "{retry_after:?}: {held:?}"
            );
            assert_eq!(
                session_gate::refresh_outcome(&held),
                RefreshOutcome::Transient
            );
            let told =
                IpcError::from_api(&session_gate::error_after_failed_refresh(held.unwrap_err()));
            assert_eq!(told.code, IpcErrorCode::RateLimited);
            assert_eq!(told.retry_after_secs, Some(wait - 1));

            assert!(
                api.retry_gate
                    .check(&refresh, t0 + Duration::from_secs(wait))
                    .is_ok(),
                "{retry_after:?}: sent again once the wait is over"
            );
        }
    }

    /// MR-1771: birdo-web #912's refresh 429 names its wait in the body too
    /// (`details: {code: "rate_limited", retryAfter}`). The header wins; the
    /// body's wait is read when there is no header; with neither, 60 s.
    #[tokio::test]
    async fn a_refresh_429_names_its_wait_in_the_header_or_the_body() {
        let limited = |header: Option<&str>| {
            let mut response = tauri::http::Response::builder().status(429);
            if let Some(value) = header {
                response = response.header("Retry-After", value);
            }
            reqwest::Response::from(
                response
                    .body(
                        r#"{"statusCode":429,"message":"Too many token refresh attempts","error":"TOO_MANY_REQUESTS","details":{"code":"rate_limited","retryAfter":17}}"#
                            .to_string(),
                    )
                    .unwrap(),
            )
        };
        for (header, wait) in [(Some("42"), Some(42)), (None, Some(17))] {
            let Err(error) = BirdoApi::new()
                .handle_response::<RefreshResponse>(limited(header))
                .await
            else {
                panic!("a 429 is an error");
            };
            assert!(
                matches!(error, ApiError::RateLimited { retry_after_secs } if retry_after_secs == wait),
                "{header:?}"
            );
        }
    }

    /// A scripted `/auth/refresh`, sent the way `do_request` sends it: the
    /// gate is asked first (a held refresh is answered there, and nothing is
    /// sent), and told the answer. Each send that goes out records whether
    /// the session presented `r1`, never the token itself: nothing about a
    /// token, and no `ApiError`, is ever formatted in these tests (CodeQL
    /// reads an assert's message as a log).
    #[derive(Default)]
    struct ScriptedRefresh {
        sends: std::sync::Mutex<Vec<bool>>,
    }

    impl ScriptedRefresh {
        async fn send(
            &self,
            api: &BirdoApi,
            answer: Result<RefreshResponse, ApiError>,
        ) -> Result<RefreshResponse, ApiError> {
            let key = refresh_hold_key();
            api.retry_gate.check(&key, std::time::Instant::now())?;
            let same = api
                .refresh_token
                .read()
                .await
                .as_ref()
                .is_some_and(|t| t.as_str() == "r1");
            self.sends.lock().unwrap().push(same);
            if let Err(error) = &answer {
                api.retry_gate.note(&key, error, std::time::Instant::now());
            }
            answer
        }

        fn sent(&self) -> usize {
            self.sends.lock().unwrap().len()
        }

        fn all_the_same_token(&self) -> bool {
            self.sends.lock().unwrap().iter().all(|same| *same)
        }
    }

    fn renewed() -> Result<RefreshResponse, ApiError> {
        Ok(serde_json::from_str(r#"{"access_token":"a2","refresh_token":"r2"}"#).unwrap())
    }

    fn refused(status: u16, body: &str, header: Option<u64>) -> Result<RefreshResponse, ApiError> {
        Err(BirdoApi::classify_error_response_after(
            StatusCode::from_u16(status).unwrap(),
            body,
            header,
        ))
    }

    fn timed_out() -> Result<RefreshResponse, ApiError> {
        Err(ApiError::Network("operation timed out".into()))
    }

    /// A TLS pin failure, through the client's real mapping (MR-2537): the
    /// pin's refusal, in the error a request whose handshake it failed
    /// comes back with.
    fn pin_failed() -> Result<RefreshResponse, ApiError> {
        use crate::api::cert_pin::{failed_handshake, PinRejection};
        Err(failure_without_answer(&*failed_handshake(
            PinRejection::Mismatch.into_tls_error(),
        )))
    }

    /// An unreadable 2xx, through the client's real mapping: a 200 whose
    /// body is cut off.
    async fn unreadable_2xx() -> Result<RefreshResponse, ApiError> {
        BirdoApi::new()
            .handle_response::<RefreshResponse>(reqwest::Response::from(
                tauri::http::Response::builder()
                    .status(200)
                    .body(r#"{"access_token":"#.to_string())
                    .unwrap(),
            ))
            .await
    }

    /// The three answers the one timing table holds and tells as they are
    /// (lead 2026-11-19 21:39Z), by label. ApiError is not `Clone`.
    async fn held_as_it_is(case: &str) -> Result<RefreshResponse, ApiError> {
        match case {
            "426" => refused(426, "", None),
            "pin" => pin_failed(),
            _ => unreadable_2xx().await,
        }
    }

    const LIMITED_17: &str = r#"{"statusCode":429,"message":"Too many token refresh attempts","error":"TOO_MANY_REQUESTS","details":{"code":"rate_limited","retryAfter":17}}"#;
    const BLOCKED: &str = r#"{"statusCode":403,"message":"Your IP address has been blocked"}"#;

    /// Whether the session still holds the pair it started with.
    async fn tokens_untouched(api: &BirdoApi) -> bool {
        api.access_token_value().await.as_deref() == Some("a1")
            && api
                .refresh_token
                .read()
                .await
                .as_ref()
                .is_some_and(|t| t.as_str() == "r1")
    }

    /// The lead's decision 1 (2026-11-19, as Mobile #653): a refresh that
    /// fails is NOT waited out inside the call. It is sent once, the hold is
    /// recorded, and the call fails at once with a transient error that
    /// keeps the session: a 429 as the rate limit with its wait (the header,
    /// else the body, else 60 s), a 403 or a 5xx as a busy 503 with the
    /// backoff's wait (the server's own wait when it named a longer one), a
    /// timeout as the network failure. The clock is paused, so a sleep
    /// anywhere in the call would move it: it never moves. Until the hold is
    /// over the next request sends nothing; after it, the next request
    /// presents the SAME token and renews. At 75b1eaa8 a 429 was waited out
    /// in the call (up to 60 s) and a 5xx backed off in it (seconds).
    #[tokio::test(start_paused = true)]
    async fn a_failed_refresh_holds_without_waiting_and_the_next_request_retries() {
        use crate::api::session_gate;
        use crate::commands::ipc_error::{IpcError, IpcErrorCode};
        // The answer, the status the hold answers (none: no answer at all),
        // the code and wait the caller is told, and how long the hold runs.
        let cases = vec![
            (
                "429, header",
                refused(429, "", Some(42)),
                Some(429),
                IpcErrorCode::RateLimited,
                Some(42),
                42,
            ),
            (
                "429, body",
                refused(429, LIMITED_17, None),
                Some(429),
                IpcErrorCode::RateLimited,
                Some(17),
                17,
            ),
            (
                "429, no wait",
                refused(429, "", None),
                Some(429),
                IpcErrorCode::RateLimited,
                Some(60),
                60,
            ),
            (
                "403",
                refused(403, "", None),
                Some(503),
                IpcErrorCode::ServerError,
                Some(1),
                1,
            ),
            (
                "403, blocked",
                refused(403, BLOCKED, None),
                Some(503),
                IpcErrorCode::ServerError,
                Some(1),
                1,
            ),
            (
                "503",
                refused(503, "", None),
                Some(503),
                IpcErrorCode::ServerError,
                Some(1),
                1,
            ),
            (
                "503, busy",
                refused(503, "", Some(10)),
                Some(503),
                IpcErrorCode::ServerError,
                Some(10),
                10,
            ),
            (
                "timeout",
                timed_out(),
                None,
                IpcErrorCode::NetworkOffline,
                None,
                1,
            ),
        ];
        for (case, answer, held_as, code, wait, hold) in cases {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = ScriptedRefresh::default();
            let started = tokio::time::Instant::now();

            let Err(failed) = api.fly_refresh(server.send(&api, answer)).await else {
                panic!("{case}");
            };
            assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
            assert_eq!(server.sent(), 1, "{case}");
            match held_as {
                Some(status) => assert!(
                    matches!(failed, ApiError::Held { status: s, .. } if s == status),
                    "{case}: not told the hold"
                ),
                None => assert!(matches!(failed, ApiError::Network(_)), "{case}"),
            }
            let told = IpcError::from_api(&session_gate::error_after_failed_refresh(failed));
            assert_eq!(told.code, code, "{case}");
            assert_eq!(told.retry_after_secs, wait, "{case}");
            assert!(tokens_untouched(&api).await, "{case}: the session changed");

            // The next request inside the hold sends nothing, at once.
            let held = api.fly_refresh(server.send(&api, renewed())).await;
            assert!(matches!(held, Err(ApiError::Held { .. })), "{case}");
            assert_eq!(server.sent(), 1, "{case}: sent inside the hold");
            assert!(!api.refresh_retry_due(), "{case}: due inside the hold");

            // Once it is over, the next request sends the SAME token.
            api.retry_gate.elapse(Duration::from_secs(hold));
            assert!(api.refresh_retry_due(), "{case}: not owed");
            let again = api.fly_refresh(server.send(&api, renewed())).await;
            assert!(again.is_ok(), "{case}: not renewed");
            assert_eq!(server.sent(), 2, "{case}");
            assert!(server.all_the_same_token(), "{case}: another token went");
            assert!(!api.refresh_retry_due(), "{case}: owed after renewing");
            assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
        }
    }

    /// MR-2500 / MR-1771, single flight. A caller whose request met a 401
    /// while a refresh was out waits for it on the refresh lock, and sends
    /// nothing meanwhile. After a flight that failed (a 503), it shares that
    /// answer: the refresh is held, so its own refresh is answered at once
    /// and the token is not sent again. The tokens are untouched throughout
    /// (no token lost), and once the hold is over the SAME token renews the
    /// session. On main a 503 held nothing, and every waiting caller sent the
    /// same token again in turn.
    #[tokio::test]
    async fn concurrent_refreshes_share_one_flight() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let (answer, answered) = tokio::sync::oneshot::channel::<()>();

        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let first = {
            let (api, server) = (api.clone(), Arc::clone(&server));
            let send = {
                let api = api.clone();
                async move {
                    let _ = answered.await;
                    server.send(&api, refused(503, "", None)).await
                }
            };
            tokio::spawn(async move {
                let result = api.fly_refresh(send).await;
                drop(lock);
                matches!(result, Err(ApiError::Held { status: 503, .. }))
            })
        };
        let waiter = {
            let api = api.clone();
            tokio::spawn(async move { Arc::clone(&api.refresh_lock).lock_owned().await })
        };
        tokio::task::yield_now().await;
        assert_eq!(server.sent(), 0, "sent before the flight's answer");
        assert!(
            !waiter.is_finished(),
            "a second refresh ran beside the flight"
        );

        let _ = answer.send(());
        assert!(first.await.unwrap(), "the flight was not told its hold");
        assert_eq!(server.sent(), 1, "one flight, one send");

        // The waiter's turn: its refresh shares the flight's answer.
        let lock = waiter.await.unwrap();
        let second = api.fly_refresh(server.send(&api, renewed())).await;
        drop(lock);
        assert!(
            matches!(second, Err(ApiError::Held { status: 503, .. })),
            "the waiter was not answered with the hold"
        );
        assert_eq!(server.sent(), 1, "the waiter sent the token again");
        assert!(tokens_untouched(&api).await, "a token was lost");

        // Once the hold is over, the SAME token renews.
        api.retry_gate.elapse(Duration::from_secs(1));
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let renewed_now = api.fly_refresh(server.send(&api, renewed())).await.is_ok();
        drop(lock);
        assert!(renewed_now, "not renewed after the hold");
        assert_eq!(server.sent(), 2);
        assert!(server.all_the_same_token(), "another token went");
    }

    /// The lead's decision 1 (2026-11-19, as Mobile #653): a held refresh is
    /// also retried when the window comes to the foreground, once its hold
    /// is over, through the same single flight and with the SAME token.
    /// Focus sends nothing when nothing is owed, while the hold runs, or
    /// beside a refresh in flight; after a renewal, a 401 or a sign-out
    /// nothing is owed. The wiring (focus, then `retry_held_refresh`, then
    /// the detached refresh a 401 runs) is pinned in
    /// `the_held_refresh_is_retried_on_focus_and_by_nothing_else`.
    #[tokio::test]
    async fn a_held_refresh_is_retried_on_focus_once_its_hold_is_over() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = ScriptedRefresh::default();
        assert!(api.lock_for_held_refresh().is_none(), "nothing is owed");

        let failed = api
            .fly_refresh(server.send(&api, refused(429, "", Some(30))))
            .await;
        assert!(matches!(
            failed,
            Err(ApiError::Held {
                status: 429,
                retry_after_secs: 30
            })
        ));
        assert!(api.lock_for_held_refresh().is_none(), "inside the hold");

        api.retry_gate.elapse(Duration::from_secs(30));
        let in_flight = Arc::clone(&api.refresh_lock).lock_owned().await;
        assert!(
            api.lock_for_held_refresh().is_none(),
            "beside a refresh in flight"
        );
        drop(in_flight);

        let lock = api.lock_for_held_refresh().expect("due after the hold");
        let retried = api.fly_refresh(server.send(&api, renewed())).await;
        drop(lock);
        assert!(retried.is_ok(), "not renewed on focus");
        assert_eq!(server.sent(), 2);
        assert!(server.all_the_same_token(), "another token went");
        assert!(api.lock_for_held_refresh().is_none(), "owed after renewing");

        // A 401 on the retry: the session is over, and nothing is owed.
        let _ = api.fly_refresh(server.send(&api, timed_out())).await;
        api.retry_gate.elapse(Duration::from_secs(1));
        let lock = api.lock_for_held_refresh().expect("due after the hold");
        let ended = api
            .fly_refresh(server.send(&api, refused(401, "", None)))
            .await;
        drop(lock);
        assert!(matches!(ended, Err(ApiError::Unauthorized)));
        assert!(api.lock_for_held_refresh().is_none(), "owed after a 401");

        // A sign-out: nothing is owed.
        let _ = api
            .fly_refresh(server.send(&api, refused(503, "", None)))
            .await;
        api.retry_gate.elapse(Duration::from_secs(1));
        assert!(api.refresh_retry_due());
        api.clear_tokens().await;
        assert!(api.lock_for_held_refresh().is_none(), "owed after sign-out");
    }

    /// The one timing table (lead 2026-11-19 21:39Z: Desktop's numbers,
    /// Mobile #653's hold): the version floor (426), a TLS pin failure and an
    /// unreadable 2xx are HELD like a 5xx. The flight sends once and never
    /// waits (the clock is paused); the session and its tokens are kept, and
    /// nothing reads as a sign-out; the call that met it is told it as it is
    /// (`upgrade_required`, `cert_pin_failed`, `server_error`); the next
    /// request inside the hold sends nothing and is told the hold (a busy
    /// 503); once it is over, the next request, or the window's focus
    /// (`lock_for_held_refresh`, as `retry_held_refresh` takes it), sends the
    /// SAME token through the same single flight, and nothing is owed after.
    /// At 6e3ac07b none of the three held: the next 401 sent the same token
    /// straight back.
    #[tokio::test(start_paused = true)]
    async fn a_426_a_pin_failure_and_an_unreadable_2xx_are_held_like_a_5xx() {
        use crate::api::refresh_policy::told_as_it_is;
        use crate::api::session_gate;
        use crate::commands::ipc_error::{IpcError, IpcErrorCode};
        for (case, code) in [
            ("426", IpcErrorCode::UpgradeRequired),
            ("pin", IpcErrorCode::CertPinFailed),
            ("unreadable 2xx", IpcErrorCode::ServerError),
        ] {
            for on_focus in [false, true] {
                let api = BirdoApi::new();
                api.set_tokens("a1".into(), "r1".into()).await;
                let server = ScriptedRefresh::default();
                let started = tokio::time::Instant::now();

                let answer = held_as_it_is(case).await;
                let Err(met) = api.fly_refresh(server.send(&api, answer)).await else {
                    panic!("{case}");
                };
                assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
                assert_eq!(server.sent(), 1, "{case}");
                assert!(told_as_it_is(&met), "{case}: told the hold");
                assert!(!session_gate::refresh_rejected(&met), "{case}: signed out");
                let told = IpcError::from_api(&session_gate::error_after_failed_refresh(met));
                assert_eq!(told.code, code, "{case}");
                assert!(tokens_untouched(&api).await, "{case}: the session changed");

                // The next request inside the hold sends nothing, at once.
                let Err(held) = api.fly_refresh(server.send(&api, renewed())).await else {
                    panic!("{case}: renewed inside the hold");
                };
                assert!(
                    matches!(held, ApiError::Held { status: 503, .. }),
                    "{case}: not the hold"
                );
                let told = IpcError::from_api(&session_gate::error_after_failed_refresh(held));
                assert_eq!(told.code, IpcErrorCode::ServerError, "{case}");
                assert!(told.retryable, "{case}");
                assert_eq!(server.sent(), 1, "{case}: sent inside the hold");
                assert!(!api.refresh_retry_due(), "{case}: due inside the hold");
                assert!(api.lock_for_held_refresh().is_none(), "{case}");
                assert!(tokens_untouched(&api).await, "{case}: the session changed");

                // Once it is over (the first step is at most 1 s), the SAME
                // token goes: with the next request, or on focus.
                api.retry_gate.elapse(Duration::from_secs(1));
                assert!(api.refresh_retry_due(), "{case}: not owed");
                let focus = if on_focus {
                    let Some(lock) = api.lock_for_held_refresh() else {
                        panic!("{case}: focus sent nothing after the hold");
                    };
                    Some(lock)
                } else {
                    None
                };
                let again = api.fly_refresh(server.send(&api, renewed())).await;
                drop(focus);
                assert!(again.is_ok(), "{case}: not renewed");
                assert_eq!(server.sent(), 2, "{case}");
                assert!(server.all_the_same_token(), "{case}: another token went");
                assert!(!api.refresh_retry_due(), "{case}: owed after renewing");
                assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
            }
        }
    }

    /// L1 of the Mobile #653 review: a fresh sign-in is never held by the
    /// last session's refresh. A hold a few backoff steps in, with a retry
    /// owed after it; then a sign-in (`begin_session`, the pair every sign-in
    /// installs), straight away or after a sign-out: nothing is owed, focus
    /// sends nothing, the first refresh goes out at once, and the next
    /// failure holds for the first step only. At 6e3ac07b a sign-in without
    /// a sign-out kept all three.
    #[tokio::test]
    async fn a_fresh_sign_in_is_never_held_by_the_last_sessions_refresh() {
        for signed_out_first in [false, true] {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = ScriptedRefresh::default();
            for _ in 0..3 {
                api.retry_gate.elapse(Duration::from_secs(60));
                let _ = api
                    .fly_refresh(server.send(&api, refused(503, "", None)))
                    .await;
            }
            assert_eq!(server.sent(), 3);
            let held = api.fly_refresh(server.send(&api, renewed())).await;
            assert!(matches!(held, Err(ApiError::Held { status: 503, .. })));
            assert_eq!(server.sent(), 3, "sent inside the hold");

            if signed_out_first {
                api.clear_tokens().await;
            }
            api.begin_session("b1".into(), "s1".into()).await;
            assert!(
                !api.refresh_retry_due(),
                "a retry owed from the last session"
            );
            assert!(api.lock_for_held_refresh().is_none(), "focus would send");
            let first = api.fly_refresh(server.send(&api, renewed())).await;
            assert!(first.is_ok(), "the first refresh was held");
            assert_eq!(server.sent(), 4);

            let _ = api
                .fly_refresh(server.send(&api, refused(503, "", None)))
                .await;
            assert!(
                matches!(
                    api.retry_gate
                        .check(&refresh_hold_key(), std::time::Instant::now()),
                    Err(ApiError::Held {
                        status: 503,
                        retry_after_secs: 1
                    })
                ),
                "the backoff did not start over"
            );
        }
    }

    /// L1, the race: the last session's refresh is still in flight at the
    /// sign-in (it runs detached and can outlive a Sign Out). The sign-in
    /// waits for it on the refresh lock, so the hold its failure records
    /// lands BEFORE the clean slate, never on the new session.
    #[tokio::test]
    async fn a_sign_in_waits_out_the_last_sessions_refresh() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = ScriptedRefresh::default();
        let flight = Arc::clone(&api.refresh_lock).lock_owned().await;
        api.clear_tokens().await;
        let signing_in = {
            let api = api.clone();
            tokio::spawn(async move { api.begin_session("b1".into(), "s1".into()).await })
        };
        tokio::task::yield_now().await;
        assert!(
            !signing_in.is_finished(),
            "signed in beside a refresh in flight"
        );
        // The flight's answer, recorded while it holds the lock.
        let _ = api
            .fly_refresh(server.send(&api, refused(503, "", None)))
            .await;
        drop(flight);
        signing_in.await.unwrap();
        assert!(!api.refresh_retry_due(), "the old flight's retry is owed");
        let first = api.fly_refresh(server.send(&api, renewed())).await;
        assert!(first.is_ok(), "the new session's first refresh was held");
        assert_eq!(server.sent(), 2);
    }

    /// The wiring of L1: every sign-in installs its pair through
    /// `begin_session`, which starts the refresh over under the refresh
    /// lock; past it, only the restore sets tokens (and starts the refresh
    /// over too).
    #[test]
    fn every_sign_in_starts_the_refresh_over() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        for signature in [
            "pub async fn login(",
            "pub async fn native_exchange(",
            "pub async fn verify_2fa(",
            "pub async fn login_anonymous(",
            "pub async fn register_anonymous(",
        ] {
            let body = fn_body(signature);
            assert!(body.contains(".begin_session"), "{signature}");
            assert!(!body.contains("self.set_tokens("), "{signature}");
        }
        assert!(fn_body("async fn begin_session(").contains("self.begin_session_if("));
        let begin = fn_body("async fn begin_session_if(");
        assert!(begin.contains("self.refresh_lock.lock().await"));
        assert!(begin.contains("self.retry_gate.session_started();"));
        assert!(fn_body("pub async fn restore_tokens_if_absent(")
            .contains("self.retry_gate.session_started();"));
        // A number change carries the session on with a fresh pair.
        let rotated = fn_body("async fn adopt_rotated_number(");
        assert!(rotated.contains("self.refresh_lock.lock().await"));
        assert!(rotated.contains("self.retry_gate.session_started();"));
        let code = &SOURCE[..SOURCE.find("mod empty_body_tests").unwrap()];
        assert_eq!(
            code.matches("self.set_tokens(").count(),
            1,
            "a pair installed past the restore"
        );
        assert_eq!(
            code.matches("self.put_tokens(").count(),
            2,
            "a pair installed past begin_session_if and set_tokens"
        );
        // A sign-in counts itself, and nothing else does, under the token's lock.
        assert!(begin.contains("self.put_tokens(access, refresh, true).await;"));
        assert!(fn_body("pub async fn set_tokens(").contains("(access, refresh, false).await;"));
        let put = fn_body("async fn put_tokens(");
        let locked = put.find("self.access_token.write().await").expect("lock");
        let counted = put.find("if sign_in {").expect("counted");
        assert!(locked < counted && counted < put.find("*access_slot =").expect("the token"));
        assert_eq!(code.matches("self.sign_ins.fetch_add(").count(), 1);
    }

    /// The one timing table (lead 2026-11-19 21:39Z): the refresh's answer
    /// reads `Retry-After` as delta-seconds only. An HTTP-date there names no
    /// wait (the body's `details.retryAfter`, else 60 s, as on Mobile #653),
    /// a `0` is 1 s, and a wait is clamped to 60 s. Every other route still
    /// reads the date (MR-1808).
    #[tokio::test]
    async fn the_refresh_reads_retry_after_by_the_one_table() {
        use reqwest::ResponseBuilderExt;
        let in_30s = (chrono::Utc::now() + chrono::TimeDelta::seconds(30))
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let limited = |path: &str, header: &str, body: &str| {
            reqwest::Response::from(
                tauri::http::Response::builder()
                    .status(429)
                    .url(reqwest::Url::parse(&format!("{API_BASE_URL}{path}")).unwrap())
                    .header("Retry-After", header)
                    .body(body.to_string())
                    .unwrap(),
            )
        };
        for (header, body, wait) in [
            (in_30s.as_str(), "", None),
            (in_30s.as_str(), LIMITED_17, Some(17)),
            ("0", "", Some(1)),
            ("42", LIMITED_17, Some(42)),
            ("900", "", Some(60)),
            ("-5", LIMITED_17, Some(17)),
            ("soon", "", None),
        ] {
            let Err(error) = BirdoApi::new()
                .handle_response::<RefreshResponse>(limited(endpoints::auth::REFRESH, header, body))
                .await
            else {
                panic!("{header}: a 429 is an error");
            };
            assert!(
                matches!(error, ApiError::RateLimited { retry_after_secs } if retry_after_secs == wait),
                "{header}"
            );
        }
        let Err(error) = BirdoApi::new()
            .handle_response::<serde_json::Value>(limited("/vpn/servers", &in_30s, ""))
            .await
        else {
            panic!("a 429 is an error");
        };
        assert!(
            matches!(
                error,
                ApiError::RateLimited {
                    retry_after_secs: Some(29..=30)
                }
            ),
            "another route lost the date"
        );
    }

    /// The wiring of decision 1: the window's focus asks `refresh_retry_due`
    /// and runs `retry_held_refresh`, which takes the refresh lock and runs
    /// the detached refresh a 401 runs. Nothing else calls it: no timer.
    #[test]
    fn the_held_refresh_is_retried_on_focus_and_by_nothing_else() {
        const SOURCE: &str = include_str!("client.rs");
        let main = include_str!("../main.rs").replace('\r', "");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        let retry = fn_body("pub async fn retry_held_refresh(");
        assert!(retry.contains("self.lock_for_held_refresh()?"));
        assert!(retry.contains("self.refresh_detached(lock)"));
        assert!(fn_body("fn lock_for_held_refresh(").contains("try_lock_owned()"));

        let focus = main.find("WindowEvent::Focused(true)").expect("focus arm");
        let arm = &main[focus..];
        let end = arm.find("\n        })").expect("end of the window events");
        let arm = &arm[..end];
        assert!(arm.contains(".refresh_retry_due()"), "focus asks first");
        assert!(arm.contains(".retry_held_refresh()"), "focus retries");
        assert_eq!(main.matches(".retry_held_refresh()").count(), 1);
        let code = &SOURCE[..SOURCE.find("mod empty_body_tests").unwrap()];
        assert_eq!(code.matches(".retry_held_refresh()").count(), 0);
        for file in [
            include_str!("../vpn/auto_reconnect.rs"),
            include_str!("../commands/session.rs"),
            include_str!("../commands/auth.rs"),
        ] {
            assert!(!file.contains("retry_held_refresh"), "called on a timer");
        }
    }

    /// The lead's decision 2 (2026-11-19, as Mobile #653): a refresh that
    /// failed, however it failed, never gives Auto-Connect or server
    /// selection a reason to change server. On this client nothing picks a
    /// server by an error code: Auto-Connect goes by the server list
    /// (`planUnattendedConnect`), auto-reconnect re-dials the session's own
    /// server and stops only on a hard refusal or an ending the server
    /// decided (`reconnect_policy`), and the codes whose UI action opens the
    /// server list are `server_unavailable` and `server_unreachable`
    /// (`src/lib/errors.ts`). Through the real flight (the gate's hold
    /// included) and what the request then answers its caller, a 403, a 429,
    /// a 5xx, a timeout, a 426, a pin failure, an unreadable 2xx, and the
    /// refresh held after each, read as none of those, as no plan refusal,
    /// and as no transport fallback; none sends the token twice. The one
    /// hard stop is the version floor where it was met (`upgrade_required`:
    /// it asks for the update and stops auto-reconnect; it moves nobody). At
    /// 75b1eaa8 a refresh 503 read as `server_unavailable` ("Try another
    /// location").
    #[tokio::test]
    async fn a_refresh_failure_never_points_at_another_server() {
        use crate::api::session_gate;
        use crate::commands::ipc_error::{IpcError, IpcErrorCode};
        let cases: Vec<(&str, Result<RefreshResponse, ApiError>)> = vec![
            ("426", held_as_it_is("426").await),
            ("pin", held_as_it_is("pin").await),
            ("unreadable 2xx", held_as_it_is("unreadable 2xx").await),
            ("403", refused(403, "", None)),
            ("403, blocked", refused(403, BLOCKED, None)),
            ("429", refused(429, "", None)),
            ("429, header", refused(429, "", Some(42))),
            ("429, body", refused(429, LIMITED_17, None)),
            ("500", refused(500, "", None)),
            ("502", refused(502, "", None)),
            ("503", refused(503, "", None)),
            (
                "503, sentence",
                refused(503, r#"{"message":"Service unavailable"}"#, None),
            ),
            ("503, busy", refused(503, "", Some(10))),
            ("504", refused(504, "", None)),
            ("timeout", timed_out()),
            (
                "no answer",
                Err(ApiError::Network("connection refused".into())),
            ),
        ];
        for (case, answer) in cases {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = ScriptedRefresh::default();
            let met = api.fly_refresh(server.send(&api, answer)).await;
            let held = api.fly_refresh(server.send(&api, renewed())).await;
            assert_eq!(server.sent(), 1, "{case}");
            for (when, result) in [("met", met), ("held", held)] {
                let Err(error) = result else {
                    panic!("{case}");
                };
                let told = IpcError::from_api(&session_gate::error_after_failed_refresh(error));
                assert!(
                    !matches!(
                        told.code,
                        IpcErrorCode::ServerUnavailable
                            | IpcErrorCode::ServerUnreachable
                            | IpcErrorCode::SubscriptionRequired
                            | IpcErrorCode::SessionExpired
                    ),
                    "{case}, {when}"
                );
                // The version floor, where it was met, is the one hard stop.
                let floor = case == "426" && when == "met";
                assert_eq!(
                    told.code == IpcErrorCode::UpgradeRequired,
                    floor,
                    "{case}, {when}"
                );
                assert_eq!(told.code.is_hard_refusal(), floor, "{case}, {when}");
                assert!(
                    !crate::vpn::reconnect_policy::server_ended(told.code),
                    "{case}, {when}"
                );
                assert_eq!(told.retryable, !floor, "{case}, {when}");
                assert!(
                    crate::commands::vpn::transport_fallback_reason(&told).is_none(),
                    "{case}, {when}"
                );
            }
            assert!(tokens_untouched(&api).await, "{case}: the session changed");
        }
    }

    /// The wiring: every control-plane request (the refresh a 401 runs
    /// included — it goes through `do_request` too) asks the gate before it
    /// is sent and tells it what came back.
    #[test]
    fn every_control_plane_request_honours_the_holds() {
        const SOURCE: &str = include_str!("client.rs");
        let start = SOURCE.find("async fn do_request<").unwrap();
        let body = &SOURCE[start..];
        let body = &body[..body.find("\n    }").unwrap()];
        let check = body
            .find("self.retry_gate.check(&held, std::time::Instant::now())?;")
            .expect("the check");
        let send = body.find(".send()").expect("the send");
        let note = body
            .find(".note(&held, error, std::time::Instant::now())")
            .expect("the note");
        assert!(check < send && send < note);
        // MR-197 / MR-1754: every control-plane request says which contract it speaks.
        assert!(
            body.contains("request.header(CONTRACT_HEADER, CONTRACT_VERSION)"),
            "do_request must send X-Birdo-Contract"
        );
        assert_eq!(CONTRACT_HEADER, "X-Birdo-Contract");
        // MR-2500 / MR-1771: every refresh flies under the policy, and the
        // one send of a flight is a `do_request`; it is the one
        // `refresh_token_internal` runs.
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        assert!(fn_body("async fn refresh_token_internal(")
            .contains("self.refresh_flight(presented.as_str())"));
        assert!(fn_body("async fn refresh_flight(").contains(".do_request::<RefreshResponse>("));
        // One send, and no wait in the call (lead decision 2026-11-19).
        let fly = fn_body("async fn fly_refresh<");
        assert!(fly.contains("send.await"));
        assert!(fly.contains("refresh_policy::told("));
        for signature in [
            "async fn fly_refresh<",
            "async fn refresh_flight(",
            "async fn refresh_token_internal(",
            "async fn refresh_and_adopt<",
        ] {
            assert!(!fn_body(signature).contains("sleep"), "{signature}");
        }
        assert!(!include_str!("refresh_policy.rs").contains("sleep("));
    }

    /// What a refresh handed the OS keystore (`adopt_refreshed`'s
    /// `persist`), and whether the refresh lock was held when it did. Fixture
    /// pairs only, compared and never formatted (CodeQL reads an assert's
    /// message as a log).
    ///
    /// MR-2613 (D-6): also the tokens of renewals no session took, as the
    /// refresh handed them back to be revoked (`refresh_and_adopt`'s
    /// `orphaned`).
    #[derive(Default)]
    struct Keystore {
        writes: std::sync::Mutex<Vec<(String, Option<String>, bool)>>,
        orphans: std::sync::Mutex<Vec<String>>,
    }

    impl Keystore {
        /// Written exactly once, with this pair, while the lock was held.
        fn holds(&self, access: &str, rotated: Option<&str>) -> bool {
            let writes = self.writes.lock().unwrap();
            matches!(
                writes.as_slice(),
                [(a, r, true)] if a == access && r.as_deref() == rotated
            )
        }

        fn untouched(&self) -> bool {
            self.writes.lock().unwrap().is_empty()
        }

        /// Exactly one renewal was handed back to be revoked: this token's.
        fn handed_back(&self, token: &str) -> bool {
            matches!(self.orphans.lock().unwrap().as_slice(), [t] if t == token)
        }

        fn nothing_handed_back(&self) -> bool {
            self.orphans.lock().unwrap().is_empty()
        }
    }

    /// The `orphaned` a refresh is given, recording into `keystore`.
    fn orphan_taker(keystore: &Arc<Keystore>) -> impl FnOnce(Zeroizing<String>) + Send + 'static {
        let keystore = Arc::clone(keystore);
        move |landed: Zeroizing<String>| {
            keystore.orphans.lock().unwrap().push(landed.to_string());
        }
    }

    /// The `persist` a refresh run under `lock` is given, recording into
    /// `keystore`.
    fn keystore_writer(
        keystore: &Arc<Keystore>,
        lock: &Arc<tokio::sync::Mutex<()>>,
    ) -> impl FnOnce(&str, Option<&str>) + Send + 'static {
        let (keystore, lock) = (Arc::clone(keystore), Arc::clone(lock));
        move |access: &str, rotated: Option<&str>| {
            let under_the_lock = lock.try_lock().is_err();
            keystore.writes.lock().unwrap().push((
                access.to_owned(),
                rotated.map(str::to_owned),
                under_the_lock,
            ));
        }
    }

    /// A refresh as a 401 runs it (`refresh_detached`, then
    /// `refresh_token_internal`): the refresh lock taken, then the refresh
    /// run to its end on a task of its own that holds it. Only the wire and
    /// the keystore are scripted: the token goes out at once (recorded by
    /// `server`), its answer comes back when `answered` fires, and the
    /// keystore write is recorded in `keystore`.
    fn startup_refresh(
        api: &BirdoApi,
        server: &Arc<ScriptedRefresh>,
        keystore: &Arc<Keystore>,
        answer: Result<RefreshResponse, ApiError>,
        answered: tokio::sync::oneshot::Receiver<()>,
    ) -> impl std::future::Future<Output = Result<(), ApiError>> + Send + 'static {
        let (api, server) = (api.clone(), Arc::clone(server));
        let persist = keystore_writer(keystore, &api.refresh_lock);
        let orphaned = orphan_taker(keystore);
        async move {
            let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
            let refreshing = api.clone();
            super::run_holding(lock, async move {
                let (api, scripted) = (&refreshing, &server);
                api.refresh_and_adopt(
                    move |_presented| async move {
                        api.fly_refresh(async move {
                            let sent = scripted.send(api, answer).await;
                            let _ = answered.await;
                            sent
                        })
                        .await
                    },
                    persist,
                    orphaned,
                )
                .await
            })
            .await
        }
    }

    /// An answer that is already back.
    fn answered_now() -> tokio::sync::oneshot::Receiver<()> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let _ = answer.send(());
        answered
    }

    /// The pair the session holds in memory is exactly this one.
    async fn holds_in_memory(api: &BirdoApi, access: &str, refresh: &str) -> bool {
        api.access_token_value().await.as_deref() == Some(access)
            && api
                .refresh_token
                .read()
                .await
                .as_ref()
                .is_some_and(|t| t.as_str() == refresh)
    }

    /// MR-2583 (review D472-L1): a renewal says the account exists, so it
    /// ends the inference an unreadable deletion 2xx left (MR-2483, MR-2517).
    /// The session's 401 hours later (a password change on the website,
    /// "sign out everywhere") then ends it as expired, not as an account
    /// deleted (the device id rotated, the PQ state purged, Login saying
    /// "deleted"). On main no renewal cleared it, and that 401 said
    /// "deleted".
    #[tokio::test]
    async fn a_renewal_after_a_lost_deletion_says_the_account_is_there() {
        use crate::api::session_gate::reported;
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let lost = BirdoApi::classify_gdpr_delete_response(StatusCode::OK, "");
        assert!(api.conclude_gdpr_delete(false, lost).await.is_err());
        assert!(api.deletion_unconfirmed());

        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let renewal = startup_refresh(&api, &server, &keystore, renewed(), answered_now()).await;
        assert!(renewal.is_ok(), "the renewal failed");
        assert!(holds_in_memory(&api, "a2", "r2").await);
        assert!(
            !api.deletion_unconfirmed(),
            "the renewal left the inference live"
        );

        let refused = startup_refresh(
            &api,
            &server,
            &keystore,
            refresh_refused(401, API_401),
            answered_now(),
        )
        .await;
        assert!(refused.is_err(), "the refusal was not told");
        let reports = reported::take();
        assert_eq!(reports.len(), 1, "one rejection, one report");
        assert!(reports[0].expired.as_deref() == Some("a2"));
        assert!(
            !reports[0].account_deleted,
            "an account the renewal proved ended as deleted"
        );
    }

    /// MR-2583: only an unreadable 2xx from BEFORE the flight is forgotten. A
    /// first one that comes in while the flight is out may be the erasure,
    /// done after the server answered the refresh: it outlives the renewal,
    /// and the next 401 still says the account went (MR-2517).
    #[tokio::test]
    async fn a_lost_deletion_during_a_renewal_outlives_it() {
        use crate::api::session_gate::reported;
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let (answer, answered) = tokio::sync::oneshot::channel();
        let refresh = tokio::spawn(startup_refresh(
            &api,
            &server,
            &keystore,
            renewed(),
            answered,
        ));
        for _ in 0..1000 {
            if server.sent() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(server.sent(), 1, "the token never went");

        let lost = BirdoApi::classify_gdpr_delete_response(StatusCode::OK, "");
        assert!(api.conclude_gdpr_delete(false, lost).await.is_err());
        let _ = answer.send(());
        assert!(
            matches!(refresh.await, Ok(Ok(()))),
            "the renewal was not adopted"
        );
        assert!(holds_in_memory(&api, "a2", "r2").await);
        assert!(
            api.deletion_unconfirmed(),
            "a renewal that may predate the erasure forgot it"
        );

        let refused = startup_refresh(
            &api,
            &server,
            &keystore,
            refresh_refused(401, API_401),
            answered_now(),
        )
        .await;
        assert!(refused.is_err(), "the refusal was not told");
        let reports = reported::take();
        assert_eq!(reports.len(), 1, "one rejection, one report");
        assert!(reports[0].account_deleted, "the deletion was forgotten");
    }

    /// MR-2538 (D-L3 of the #467 review): a Sign Out that lands while the
    /// start-up refresh is out (`logout` clears the tokens without the
    /// refresh lock) is final. The renewal that comes back after it is
    /// dropped: not written to memory, not to the keystore, and the call is
    /// told the session is gone (`NotAuthenticated`), which `get_auth_state`
    /// reports as memory holds it: signed out. On main the public
    /// `refresh_token()` wrote the pair back into memory over the Sign Out,
    /// and `get_auth_state` then wrote it to the keystore: signed in again at
    /// the next launch.
    #[tokio::test]
    async fn a_sign_out_during_the_startup_refresh_never_brings_the_pair_back() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let (answer, answered) = tokio::sync::oneshot::channel();
        let refresh = tokio::spawn(startup_refresh(
            &api,
            &server,
            &keystore,
            renewed(),
            answered,
        ));
        for _ in 0..1000 {
            if server.sent() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(server.sent(), 1, "the token never went");
        assert!(server.all_the_same_token(), "another token went");

        // The Sign Out, while the token is on the wire.
        api.clear_tokens().await;
        let _ = answer.send(());
        let Ok(result) = refresh.await else {
            panic!("the refresh task failed");
        };
        let Err(gone) = result else {
            panic!("the renewal was adopted after a Sign Out");
        };
        assert!(
            matches!(gone, ApiError::NotAuthenticated),
            "not told the session is gone"
        );
        assert_eq!(server.sent(), 1);
        assert!(
            !api.is_authenticated().await,
            "the pair came back in memory"
        );
        assert!(
            api.refresh_token.read().await.is_none(),
            "the refresh token came back in memory"
        );
        assert!(keystore.untouched(), "the pair reached the keystore");
        assert!(api.refresh_lock.try_lock().is_ok(), "the lock was kept");
    }

    /// MR-2613 (D-6; review of #475, L2): a refresh that lands after a Sign
    /// Out cleared the session (one the Sign Out's bounded wait gave up on)
    /// renewed a session nobody holds, and the Sign Out could present only
    /// the token that flight consumed. Its token is handed back to be
    /// revoked: the rotated one, or the presented one when the server did not
    /// rotate (as Android's `body.refreshToken ?: presented`). A renewal that
    /// is adopted hands nothing back. On main nothing was handed back, and
    /// the renewed session lived on the server until it expired.
    #[tokio::test]
    async fn a_renewal_no_session_took_is_handed_back_to_be_revoked() {
        let unrotated = serde_json::from_str(r#"{"access_token":"a2"}"#).unwrap();
        for (answer, landed) in [(renewed(), "r2"), (Ok(unrotated), "r1")] {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = Arc::new(ScriptedRefresh::default());
            let keystore = Arc::new(Keystore::default());
            let (answer_now, answered) = tokio::sync::oneshot::channel();
            let flight = startup_refresh(&api, &server, &keystore, answer, answered);
            let refresh = tokio::spawn(flight);
            for _ in 0..1000 {
                if server.sent() > 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(server.sent(), 1, "the token never went");

            // The Sign Out, while the token is on the wire.
            api.clear_tokens().await;
            let _ = answer_now.send(());
            let Ok(result) = refresh.await else {
                panic!("the refresh task failed");
            };
            assert!(
                matches!(result, Err(ApiError::NotAuthenticated)),
                "the renewal was adopted after a Sign Out"
            );
            assert!(keystore.untouched(), "the pair reached the keystore");
            assert!(
                keystore.handed_back(landed),
                "the renewed session was not handed back"
            );
        }

        // Adopted: there is nothing to revoke.
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let flight = startup_refresh(&api, &server, &keystore, renewed(), answered_now());
        assert!(flight.await.is_ok(), "the renewal was not adopted");
        assert!(
            keystore.nothing_handed_back(),
            "an adopted renewal was handed back"
        );
    }

    /// MR-2613 (D-2; review of #475 and Mobile #666): once a Sign Out has
    /// begun, nothing refreshes until the next sign-in, even while the pair
    /// is still in memory (the command's teardown runs first, and the server
    /// half waits at most `LOGOUT_REFRESH_WAIT` for the refresh lock). A
    /// 401's refresh, a deletion's or the focus retry is answered
    /// `NotAuthenticated` and sends nothing; the pair stays as it is, for the
    /// Sign Out to present and clear. A sign-in ends it. On main the refresh
    /// flew and renewed the session the Sign Out was ending.
    #[tokio::test]
    async fn nothing_refreshes_once_a_sign_out_has_begun() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        api.begin_sign_out();
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let flight = startup_refresh(&api, &server, &keystore, renewed(), answered_now());
        assert!(
            matches!(flight.await, Err(ApiError::NotAuthenticated)),
            "not told there is nothing to refresh"
        );
        assert_eq!(server.sent(), 0, "a refresh flew during the Sign Out");
        assert!(keystore.untouched(), "the keystore was written");
        assert!(
            holds_in_memory(&api, "a1", "r1").await,
            "the pair was changed"
        );

        // The next sign-in ends the latch.
        api.begin_session("a1".into(), "r1".into()).await;
        let flight = startup_refresh(&api, &server, &keystore, renewed(), answered_now());
        assert!(
            flight.await.is_ok(),
            "a refresh after the sign-in was refused"
        );
        assert_eq!(server.sent(), 1);
        assert!(
            holds_in_memory(&api, "a2", "r2").await,
            "the renewal was not adopted"
        );
    }

    /// MR-2613 (D-2, D-1): where the latch is read. A 401 is answered before
    /// the refresh lock is asked for; the one refresh path asks again under
    /// the lock, before its flight; no focus retry is due; a restore from the
    /// keystore is refused; and every sign-in ends it (`begin_session`).
    #[test]
    fn a_sign_out_latches_every_refresh_and_restore() {
        const SOURCE: &str = include_str!("client.rs");
        const LATCHED: &str = "ifself.signing_out(){returnErr(ApiError::NotAuthenticated);}";
        let flat = |signature: &str| -> String {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            rest[..rest.find("\n    }").expect("end of fn")]
                .split_whitespace()
                .collect()
        };
        let request = flat("async fn request_with_retry<");
        let latched = request
            .find(LATCHED)
            .expect("a 401 refreshes during a Sign Out");
        let locked = request
            .find("Arc::clone(&self.refresh_lock).lock_owned().await")
            .expect("the refresh lock");
        assert!(latched < locked, "the latch is read after the lock");
        let adopt = flat("async fn refresh_and_adopt<");
        let latched = adopt
            .find(LATCHED)
            .expect("a refresh flies during a Sign Out");
        let flight = adopt.find("fly(refresh.clone())").expect("the flight");
        assert!(latched < flight, "the latch is read after the flight");
        let due = flat("pub fn refresh_retry_due(");
        assert!(
            due.contains("&&!self.signing_out()&&"),
            "a focus retry is due during a Sign Out"
        );
        let restore = flat("pub async fn restore_tokens_if_absent(");
        assert!(
            restore.contains("ifself.signing_out()||"),
            "a restore during a Sign Out"
        );
        let begin = flat("async fn begin_session_if(");
        assert!(
            begin.contains("self.signing_out.store(false,Ordering::SeqCst);"),
            "a sign-in leaves the latch set"
        );
    }

    /// MR-2538: the start-up refresh stores the rotated pair, in memory and
    /// in the OS keystore, while it still holds the refresh lock, so nothing
    /// that waits for the lock (a sign-in, a restore, the next refresh, a
    /// Sign Out's teardown) can come between the two, and a kill after the
    /// memory write finds the keystore written already. A pair the server did
    /// not rotate leaves the stored refresh token alone. On main
    /// `get_auth_state` wrote the keystore itself, after `refresh_token()`
    /// had released the lock.
    #[tokio::test]
    async fn the_startup_refresh_stores_the_pair_before_it_lets_go_of_the_lock() {
        for (case, body, rotated) in [
            (
                "rotated",
                r#"{"access_token":"a2","refresh_token":"r2"}"#,
                Some("r2"),
            ),
            ("not rotated", r#"{"access_token":"a2"}"#, None),
        ] {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = Arc::new(ScriptedRefresh::default());
            let keystore = Arc::new(Keystore::default());
            let renewal = Ok(serde_json::from_str::<RefreshResponse>(body).unwrap());

            let result = startup_refresh(&api, &server, &keystore, renewal, answered_now()).await;
            assert!(result.is_ok(), "{case}: not renewed");
            assert!(
                keystore.holds("a2", rotated),
                "{case}: not stored under the refresh lock"
            );
            assert!(
                holds_in_memory(&api, "a2", rotated.unwrap_or("r1")).await,
                "{case}: not adopted"
            );
            assert!(api.refresh_lock.try_lock().is_ok(), "{case}: lock kept");
        }
    }

    /// MR-2538: the start-up refresh outlives a caller dropped while the
    /// token is on the wire (WIN3-004, as every refresh a 401 runs): the lock
    /// stays held until the answer is in, and the rotated pair it carries is
    /// still adopted and persisted. On main the refresh ran inside
    /// `get_auth_state`: dropping it dropped the lock and the pair, and the
    /// client kept the token the server had just consumed.
    #[tokio::test]
    async fn a_dropped_startup_refresh_still_stores_the_rotated_pair() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let (answer, answered) = tokio::sync::oneshot::channel();

        let caller = startup_refresh(&api, &server, &keystore, renewed(), answered);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), caller)
                .await
                .is_err(),
            "the caller was not dropped first"
        );
        assert_eq!(server.sent(), 1, "the token never went");
        assert!(
            api.refresh_lock.try_lock().is_err(),
            "the lock went with the caller"
        );

        let _ = answer.send(());
        let _next = tokio::time::timeout(Duration::from_secs(5), api.refresh_lock.lock())
            .await
            .expect("the refresh never finished");
        assert!(
            holds_in_memory(&api, "a2", "r2").await,
            "the rotated pair was dropped"
        );
        assert!(
            keystore.holds("a2", Some("r2")),
            "the rotated pair never reached the keystore"
        );
    }

    /// MR-2538: the start-up refresh keeps the one refresh policy (MR-2500 /
    /// MR-1771), as every other refresh does. A 401 is the server rejecting
    /// the token: the session's end (`session_gate`), the stored session
    /// discarded, and `get_auth_state` reports signed out. A 429 or a 5xx
    /// keeps the session and holds the refresh, told at once (the clock is
    /// paused: nothing waits in the call); inside the hold the next one sends
    /// nothing, and once it is over the SAME token goes and renews. Nothing
    /// reaches the keystore before that renewal.
    #[tokio::test(start_paused = true)]
    async fn the_startup_refresh_keeps_the_one_refresh_policy() {
        use crate::api::session_gate::{self, StoredSession};
        // The answer, and the hold the call is told (status, wait); none for
        // the 401.
        let cases = vec![
            ("401", refused(401, "", None), None),
            (
                "401, sentence",
                refused(401, r#"{"message":"No"}"#, None),
                None,
            ),
            ("429, header", refused(429, "", Some(42)), Some((429, 42))),
            ("429, body", refused(429, LIMITED_17, None), Some((429, 17))),
            ("429, no wait", refused(429, "", None), Some((429, 60))),
            ("500", refused(500, "", None), Some((503, 1))),
            ("503", refused(503, "", None), Some((503, 1))),
            ("503, busy", refused(503, "", Some(10)), Some((503, 10))),
        ];
        for (case, answer, held) in cases {
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            let server = Arc::new(ScriptedRefresh::default());
            let keystore = Arc::new(Keystore::default());
            let started = tokio::time::Instant::now();

            let Err(failed) =
                startup_refresh(&api, &server, &keystore, answer, answered_now()).await
            else {
                panic!("{case}: renewed");
            };
            assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
            assert_eq!(server.sent(), 1, "{case}");
            assert!(keystore.untouched(), "{case}: the keystore was written");
            assert!(tokens_untouched(&api).await, "{case}: the session changed");

            let Some((status, wait)) = held else {
                assert!(session_gate::refresh_rejected(&failed), "{case}: kept");
                assert!(
                    session_gate::stored_session_after(&failed) == StoredSession::Discard,
                    "{case}: the stored session kept"
                );
                assert!(!api.refresh_retry_due(), "{case}: a retry owed");
                continue;
            };
            assert!(
                !session_gate::refresh_rejected(&failed),
                "{case}: signed out"
            );
            assert!(
                matches!(
                    failed,
                    ApiError::Held { status: s, retry_after_secs: w } if s == status && w == wait
                ),
                "{case}: not told the hold"
            );

            // Inside the hold: nothing is sent.
            let again = startup_refresh(&api, &server, &keystore, renewed(), answered_now()).await;
            assert!(matches!(again, Err(ApiError::Held { .. })), "{case}");
            assert_eq!(server.sent(), 1, "{case}: sent inside the hold");
            assert!(keystore.untouched(), "{case}: the keystore was written");

            // Once it is over, the SAME token goes, and renews.
            api.retry_gate.elapse(Duration::from_secs(wait));
            assert!(api.refresh_retry_due(), "{case}: not owed");
            let renewal =
                startup_refresh(&api, &server, &keystore, renewed(), answered_now()).await;
            assert!(renewal.is_ok(), "{case}: not renewed after the hold");
            assert_eq!(server.sent(), 2, "{case}");
            assert!(server.all_the_same_token(), "{case}: another token went");
            assert!(keystore.holds("a2", Some("r2")), "{case}: not stored");
            assert!(!api.refresh_retry_due(), "{case}: owed after renewing");
            assert_eq!(tokio::time::Instant::now(), started, "{case}: it waited");
        }
    }

    /// MR-2538 (D-I2 of the #467 review): a flight that outlives a Sign Out
    /// and then fails leaves nothing owed. Its failure is recorded after the
    /// Sign Out forgot the session's holds, but with no session left to
    /// refresh, focus sends nothing and logs nothing; the next sign-in starts
    /// clean as before. At 5d91302f focus found the retry due once the hold
    /// was over, and ran it for a session that was gone.
    #[tokio::test]
    async fn a_flight_that_fails_after_a_sign_out_leaves_nothing_owed() {
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = ScriptedRefresh::default();
        let flight = Arc::clone(&api.refresh_lock).lock_owned().await;
        api.clear_tokens().await;
        let _ = api
            .fly_refresh(server.send(&api, refused(503, "", None)))
            .await;
        drop(flight);
        api.retry_gate.elapse(Duration::from_secs(1));
        assert!(!api.refresh_retry_due(), "owed for a session that is gone");
        assert!(api.lock_for_held_refresh().is_none(), "focus would retry");

        api.begin_session("b1".into(), "s1".into()).await;
        assert!(!api.refresh_retry_due(), "owed from the last session");
    }

    /// A refresh refused as the real flight reads it (`do_request` on
    /// `/auth/refresh`, `classify_refresh_error_after`, MR-2533).
    fn refresh_refused(status: u16, body: &str) -> Result<RefreshResponse, ApiError> {
        Err(BirdoApi::classify_refresh_error_after(
            StatusCode::from_u16(status).unwrap(),
            body,
            None,
        ))
    }

    const API_401: &str =
        r#"{"statusCode":401,"message":"Invalid refresh token","error":"Unauthorized"}"#;

    /// MR-2552 (review P469-I2): a late 401 names the session it ended, read
    /// at the rejection, inside the flight, under the refresh lock. A sign-in
    /// queued on that lock lands only after it, so the expiry's teardown
    /// (`clear_tokens_if` with what was named) leaves the new session alone.
    /// On main the handler read the access token when its task first ran,
    /// after the lock was gone: here that is `b1`, and the new session was
    /// the one signed out and cleared.
    #[tokio::test]
    async fn a_late_401_names_the_session_it_ended_not_the_next_one() {
        use crate::api::session_gate::{reported, StoredSession};
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let (answer, answered) = tokio::sync::oneshot::channel();
        let refresh = tokio::spawn(startup_refresh(
            &api,
            &server,
            &keystore,
            refresh_refused(401, API_401),
            answered,
        ));
        for _ in 0..1000 {
            if server.sent() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(server.sent(), 1, "the token never went");

        // A new sign-in while the old token is out: it waits for the flight.
        let signing_in = tokio::spawn({
            let api = api.clone();
            async move { api.begin_session("b1".into(), "s1".into()).await }
        });
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(
            !signing_in.is_finished(),
            "the sign-in did not wait for the flight"
        );

        let _ = answer.send(());
        let Ok(Err(refused)) = refresh.await else {
            panic!("the refresh was not refused");
        };
        assert!(crate::api::session_gate::refresh_rejected(&refused));
        signing_in.await.expect("the sign-in");
        assert!(holds_in_memory(&api, "b1", "s1").await, "the new session");

        let reports = reported::take();
        assert_eq!(reports.len(), 1, "one rejection, one report");
        let ended = &reports[0];
        assert!(
            ended.expired.as_deref() == Some("a1"),
            "named the wrong session"
        );
        assert!(ended.stored == StoredSession::Discard);
        assert!(!ended.account_deleted);
        // What the handler then does with it.
        assert!(!api.clear_tokens_if(ended.expired.as_deref()).await);
        assert!(
            holds_in_memory(&api, "b1", "s1").await,
            "the new session was cleared"
        );
    }

    /// MR-3300: a refusal that names why reports it, for Login's banner, and
    /// is never read as a deleted account, a lost deletion before it or not.
    /// Any other 401 reports no reason, and Login says the session expired.
    #[tokio::test]
    async fn a_refused_refresh_reports_why_the_server_ended_the_session() {
        use crate::api::session_gate::{reported, StoredSession};
        const LIMIT: &str =
            r#"{"statusCode":401,"message":"m","error":"signed_out_session_limit"}"#;
        const CONFLICT: &str =
            r#"{"statusCode":401,"message":"m","error":"signed_out_device_conflict"}"#;
        for (case, body, unconfirmed, reason) in [
            ("limit", LIMIT, false, Some(SignedOutReason::SessionLimit)),
            (
                "limit after a lost deletion",
                LIMIT,
                true,
                Some(SignedOutReason::SessionLimit),
            ),
            (
                "conflict",
                CONFLICT,
                false,
                Some(SignedOutReason::DeviceConflict),
            ),
            ("an ordinary 401", API_401, false, None),
            ("a bare 401", "", false, None),
        ] {
            let _ = reported::take();
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            if unconfirmed {
                let lost = BirdoApi::classify_gdpr_delete_response(StatusCode::OK, "");
                let _ = api.conclude_gdpr_delete(false, lost).await;
                assert!(api.deletion_unconfirmed(), "{case}");
            }
            let server = Arc::new(ScriptedRefresh::default());
            let keystore = Arc::new(Keystore::default());
            let result = startup_refresh(
                &api,
                &server,
                &keystore,
                refresh_refused(401, body),
                answered_now(),
            )
            .await;
            assert!(result.is_err(), "{case}");
            let reports = reported::take();
            assert_eq!(reports.len(), 1, "{case}");
            assert_eq!(reports[0].reason, reason, "{case}");
            assert!(!reports[0].account_deleted, "{case}");
            assert!(reports[0].expired.as_deref() == Some("a1"), "{case}");
            assert!(reports[0].stored == StoredSession::Discard, "{case}");
        }
    }

    /// MR-2517: a refresh refused after a deletion whose 2xx could not be read
    /// (MR-2370; the heartbeat's refresh, or any request's) reports that the
    /// ACCOUNT went, so the teardown clears what a deletion clears and the UI
    /// says "deleted", not "session expired". MR-2533: only when the refresh's
    /// 401 is the API's own JSON; a bare or foreign 401 still ends the
    /// session, as expired. Without the unreadable 2xx, a 401 is an expiry.
    /// On main nothing carried the deletion to that path.
    #[tokio::test]
    async fn a_refusal_after_a_lost_deletion_says_the_account_went() {
        use crate::api::session_gate::{reported, StoredSession};
        for (case, unconfirmed, body, deleted) in [
            ("API 401 after the lost 2xx", true, API_401, true),
            ("bare 401 after the lost 2xx", true, "", false),
            (
                "HTML 401 after the lost 2xx",
                true,
                "<html><body>401</body></html>",
                false,
            ),
            ("API 401, no deletion", false, API_401, false),
        ] {
            let _ = reported::take();
            let api = BirdoApi::new();
            api.set_tokens("a1".into(), "r1".into()).await;
            if unconfirmed {
                let lost = BirdoApi::classify_gdpr_delete_response(StatusCode::OK, "");
                assert!(
                    api.conclude_gdpr_delete(false, lost).await.is_err(),
                    "{case}"
                );
                assert!(api.deletion_unconfirmed(), "{case}");
            }
            let server = Arc::new(ScriptedRefresh::default());
            let keystore = Arc::new(Keystore::default());
            let result = startup_refresh(
                &api,
                &server,
                &keystore,
                refresh_refused(401, body),
                answered_now(),
            )
            .await;
            assert!(result.is_err(), "{case}");
            let reports = reported::take();
            assert_eq!(reports.len(), 1, "{case}");
            assert_eq!(reports[0].account_deleted, deleted, "{case}");
            assert!(reports[0].expired.as_deref() == Some("a1"), "{case}");
            assert!(reports[0].stored == StoredSession::Discard, "{case}");
            assert!(keystore.untouched(), "{case}");
        }
        // Nothing but a 401 is reported at all.
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens("a1".into(), "r1".into()).await;
        let server = Arc::new(ScriptedRefresh::default());
        let keystore = Arc::new(Keystore::default());
        let _ = startup_refresh(&api, &server, &keystore, timed_out(), answered_now()).await;
        assert!(reported::take().is_empty(), "a timeout ended the session");
    }
}

/// MR-2532 [SIGNOUT-DURING-REFRESH-HOLD]: a Sign Out ends its session on the
/// server with the refresh token whenever the bearer cannot, and never
/// refreshes. The server is scripted: `end_server_session` is handed the send.
#[cfg(test)]
mod sign_out_tests {
    use super::super::session_gate::reported;
    use super::super::sign_out::{test_jwt, unix_now, LogoutWith};
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// The refresh-token sign-out, as sent.
    fn by_refresh(token: &str) -> LogoutWith {
        LogoutWith::RefreshToken(Zeroizing::new(token.to_string()))
    }

    /// The sign-out's server half against a scripted server: what it sent, in
    /// order. `answers` answer the sends in turn; past them, `Ok`.
    ///
    /// Review of #475, D9: whatever the server answers, a Sign Out reports no
    /// rejection to the session gate (`session_gate::reported`). It never
    /// refreshes, and only a refresh's refusal ends a session that way.
    async fn sent_by(api: &BirdoApi, answers: Vec<Result<(), ApiError>>) -> Vec<LogoutWith> {
        let _ = reported::take();
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let answers = Arc::new(StdMutex::new(answers.into_iter()));
        let refreshing = api
            .end_server_session(|with| {
                let (sent, answers) = (Arc::clone(&sent), Arc::clone(&answers));
                async move {
                    sent.lock().unwrap().push(with);
                    answers.lock().unwrap().next().unwrap_or(Ok(()))
                }
            })
            .await;
        drop(refreshing);
        assert!(reported::take().is_empty(), "a rejection was reported");
        let sent = sent.lock().unwrap().clone();
        sent
    }

    fn live() -> String {
        test_jwt(Some(unix_now() + 600))
    }

    fn expired() -> String {
        test_jwt(Some(unix_now() - 10))
    }

    #[tokio::test]
    async fn a_usable_bearer_signs_out_alone() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        assert_eq!(sent_by(&api, vec![Ok(())]).await, vec![LogoutWith::Bearer]);
    }

    /// The bearer's 401 hands over to the refresh token; nothing refreshes.
    #[tokio::test]
    async fn a_bearer_answered_401_sends_the_refresh_token_once() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        assert_eq!(
            sent_by(&api, vec![Err(ApiError::Unauthorized)]).await,
            vec![LogoutWith::Bearer, by_refresh("r1")]
        );
    }

    /// Review of #475, D7/D9: an account already gone (a deletion whose 2xx
    /// was lost) answers both sends 401, the bearer's user and then the
    /// refresh token's session. That ends the server half: no third send, no
    /// refresh owed, and no rejection reported (`sent_by`).
    #[tokio::test]
    async fn a_gone_account_refusing_both_sends_ends_the_server_half() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        let refused = vec![Err(ApiError::Unauthorized), Err(ApiError::Unauthorized)];
        assert_eq!(
            sent_by(&api, refused).await,
            vec![LogoutWith::Bearer, by_refresh("r1")]
        );
        assert!(!api
            .retry_gate
            .refresh_held_or_owed(&refresh_hold_key(), std::time::Instant::now()));
    }

    /// Any other answer to the bearer, or none, ends the server half.
    #[tokio::test]
    async fn only_a_401_hands_over_to_the_refresh_token() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        assert_eq!(
            sent_by(
                &api,
                vec![Err(ApiError::RateLimited {
                    retry_after_secs: Some(5)
                })]
            )
            .await,
            vec![LogoutWith::Bearer]
        );
    }

    /// The case the row is about: the access token has expired. The refresh
    /// token goes at once, with no refresh first.
    #[tokio::test]
    async fn an_expired_access_token_sends_the_refresh_token() {
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        assert_eq!(sent_by(&api, vec![]).await, vec![by_refresh("r1")]);
    }

    /// A refresh held by the server's 429 (or owed after a failure): the
    /// refresh token goes at once, even beside an access token that still
    /// reads as usable, and the hold is not waited out.
    #[tokio::test]
    async fn a_held_refresh_sends_the_refresh_token_without_waiting() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        assert!(api.retry_gate.refresh_failed(
            &refresh_hold_key(),
            &ApiError::RateLimited {
                retry_after_secs: Some(60)
            },
            std::time::Instant::now(),
            0.5,
        ));
        assert_eq!(sent_by(&api, vec![]).await, vec![by_refresh("r1")]);
    }

    #[tokio::test]
    async fn nothing_is_sent_with_no_session() {
        let api = BirdoApi::new();
        assert_eq!(sent_by(&api, vec![]).await, Vec::<LogoutWith>::new());
    }

    /// A refresh on the wire when the Sign Out comes has consumed the token
    /// in memory. The Sign Out waits for it and signs out with what it lands.
    #[tokio::test]
    async fn a_refresh_on_the_wire_is_waited_for_and_its_pair_signs_out() {
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let refreshing = api.clone();
        let landed = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            refreshing.set_tokens(expired(), "r2".into()).await;
            drop(lock);
        });
        assert_eq!(sent_by(&api, vec![]).await, vec![by_refresh("r2")]);
        landed.await.unwrap();
    }

    /// ...but at most `LOGOUT_REFRESH_WAIT`: a refresh that never ends does not
    /// hold the Sign Out (its local clear still follows).
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_refresh_is_bounded() {
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let stuck = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(lock);
        });
        let started = tokio::time::Instant::now();
        assert_eq!(sent_by(&api, vec![]).await, vec![by_refresh("r1")]);
        assert_eq!(started.elapsed(), LOGOUT_REFRESH_WAIT);
        stuck.abort();
    }

    /// Review of #475, M2: the whole server half is bounded. A server that
    /// never answers (here, both the wait for a stuck refresh and the send)
    /// holds the Sign Out for `SIGN_OUT_SERVER_BOUND`, then the local clear
    /// runs. Before, the send alone had reqwest's 30 s, a second one after a
    /// 401 as long again, after a 15 s wait.
    #[tokio::test(start_paused = true)]
    async fn the_server_half_is_bounded_overall() {
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let stuck = tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(lock);
        });
        let started = tokio::time::Instant::now();
        let ended = tokio::time::timeout(
            Duration::from_secs(120),
            api.logout_with(|_| std::future::pending::<Result<(), ApiError>>()),
        )
        .await;
        assert!(ended.is_ok(), "the Sign Out never ended");
        assert_eq!(started.elapsed(), SIGN_OUT_SERVER_BOUND);
        assert!(!api.is_authenticated().await, "cleared here all the same");
        stuck.abort();
        assert!(reported::take().is_empty(), "a rejection was reported");
    }

    /// Review of #475, L1: a refresh that starts while the Sign Out is at the
    /// server (a UI request's 401, the focus retry) waits for the refresh
    /// lock until the tokens are cleared, and finds nothing to present.
    /// Before, the lock was let go as soon as it was had, so that refresh ran
    /// alongside and could consume the token the Sign Out had just read.
    #[tokio::test]
    async fn a_refresh_started_during_the_sign_out_finds_no_token() {
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        let seen = Arc::new(StdMutex::new(None));
        api.logout_with(|_| {
            let (api, seen) = (api.clone(), Arc::clone(&seen));
            async move {
                let refresh = tokio::spawn(async move {
                    let _refreshing = api.refresh_lock.lock().await;
                    let presented = api
                        .refresh_token
                        .read()
                        .await
                        .as_ref()
                        .map(|t| t.to_string());
                    presented
                });
                // Let it run as far as it can while the Sign Out is out.
                tokio::time::sleep(Duration::from_millis(50)).await;
                *seen.lock().unwrap() = Some(refresh);
                Ok(())
            }
        })
        .await;
        let refresh = seen.lock().unwrap().take().expect("sent");
        assert_eq!(refresh.await.unwrap(), None, "the refresh read the token");
        assert!(reported::take().is_empty(), "a rejection was reported");
    }

    /// MR-2613 (D-1; review of #475): the command clears the keystore after
    /// `logout` has let go of the refresh lock, so a command that read the
    /// keystore before then (`get_servers`, `ensure_signed_in`,
    /// `get_auth_state`) could put the signed-out pair back in memory, and
    /// its next 401 refreshed the session the user had ended. After a Sign
    /// Out nothing is restored until the next sign-in. On main the restore
    /// took the pair.
    #[tokio::test]
    async fn a_sign_out_restores_nothing_until_the_next_sign_in() {
        let api = BirdoApi::new();
        let stored = live();
        api.set_tokens(stored.clone(), "r1".into()).await;
        let _ = api.logout_with(|_| async { Ok(()) }).await;
        assert!(!api.is_authenticated().await);
        // A command that read the keystore before its clear restores now.
        assert!(
            !api.restore_tokens_if_absent(stored, "r1".into()).await,
            "the signed-out pair was restored"
        );
        assert!(
            !api.is_authenticated().await,
            "the signed-out pair is back in memory"
        );
        assert!(api.refresh_token.read().await.is_none());

        // The next sign-in ends it: a restore into an empty session works.
        api.begin_session(live(), "r2".into()).await;
        api.clear_tokens().await;
        assert!(api.restore_tokens_if_absent(live(), "r2".into()).await);
    }

    /// MR-2613 (D-6; review of #475, L2): a renewal no session took is
    /// revoked with its own refresh token, in the body and with no bearer
    /// (the access token on file may be a later sign-in's), and only while
    /// no session is stored: a sign-in since keeps its session, as Android's
    /// `revokeLateRotation` skips. On main nothing was sent.
    #[tokio::test]
    async fn a_late_rotation_is_revoked_by_its_refresh_token_while_signed_out() {
        let api = BirdoApi::new();
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let record = |with| {
            let sent = Arc::clone(&sent);
            async move {
                sent.lock().unwrap().push(with);
                Ok(())
            }
        };
        let landed = || Zeroizing::new("r2".to_string());
        api.revoke_late_rotation_with(landed(), record).await;
        assert_eq!(*sent.lock().unwrap(), vec![by_refresh("r2")]);

        // A sign-in since: nothing is sent.
        api.set_tokens(live(), "r3".into()).await;
        api.revoke_late_rotation_with(landed(), record).await;
        assert_eq!(
            sent.lock().unwrap().len(),
            1,
            "revoked while a session is stored"
        );
    }

    /// The session's last deletion attempt, answered with a 2xx whose body
    /// could not be read (MR-2370): the inference MR-2517 reads.
    async fn lose_a_deletion(api: &BirdoApi) {
        let lost = BirdoApi::classify_gdpr_delete_response(StatusCode::OK, "");
        assert!(api.conclude_gdpr_delete(false, lost).await.is_err());
        assert!(api.deletion_unconfirmed());
    }

    /// A whole Sign Out ([`BirdoApi::logout_with`]) after a lost deletion,
    /// with `access` on file and the server scripted: what it said, and what
    /// it sent. `answers` answer the sends in turn; past them, `Ok`. Whatever
    /// they are, nothing refreshes, no rejection is reported, and the clear
    /// forgets the inference, as it always did.
    async fn signed_out_after_a_lost_deletion(
        access: String,
        answers: Vec<Result<(), ApiError>>,
    ) -> (SignedOut, Vec<LogoutWith>) {
        let _ = reported::take();
        let api = BirdoApi::new();
        api.set_tokens(access, "r1".into()).await;
        lose_a_deletion(&api).await;
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let answers = Arc::new(StdMutex::new(answers.into_iter()));
        let ended = api
            .logout_with(|with| {
                let (sent, answers) = (Arc::clone(&sent), Arc::clone(&answers));
                async move {
                    sent.lock().unwrap().push(with);
                    answers.lock().unwrap().next().unwrap_or(Ok(()))
                }
            })
            .await;
        assert!(!api.deletion_unconfirmed(), "it outlived the session");
        assert!(!api.is_authenticated().await);
        assert!(reported::take().is_empty(), "a rejection was reported");
        let sent = sent.lock().unwrap().clone();
        (ended, sent)
    }

    /// The API's own JSON 401, as the refresh token's sign-out gets it.
    fn json_401() -> ApiError {
        ApiError::Rejected {
            status: 401,
            message: "Invalid refresh token".into(),
        }
    }

    /// MR-2673 (review of #475, D7): a Sign Out after a deletion whose 2xx
    /// was lost says so when no send was answered with a 2xx, for the command
    /// to end it as the deletion would (the device id). An account already
    /// gone answers 401 to both sends: the bearer's user, then the refresh
    /// token's session. No answer says nothing either way, and keeps it. The
    /// server half is unchanged: the bearer, the refresh token on its 401.
    #[tokio::test]
    async fn a_sign_out_after_a_lost_deletion_says_so() {
        let cases = [
            (
                live(),
                vec![Err(ApiError::Unauthorized), Err(json_401())],
                vec![LogoutWith::Bearer, by_refresh("r1")],
            ),
            (
                live(),
                vec![Err(ApiError::Unauthorized), Err(ApiError::Unauthorized)],
                vec![LogoutWith::Bearer, by_refresh("r1")],
            ),
            (expired(), vec![Err(json_401())], vec![by_refresh("r1")]),
            (
                live(),
                vec![Err(ApiError::Network("timed out".into()))],
                vec![LogoutWith::Bearer],
            ),
            (
                expired(),
                vec![Err(ApiError::ServerError(503))],
                vec![by_refresh("r1")],
            ),
        ];
        for (access, answers, sends) in cases {
            let (ended, sent) = signed_out_after_a_lost_deletion(access, answers).await;
            assert!(ended.deletion_unconfirmed, "{sent:?}");
            assert_eq!(sent, sends);
        }
    }

    /// MR-2673 (review of #486, F1): ...and not when a send was answered with
    /// a 2xx. That ended a session the server still had, and the erasure
    /// deletes every session, so the account is there and the lost 2xx was
    /// not its erasure: a rotation would cost a live account an orphan device
    /// row, 2FA again and the anonymous-register cap.
    #[tokio::test]
    async fn a_sign_out_the_server_answered_says_the_account_is_there() {
        let cases = [
            (live(), vec![Ok(())], vec![LogoutWith::Bearer]),
            (
                live(),
                vec![Err(ApiError::Unauthorized), Ok(())],
                vec![LogoutWith::Bearer, by_refresh("r1")],
            ),
            (expired(), vec![Ok(())], vec![by_refresh("r1")]),
        ];
        for (access, answers, sends) in cases {
            let (ended, sent) = signed_out_after_a_lost_deletion(access, answers).await;
            assert!(!ended.deletion_unconfirmed, "{sent:?}");
            assert_eq!(sent, sends);
        }
    }

    /// As a refresh flight does (MR-2583): a first unreadable deletion 2xx
    /// that comes in while the sends are out is kept, even when they are
    /// answered with a 2xx; the server may have answered them first.
    #[tokio::test]
    async fn a_deletion_lost_while_the_sends_were_out_is_kept() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        let ended = api
            .logout_with(|_| {
                let flight = api.clone();
                async move {
                    lose_a_deletion(&flight).await;
                    Ok(())
                }
            })
            .await;
        assert!(ended.deletion_unconfirmed);
        assert!(!api.deletion_unconfirmed(), "it outlived the session");
    }

    /// ...and only then: a Sign Out with no lost deletion says none.
    #[tokio::test]
    async fn a_plain_sign_out_says_no_deletion() {
        let api = BirdoApi::new();
        api.set_tokens(live(), "r1".into()).await;
        let ended = api.logout_with(|_| async { Ok(()) }).await;
        assert!(!ended.deletion_unconfirmed);
        assert!(!api.is_authenticated().await);
    }

    /// MR-2583: a renewal that a refresh on the wire lands during the Sign
    /// Out's wait says the account is there, and clears the inference. It is
    /// read after that wait, so the Sign Out says no deletion, though its own
    /// send is refused.
    #[tokio::test]
    async fn a_renewal_during_the_wait_says_the_account_is_there() {
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        lose_a_deletion(&api).await;
        let lock = Arc::clone(&api.refresh_lock).lock_owned().await;
        let flight = api.clone();
        let landed = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // What `refresh_and_adopt` does once it adopts a renewal.
            flight.deletion_unconfirmed.store(false, Ordering::SeqCst);
            drop(lock);
        });
        let ended = api.logout_with(|_| async { Err(json_401()) }).await;
        assert!(!ended.deletion_unconfirmed);
        landed.await.unwrap();
    }

    /// MR-2532, owner decision 2026-11-24 ("never refresh at sign-out"), the
    /// WHOLE client half of a Sign Out with the tunnel up and the access
    /// token expired, in its order: the peer release, the held-deletion read
    /// and the cancel-first send NOTHING (no usable access token, so no
    /// 401 and no refresh; the sweep frees the slot), and `/auth/logout`
    /// goes once with the refresh token. Nothing is refreshed: the refresh
    /// token is the one on file throughout, no refresh is held or owed, and
    /// the refresh lock is free. (The command wiring is pinned in
    /// `commands::auth::sign_out_flow_tests`.)
    #[tokio::test]
    async fn the_whole_sign_out_with_an_expired_access_token_refreshes_nothing() {
        let api = BirdoApi::new();
        api.set_tokens(expired(), "r1".into()).await;
        assert!(matches!(
            api.release_peer_for_sign_out("key-1").await,
            Err(ApiError::NotAuthenticated)
        ));
        assert!(matches!(
            api.list_pending_changes_for_sign_out().await,
            Err(ApiError::NotAuthenticated)
        ));
        assert!(matches!(
            api.cancel_pending_change_for_sign_out("cm1234567890abcdefghijklm")
                .await,
            Err(ApiError::NotAuthenticated)
        ));
        assert_eq!(
            api.refresh_token.read().await.as_ref().map(|t| t.as_str()),
            Some("r1")
        );
        assert!(api.refresh_lock.try_lock().is_ok());
        assert_eq!(sent_by(&api, vec![]).await, vec![by_refresh("r1")]);
        assert!(!api
            .retry_gate
            .refresh_held_or_owed(&refresh_hold_key(), std::time::Instant::now()));
    }

    /// Every request of the Sign Out flow goes through `sign_out_request`:
    /// `do_request` once, never `request_with_retry` or a refresh, and only
    /// with a usable access token.
    #[test]
    fn the_sign_out_requests_go_once_without_a_refresh() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        let once = fn_body("async fn sign_out_request<");
        let flat: String = once.split_whitespace().collect();
        assert!(flat.contains("access_token_usable(token.as_str(),unix_now())"));
        assert!(flat.contains("if!usable{returnErr(ApiError::NotAuthenticated);}"));
        assert!(
            flat.contains("self.do_request::<T>(&method,path,body,Some(self.sign_ins())).await")
        );
        for signature in [
            "async fn sign_out_request<",
            "pub async fn release_peer_for_sign_out(",
            "pub async fn list_pending_changes_for_sign_out(",
            "pub async fn cancel_pending_change_for_sign_out(",
        ] {
            let body = fn_body(signature);
            for forbidden in [
                "refresh_detached",
                "request_with_retry",
                "refresh_flight",
                "self.post",
                "self.get(",
                "self.delete(",
            ] {
                assert!(!body.contains(forbidden), "{signature}: {forbidden}");
            }
            if signature != "async fn sign_out_request<" {
                let squashed: String = body.split_whitespace().collect();
                assert!(squashed.contains("self.sign_out_request"), "{signature}");
            }
        }
    }

    /// The Sign Out never refreshes and never goes through the 401-refresh
    /// path, and the tokens are cleared after the server half.
    #[test]
    fn the_sign_out_never_refreshes() {
        const SOURCE: &str = include_str!("client.rs");
        let fn_body = |signature: &str| {
            let start = SOURCE.find(signature).expect(signature);
            let rest = &SOURCE[start..];
            &rest[..rest.find("\n    }").expect("end of fn")]
        };
        for signature in [
            "pub async fn logout(&self)",
            "async fn logout_with<",
            "async fn end_server_session<",
            "async fn send_sign_out<",
            "async fn send_logout(",
        ] {
            let body = fn_body(signature);
            for forbidden in [
                "refresh_detached",
                "request_with_retry",
                "refresh_flight",
                "self.post",
                "self.get(",
            ] {
                assert!(!body.contains(forbidden), "{signature}: {forbidden}");
            }
        }
        assert!(fn_body("pub async fn logout(&self)").contains("self.logout_with("));
        let logout = fn_body("async fn logout_with<");
        let server = logout
            .find("let refreshing = self.end_server_session(")
            .expect("the server half");
        let clear = logout
            .find("self.clear_tokens().await")
            .expect("the local clear");
        let unlocked = logout.find("drop(refreshing)").expect("the guard");
        assert!(server < clear && clear < unlocked);
        let send = fn_body("async fn send_logout(");
        let flat = send.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("refresh_token: std::mem::take(&mut *refresh_token),"));
        assert!(
            flat.contains("Some(&payload), None,"),
            "the refresh token goes without a bearer"
        );
    }
}

/// `BirdoApi::send_deletion` with a scripted server: when a deletion, or the
/// request to hold one, is sent a second time, with which token, and whose
/// session its answer may end.
#[cfg(test)]
mod send_deletion_tests {
    use super::{
        ApiError, BirdoApi, DeleteAccountResponse, GdprDeleteOutcome, DELETION_NOT_SENT_AGAIN,
    };
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Mutex;
    use tokio::sync::OwnedMutexGuard;

    const EXPIRED: GdprDeleteOutcome = GdprDeleteOutcome::SessionExpired { from_api: true };

    fn deleted() -> GdprDeleteOutcome {
        let confirmed = DeleteAccountResponse::confirmation(r#"{"success":true}"#);
        GdprDeleteOutcome::Deleted(confirmed.expect("a confirmation"))
    }

    async fn signed_in() -> BirdoApi {
        let api = BirdoApi::new();
        api.begin_session("a1".into(), "a-refresh-1".into()).await;
        api
    }

    /// The refresh, renewed by the server: the pair is adopted while the
    /// refresh lock is held, as `refresh_detached` does it.
    async fn renew(api: &BirdoApi, lock: OwnedMutexGuard<()>) -> Result<(), ApiError> {
        let rotated = Some("a-refresh-2".to_owned());
        assert!(
            api.adopt_refreshed("a-refresh-1", "a2".into(), rotated, |_, _| {})
                .await
        );
        drop(lock);
        Ok(())
    }

    /// What a test wants to see: the tokens that went out, in order. What a
    /// test makes happen meanwhile, it does with the first send only: a wrong
    /// second one is then sent and seen, and does not wait for a lock.
    #[derive(Default)]
    struct Sent(Mutex<Vec<String>>);

    impl Sent {
        /// Notes `token`; the number of the send, from 1.
        fn note(&self, token: &str) -> usize {
            let mut sent = self.0.lock().unwrap();
            sent.push(token.to_owned());
            sent.len()
        }

        fn tokens(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn told(result: Result<GdprDeleteOutcome, ApiError>) -> String {
        match result {
            Err(ApiError::Unknown(why)) => why,
            other => panic!("{other:?}"),
        }
    }

    /// The everyday case: an hour has passed, nothing else happened. The token
    /// is renewed and the deletion goes out again with the renewed one.
    #[tokio::test]
    async fn an_expired_token_is_renewed_and_the_deletion_sent_again() {
        for unconfirmed in [false, true] {
            let (api, sent) = (signed_in().await, Sent::default());
            let outcome = api
                .send_deletion(
                    unconfirmed,
                    |token| {
                        let first = sent.note(&token) == 1;
                        async move { Ok(if first { EXPIRED } else { deleted() }) }
                    },
                    |lock| renew(&api, lock),
                )
                .await;
            assert!(matches!(outcome, Ok(GdprDeleteOutcome::Deleted(_))));
            assert_eq!(sent.tokens(), ["a1", "a2"]);
        }
    }

    /// Somebody signs in between the 401 and the second send, before the
    /// refresh or right after it: nothing goes out for them, and they stay
    /// signed in.
    #[tokio::test]
    async fn a_deletion_is_not_sent_again_after_another_sign_in() {
        for unconfirmed in [false, true] {
            let (api, sent) = (signed_in().await, Sent::default());
            let refreshed = AtomicU32::new(0);
            let outcome = api
                .send_deletion(
                    unconfirmed,
                    |token| {
                        let (first, api) = (sent.note(&token) == 1, &api);
                        async move {
                            if first {
                                api.begin_session("b1".into(), "b-refresh".into()).await;
                            }
                            Ok(EXPIRED)
                        }
                    },
                    |_| async {
                        refreshed.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await;
            assert_eq!(told(outcome), DELETION_NOT_SENT_AGAIN);
            assert_eq!(sent.tokens(), ["a1"], "before the refresh");
            assert_eq!(refreshed.load(Ordering::SeqCst), 0, "their token renewed");
            assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));

            let (api, sent) = (signed_in().await, Sent::default());
            let outcome = api
                .send_deletion(
                    unconfirmed,
                    |token| {
                        sent.note(&token);
                        async { Ok(EXPIRED) }
                    },
                    |lock| async {
                        renew(&api, lock).await?;
                        api.begin_session("b1".into(), "b-refresh".into()).await;
                        Ok(())
                    },
                )
                .await;
            assert_eq!(told(outcome), DELETION_NOT_SENT_AGAIN);
            assert_eq!(sent.tokens(), ["a1"], "after the refresh");
            assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));
        }
    }

    /// Another request renewed the same session while this one waited: not
    /// this call's refresh, so the user is asked, and nobody is signed out.
    /// It is no lost deletion either (MR-2483): nothing was refused.
    #[tokio::test]
    async fn a_deletion_is_not_sent_again_after_another_tasks_refresh() {
        for unconfirmed in [false, true] {
            let (api, sent) = (signed_in().await, Sent::default());
            let outcome = api
                .send_deletion(
                    unconfirmed,
                    |token| {
                        let (first, api) = (sent.note(&token) == 1, &api);
                        async move {
                            if first {
                                let lock = std::sync::Arc::clone(&api.refresh_lock);
                                renew(api, lock.lock_owned().await).await?;
                            }
                            Ok(EXPIRED)
                        }
                    },
                    |_| async {
                        Err(ApiError::Rejected {
                            status: 401,
                            message: "Invalid refresh token".into(),
                        })
                    },
                )
                .await;
            assert_eq!(told(outcome), DELETION_NOT_SENT_AGAIN);
            assert_eq!(sent.tokens(), ["a1"]);
            assert_eq!(api.access_token_value().await.as_deref(), Some("a2"));
        }
    }

    /// MR-2483 / MR-2533, as before: a refused refresh says the account is
    /// gone only after an unreadable 2xx, and only when both 401s are the
    /// API's own. Any other refusal is its own error; nothing is sent again.
    #[tokio::test]
    async fn a_refused_refresh_says_deleted_only_after_a_lost_answer() {
        let own = || ApiError::Rejected {
            status: 401,
            message: "Invalid refresh token".into(),
        };
        for (unconfirmed, from_api, refused, gone) in [
            (true, true, own(), true),
            (false, true, own(), false),
            (true, false, own(), false),
            (true, true, ApiError::Unauthorized, false),
            (true, true, ApiError::Network("offline".into()), false),
        ] {
            let (api, sent) = (signed_in().await, Sent::default());
            let case = format!("{unconfirmed} {from_api} {refused:?}");
            let outcome = api
                .send_deletion(
                    unconfirmed,
                    |token| {
                        sent.note(&token);
                        async move { Ok(GdprDeleteOutcome::SessionExpired { from_api }) }
                    },
                    |_| async { Err(refused) },
                )
                .await;
            assert_eq!(
                matches!(outcome, Ok(GdprDeleteOutcome::AlreadyDeleted)),
                gone,
                "{case}"
            );
            assert_eq!(outcome.is_err(), !gone, "{case}");
            assert_eq!(sent.tokens(), ["a1"], "{case}");
        }
    }

    /// A deletion that is confirmed after somebody else has signed in ends
    /// nothing of theirs. With nobody signed in since, it is the deletion it
    /// is, and everything of it is still cleared.
    #[tokio::test]
    async fn a_deletion_confirmed_after_another_sign_in_ends_nothing() {
        let api = signed_in().await;
        let outcome = api
            .send_deletion(
                false,
                |_| async {
                    api.begin_session("b1".into(), "b-refresh".into()).await;
                    Ok(deleted())
                },
                |lock| renew(&api, lock),
            )
            .await;
        assert!(matches!(outcome, Err(ApiError::SessionReplaced)));
        assert_eq!(api.access_token_value().await.as_deref(), Some("b1"));

        let api = signed_in().await;
        let outcome = api
            .send_deletion(
                false,
                |_| async {
                    api.clear_tokens().await;
                    Ok(deleted())
                },
                |lock| renew(&api, lock),
            )
            .await;
        assert!(matches!(outcome, Ok(GdprDeleteOutcome::Deleted(_))));
    }

    /// The wiring: both go out through `send_deletion` and nowhere else, each
    /// with the token it is given.
    #[test]
    fn every_deletion_goes_through_send_deletion() {
        const SOURCE: &str = include_str!("client.rs");
        let code = &SOURCE[..SOURCE.find("mod control_plane_hosts_tests").unwrap()];
        let fn_body = |signature: &str| {
            let body = &code[code.find(signature).expect(signature)..];
            &body[..body.find("\n    }").expect("end of fn")]
        };
        for (signature, send) in [
            (
                "pub async fn delete_account(",
                "self.send_deletion(unconfirmed_before,|token|self.send_gdpr_delete(token,&body,around_the_tunnel),",
            ),
            (
                "pub async fn request_deletion_hold(",
                "self.send_deletion(false,|token|self.send_gdpr_delete(token,&body,None),",
            ),
        ] {
            let body: String = fn_body(signature).split_whitespace().collect();
            assert!(body.contains(send), "{signature}");
        }
        assert_eq!(code.matches(".send_gdpr_delete(").count(), 2);
        assert!(!fn_body("async fn send_gdpr_delete(").contains("access_token.read()"));
    }
}

/// The client against a server on 127.0.0.1 that answers from a script and
/// writes down what it was sent. Nothing here reaches beyond this machine, and
/// no answer of a script renews a session, so nothing reaches the keystore.
#[cfg(test)]
pub(crate) mod scripted {
    use super::*;
    use crate::api::connections::{counting::plain, NetworkPath};
    pub(crate) use crate::api::sign_out::{test_jwt, unix_now};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// `METHOD /path` of one request, and the bearer token it carried.
    pub(crate) type Sent = (String, Option<String>);

    pub(crate) struct Server {
        pub(crate) api: BirdoApi,
        sent: Arc<Mutex<Vec<Sent>>>,
    }

    /// The client with `server`, a test's own on 127.0.0.1, in place of ours.
    pub(crate) fn api_at(server: String) -> BirdoApi {
        static PATH: NetworkPath = NetworkPath::new();
        let mut api = BirdoApi::new();
        api.client = HttpClient::Shared(PathClient::on(&PATH, plain));
        api.test_server = Some(server);
        api
    }

    impl Server {
        /// Answers the first request with the first of `answers`, a status and
        /// a body, and so on. One more than there are answers gets a 500.
        pub(crate) async fn start(answers: &'static [(u16, &'static str)]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = api_at(format!("http://{}", listener.local_addr().unwrap()));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&sent);
            tokio::spawn(async move {
                let mut answers = answers.iter();
                while let Ok((mut socket, _)) = listener.accept().await {
                    let Some(request) = read(&mut socket).await else {
                        continue;
                    };
                    log.lock().unwrap().push(request);
                    let (status, body) = answers.next().unwrap_or(&(500, ""));
                    let answer = format!(
                        "HTTP/1.1 {status} x\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                }
            });
            Self { api, sent }
        }

        pub(crate) fn sent(&self) -> Vec<Sent> {
            self.sent.lock().unwrap().clone()
        }

        /// Waits until `wanted` requests have arrived.
        pub(crate) async fn is_asked(&self, wanted: usize) {
            tokio::time::timeout(Duration::from_secs(10), async {
                while self.sent().len() < wanted {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{:?}, not {wanted}", self.sent()));
        }

        /// Somebody signs in, and `access` is their token.
        pub(crate) async fn is_signed_in_to(&self, access: &str) {
            let refresh = format!("{access}-refresh");
            self.api.put_tokens(access.into(), refresh, true).await;
        }

        /// What comes of `asked`, a request of the session `first`, when
        /// `next` signs in before the app has acted on the answer to it.
        pub(crate) async fn while_next_signs_in<T>(
            &self,
            asked: impl std::future::Future<Output = T>,
        ) -> T {
            let api = &self.api;
            api.set_tokens("first".into(), "first-refresh".into()).await;
            // A 401 waits for this lock before anything is made of it.
            let renewing = api.refresh_lock.lock().await;
            let next = async {
                self.is_asked(1).await;
                self.is_signed_in_to("next").await;
                drop(renewing);
            };
            tokio::join!(asked, next).0
        }
    }

    /// One whole request, its body included.
    async fn read(socket: &mut TcpStream) -> Option<Sent> {
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = socket.read(&mut chunk).await.ok().filter(|n| *n > 0)?;
            request.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&request);
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let header = |name: &str| {
                head.lines()
                    .filter_map(|line| line.split_once(": "))
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.to_owned())
            };
            let length = header("content-length").map_or(0, |n| n.parse().unwrap());
            if body.len() < length {
                continue;
            }
            let line = head.lines().next()?.trim_end_matches(" HTTP/1.1");
            let bearer = header("authorization")
                .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned));
            return Some((line.to_owned(), bearer));
        }
    }

    fn sent(line: &str, bearer: Option<&str>) -> Sent {
        (line.to_owned(), bearer.map(str::to_owned))
    }

    /// The JWT guard's own answer to an access token that has run out.
    pub(crate) const EXPIRED: (u16, &str) = (401, r#"{"statusCode":401,"message":"Unauthorized"}"#);

    const WRONG_PASSWORD: (u16, &str) = (
        401,
        r#"{"statusCode":401,"message":"Invalid email or password"}"#,
    );

    /// An access token lasts an hour. The 401 after it asks for a new one with
    /// the refresh token; only the server's refusal of THAT ends the session.
    /// Here the refresh is answered with a 503: the session survives it.
    #[tokio::test]
    async fn a_401_asks_for_a_new_access_token() {
        let server = Server::start(&[EXPIRED, (503, "")]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        let failed = api.disconnect_vpn("key-1").await.unwrap_err();
        assert!(!matches!(failed, ApiError::Unauthorized), "{failed:?}");
        assert_eq!(
            server.sent(),
            [
                sent("DELETE /vpn/connections/key-1", Some("access")),
                sent("POST /auth/refresh", None),
            ]
        );
        assert!(api.refresh_token.read().await.is_some());
    }

    /// Without a refresh token the 401 is the answer, and nothing more is sent.
    #[tokio::test]
    async fn a_401_with_nothing_to_renew_it_with_is_the_answer() {
        let server = Server::start(&[EXPIRED]).await;
        let api = &server.api;
        *api.access_token.write().await = Some(Zeroizing::new("access".into()));
        let failed = api.disconnect_vpn("key-1").await.unwrap_err();
        assert!(matches!(failed, ApiError::Unauthorized), "{failed:?}");
        assert_eq!(server.sent().len(), 1);
    }

    /// The server takes a refresh token used twice for a stolen one and ends
    /// every session of the account. So a request that waited while another
    /// one renewed the session goes again with the new access token, and does
    /// not renew it a second time.
    #[tokio::test]
    async fn a_renewal_that_another_request_made_is_not_made_again() {
        let server = Server::start(&[EXPIRED, (200, "done")]).await;
        let api = server.api.clone();
        api.set_tokens("old".into(), "old-refresh".into()).await;
        let renewing = api.refresh_lock.lock().await;
        let asked = tokio::spawn({
            let api = api.clone();
            async move {
                api.post_proof_checked(api.sign_ins(), "/proof", &serde_json::json!({}))
                    .await
            }
        });
        server.is_asked(1).await;
        api.set_tokens("new".into(), "new-refresh".into()).await;
        drop(renewing);
        assert_eq!(asked.await.unwrap().unwrap(), "done");
        assert_eq!(
            server.sent(),
            [
                sent("POST /proof", Some("old")),
                sent("POST /proof", Some("new")),
            ]
        );
    }

    /// Somebody else has signed in by the time a request's 401 is answered.
    /// Their token does not send it again: it was not theirs.
    #[tokio::test]
    async fn a_request_does_not_go_again_for_the_next_sign_in() {
        let server = Server::start(&[EXPIRED, (200, "{}")]).await;
        let asked = server.api.disconnect_vpn("key-1");
        let failed = server.while_next_signs_in(asked).await.unwrap_err();
        assert!(matches!(failed, ApiError::SessionReplaced), "{failed:?}");
        assert_eq!(
            server.sent(),
            [sent("DELETE /vpn/connections/key-1", Some("first"))]
        );
    }

    /// The new access token can be refused as well: then this request renews
    /// the session in its turn.
    #[tokio::test]
    async fn a_token_that_another_request_renewed_can_run_out_too() {
        let server = Server::start(&[EXPIRED, EXPIRED, (503, "")]).await;
        let api = server.api.clone();
        api.set_tokens("old".into(), "old-refresh".into()).await;
        let renewing = api.refresh_lock.lock().await;
        let asked = tokio::spawn({
            let api = api.clone();
            async move { api.disconnect_vpn("key-1").await }
        });
        server.is_asked(1).await;
        api.set_tokens("new".into(), "new-refresh".into()).await;
        drop(renewing);
        let failed = asked.await.unwrap().unwrap_err();
        assert!(!matches!(failed, ApiError::Unauthorized), "{failed:?}");
        assert_eq!(
            server.sent(),
            [
                sent("DELETE /vpn/connections/key-1", Some("old")),
                sent("DELETE /vpn/connections/key-1", Some("new")),
                sent("POST /auth/refresh", None),
            ]
        );
    }

    /// A request that carries a proof renews the session as any other does.
    #[tokio::test]
    async fn a_proof_sent_with_an_old_token_asks_for_a_new_one() {
        let server = Server::start(&[EXPIRED, (503, "")]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        let failed = api
            .post_proof_checked(api.sign_ins(), "/proof", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(!matches!(failed, ApiError::Unauthorized), "{failed:?}");
        assert_eq!(
            server.sent(),
            [
                sent("POST /proof", Some("access")),
                sent("POST /auth/refresh", None),
            ]
        );
    }

    /// What belongs to an account is asked for with its token. A release that
    /// went without one left the device's slot taken.
    #[tokio::test]
    async fn what_belongs_to_the_account_carries_its_token() {
        let server = Server::start(&[(200, "{}"), (200, "{}")]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        api.disconnect_vpn("key-1").await.unwrap();
        api.delete_port_forward("forward-1").await.unwrap();
        assert_eq!(
            server.sent(),
            [
                sent("DELETE /vpn/connections/key-1", Some("access")),
                sent("DELETE /vpn/port-forwards/forward-1", Some("access")),
            ]
        );
    }

    /// The connect limit of one server, as the API answers it.
    const BUSY_SERVER: (u16, &str) = (
        429,
        r#"{"statusCode":429,"message":"This server is busy. Please try again shortly or pick another location.","error":"TOO_MANY_REQUESTS","timestamp":"2026-12-24T09:00:00.000Z","path":"/vpn/connect"}"#,
    );

    /// MR-3654: only the server's sentence says that another location would
    /// work at once. Both connects keep it, and the next one is not held back. The same
    /// answer to any other request reads as before.
    #[tokio::test]
    async fn both_connects_keep_the_sentence_of_their_own_limits() {
        let server = Server::start(&[BUSY_SERVER; 4]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        let told = |error: ApiError| {
            serde_json::to_value(crate::commands::ipc_error::IpcError::from_api(&error)).unwrap()
        };
        let one = build_connect_request("a", "d", None, None, None, None, None, false, None);
        let pair =
            build_multi_hop_request("a", "b", "d", "k", false, None, false, None, false, None);
        for refused in [
            api.post_connect_request(&one).await.map(drop),
            api.post_connect_request(&one).await.map(drop),
            api.post_multi_hop_request(&pair).await.map(drop),
        ] {
            let told = told(refused.unwrap_err());
            let sentence =
                "This server is busy. Please try again shortly or pick another location.";
            assert_eq!(told["message"], sentence);
            assert_eq!(told["server_sentence"], sentence);
            assert_eq!(told["code"], "rate_limited");
        }
        let told = told(api.disconnect_vpn("key-1").await.unwrap_err());
        assert_eq!(told["message"], "Too many attempts. Please wait a moment.");
        assert!(told.get("server_sentence").is_none(), "{told}");
        assert_eq!(
            server.sent(),
            [
                sent("POST /vpn/connect", Some("access")),
                sent("POST /vpn/connect", Some("access")),
                sent("POST /vpn/multi-hop/connect", Some("access")),
                sent("DELETE /vpn/connections/key-1", Some("access")),
            ]
        );
    }

    /// The same for all that the app reads for the account, and for a connect
    /// over two servers. What comes back does not matter here.
    #[tokio::test]
    async fn every_read_for_the_account_carries_its_token() {
        let server = Server::start(&[(200, "{}"); 9]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        let _ = api.get_profile().await;
        let _ = api.get_subscription().await;
        let _ = api.get_usage_stats().await;
        let _ = api.get_servers().await;
        let _ = api.get_multi_hop_routes().await;
        let _ = api.get_port_forwards().await;
        let _ = api.deletion_preflight().await;
        let _ = api.export_user_data().await;
        let _ = api
            .connect_multi_hop(
                "entry", "exit", "device", "key", false, None, false, None, false, None,
            )
            .await;
        let sent = server.sent();
        assert!(sent.len() >= 9, "{sent:?}");
        for (line, bearer) in &sent {
            assert_eq!(bearer.as_deref(), Some("access"), "{line}");
        }
    }

    /// A deletion with a wrong password: the server's refusal is the answer.
    /// It is sent once, nothing is renewed, and the user stays signed in, so
    /// the right password can follow. The command ends the VPN session only
    /// after an `Ok` from here
    /// (`deletion_disconnects_only_after_the_server_confirmed`).
    #[tokio::test]
    async fn a_wrong_password_deletes_nothing_and_ends_nothing() {
        const REFUSED: (u16, &str) = (
            401,
            r#"{"statusCode":401,"message":"Incorrect password","error":"Unauthorized","details":{"stepUp":["password"]}}"#,
        );
        let server = Server::start(&[REFUSED, (200, r#"{"success":true}"#)]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        let refused = api.delete_account("wrong", None, None, None, None).await;
        assert!(
            matches!(&refused, Err(ApiError::Rejected { status: 401, message })
                if message == "Incorrect password"),
            "{refused:?}"
        );
        let deletion = sent("DELETE /api/v1/gdpr/delete", Some("access"));
        assert_eq!(server.sent(), std::slice::from_ref(&deletion));
        assert!(api.is_authenticated().await);
        assert!(api.refresh_token.read().await.is_some());

        let deleted = api.delete_account("right", None, None, None, None).await;
        assert!(
            matches!(&deleted, Ok(AccountDeletion::Deleted(_))),
            "{deleted:?}"
        );
        assert_eq!(server.sent(), [deletion.clone(), deletion]);
        assert!(!api.is_authenticated().await);
    }

    /// A sign-in has no token yet: it is sent without one, once.
    #[tokio::test]
    async fn a_sign_in_needs_no_token() {
        let server = Server::start(&[WRONG_PASSWORD, WRONG_PASSWORD]).await;
        let cancel = || Arc::new(AtomicBool::new(false));
        let quiet = || Arc::new(|_: u32, _: u64| {});
        let failed = server
            .api
            .login("u@example.com", "wrong", cancel(), quiet())
            .await
            .unwrap_err();
        assert!(matches!(failed, ApiError::Unauthorized), "{failed:?}");
        server
            .api
            .login_anonymous("0", None, "device", cancel(), quiet())
            .await
            .unwrap_err();
        assert_eq!(
            server.sent(),
            [
                sent("POST /auth/login/desktop", None),
                sent("POST /auth/login/anonymous", None),
            ]
        );
    }

    /// MR-2335: a pending deletion or change of the account can be taken back
    /// for a day. The answer says whether it was still there, and an id that
    /// cannot be one is not sent.
    #[tokio::test]
    async fn a_pending_change_can_be_taken_back() {
        const GONE: (u16, &str) = (404, r#"{"error":"pending_change_not_found"}"#);
        let server = Server::start(&[(200, "{}"), GONE]).await;
        let api = &server.api;
        api.set_tokens("access".into(), "refresh".into()).await;
        assert!(api.cancel_pending_change("own-1").await.unwrap());
        assert!(!api.cancel_pending_change("own-1").await.unwrap());
        api.cancel_pending_change("../me").await.unwrap_err();
        let cancelled = sent("POST /auth/pending-changes/own-1/cancel", Some("access"));
        assert_eq!(server.sent(), [cancelled.clone(), cancelled]);
    }

    /// MR-2613 (D-6): the session a refresh renewed after its Sign Out is
    /// ended on the server, by a task nobody waits for.
    #[tokio::test]
    async fn a_session_renewed_after_its_sign_out_is_ended() {
        let server = Server::start(&[(200, "{}")]).await;
        server
            .api
            .revoke_late_rotation(Zeroizing::new("late".to_owned()));
        server.is_asked(1).await;
        assert_eq!(server.sent(), [sent("POST /auth/logout", None)]);
    }
}
