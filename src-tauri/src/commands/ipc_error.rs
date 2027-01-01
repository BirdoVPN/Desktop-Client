//! The typed error every connection-facing IPC command returns (IPC contract v2, §2).
//!
//! WHY THIS EXISTS (W1-024). Errors used to cross IPC as free-form strings and
//! the UI classified them by substring, in order. That gave wrong advice — a
//! route failure ("Failed to start tunnel: … routing loop") contains "tunnel",
//! so users were told to reinstall the Wintun driver — and it coupled UI
//! behaviour to the exact wording of Rust messages. The UI now maps `code` to
//! its canonical copy and treats `message` as secondary detail.
//!
//! ONE PLACE maps backend, HTTP and transport failures to codes:
//! [`IpcError::from_api`] for everything the control plane returns and
//! [`IpcError::from_tunnel_failure`] for the tunnel stage. Every other site
//! builds an error with an explicit code.

use serde::Serialize;

use crate::api::error::StepUpKind;
use crate::api::ApiError;

/// Stable, snake_case error codes. Extend only by ADDING codes: the UI keys
/// its copy on them, and an unknown code falls back to `unknown` there.
///
/// The sign-in commands answer a refusal with `Ok(LoginResponse)` and put the
/// code in its `code` field (`invalid_credentials`, `two_factor_required`,
/// `two_factor_invalid`, …); every other command returns it as the `Err`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    NetworkOffline,
    ServerUnreachable,
    ServerUnavailable,
    SessionExpired,
    Revoked,
    /// MR-2333: the heartbeat said `evicted`: a newer connection on the
    /// account (another device) took this session's slot. Like `revoked` the
    /// session is over and is NEVER re-dialled automatically (that would evict
    /// the other device back); its own code so the UI can say what happened
    /// instead of "Connection has been revoked".
    Evicted,
    /// The server has no record of this session and gives no reason
    /// (heartbeat `not_found`, or a reply without a `reason`), or its
    /// housekeeping released the key again with the quiet rebuild spent
    /// (`reaped`). The session is over and is not re-dialled by itself, like
    /// `revoked`. Nobody is known to have ended it: the UI says only that the
    /// connection has ended, and the always-on kill switch keeps its block
    /// (`reconnect_policy::server_ended`).
    SessionLost,
    /// The Free plan's monthly allowance is used up and the server ended the
    /// session (heartbeat `reason: "quota_exceeded"`, birdo-web #590).
    QuotaExceeded,
    DeviceLimit,
    SubscriptionRequired,
    /// MR-3510: a Multi-Hop connect refused over the plan
    /// (`refusalReason: "plan"`): the plan has no Multi-Hop, or not one of the
    /// two servers. Its own code because upgrading is not the only way out:
    /// with Multi-Hop off the app connects to one server. A hard refusal, like
    /// `subscription_required`.
    MultiHopNotInPlan,
    /// A Multi-Hop connect whose two servers are in one country. The
    /// server gives no reason for that refusal, only a sentence, which nothing
    /// here reads: the app knows it from the server list
    /// ([`IpcError::multi_hop_refused`]).
    MultiHopSameCountry,
    /// A change of only the exit of a live Multi-Hop route
    /// (`rebuildRefused: "same-entry-exit-change"`). The server has changed
    /// nothing and the old route works on; it takes the new one after a
    /// Disconnect.
    MultiHopExitChange,
    UpgradeRequired,
    RateLimited,
    InvalidCredentials,
    TwoFactorRequired,
    TwoFactorInvalid,
    /// MR-179: the deletion step-up (owner 2026-11-13). The dialog asks for the
    /// anonymous account's 24-digit number / the e-mailed code, or says the one
    /// typed was wrong. Not hard refusals: the next attempt, with the proof,
    /// can succeed.
    AccountNumberRequired,
    AccountNumberInvalid,
    EmailCodeRequired,
    EmailCodeInvalid,
    /// An Apple account with no e-mail address must re-sign in with Apple,
    /// which only the iOS app does. Not retryable here.
    AppleReauthRequired,
    /// MR-2335: the 24-hour deletion hold was refused (409 `hold_unavailable`:
    /// switched off, or not tied to this session), or one is already waiting
    /// and the answer did not say which. Nothing was deleted. The UI shows the
    /// server's sentence, which says which.
    HoldUnavailable,
    /// MR-2335: 403 `step_up_no_factor`: this account cannot be verified for an
    /// in-app deletion; support can delete it. Not retryable.
    StepUpNoFactor,
    /// MR-2335: 503 `step_up_unavailable`: the check could not run just now and
    /// nothing was deleted or put on hold. Retryable.
    StepUpUnavailable,
    CertPinFailed,
    /// MR-2548: the server's certificate is not from an authority this app
    /// trusts (WebPKI's `UnknownIssuer`): something on the network or the
    /// computer (antivirus HTTPS scanning, an office proxy) is intercepting
    /// secure connections. Retryable: it can pass on another network.
    TlsIntercepted,
    /// MR-3169: a 403 the API did not write (`ApiError::Forbidden`): the
    /// network in front of it refused the request. It says nothing about the
    /// plan. Retryable: it passes by itself or on another network, so
    /// auto-reconnect goes on.
    RequestBlocked,
    /// MR-3169: the API blocks this network's address for a while after a
    /// flood (403 `details.code: "address_blocked"`). Everybody behind a
    /// shared address meets it, so it is nothing the account did and no plan.
    /// Retryable: the block ends by itself.
    AddressBlocked,
    StealthFailed,
    PqFailed,
    /// MR-2417: the server's BirdoPQ key-confirmation tag (`pqKeyConfirmTag`)
    /// does not match the key this client derived, so client and server do
    /// not agree on the post-quantum key. No PSK was derived and none is
    /// used. Its own code so the UI says what happened ("security handshake
    /// mismatch": update, then contact support) instead of `pq_failed`'s
    /// "try again" or the "try another location" a handshake that never
    /// completes used to show. A retry meets the same mismatch, so it is a
    /// hard refusal and auto-reconnect stops on it.
    PqKeyMismatch,
    KillswitchFailed,
    AdapterFailed,
    NotElevated,
    Cancelled,
    ServerError,
    /// The settings file cannot be verified right now (its signing key is
    /// unreadable), so a save was refused rather than written over it. The UI
    /// offers `reset_settings`.
    SettingsUnverified,
    /// macOS and Linux: the settings are in a folder a start as root made its
    /// own, so this start, which is not root, can neither read nor save them.
    /// The UI says so and offers no reset. Not retryable.
    SettingsAdminOwned,
    /// The server's attestation policy refused this build (403 `error:
    /// "client_attestation_required"`, MR-1944). It used to read as
    /// `subscription_required`, whose "upgrade your plan" cannot help. The
    /// same build is refused the same way every time, so it is a hard
    /// refusal: no automatic retry.
    ClientAttestationRequired,
    /// Quick Connect (the tray's, which needs no window) while the consent
    /// text the user accepted is older than this build's (MR-1607,
    /// `commands::consent`). Accepting it is the way out, so asking again
    /// unchanged cannot succeed.
    ConsentRequired,
    /// `/vpn/connect` refused with `refusalReason: "account_restricted"`: new
    /// free-plan connections on this account are paused until a time the
    /// server names (a device-limit conflict continued past its notice). A
    /// retry is refused the same way until then, so it is a hard refusal.
    AccountRestricted,
    /// Creating an account is refused for the country this request came from
    /// (403 `details.code: "registration_country_not_allowed"`). The UI shows
    /// the server's sentence; "upgrade your plan" and "try again" cannot help.
    RegistrationNotAllowed,
    /// Sign-in refused because the e-mail address was never verified (403
    /// `details.code: "email_not_verified"`, MR-2210). Retrying cannot help.
    EmailNotVerified,
    /// MR-2672, `redeem_voucher` only: the server refused the code itself
    /// (birdo-web `VouchersService.redeem`: not found, expired, already
    /// redeemed, a plan it cannot apply, or a subscription that changed while
    /// it was applied). `message` is the command's own sentence for which
    /// one, and the dialog shows it. By status alone a 404, 409 or 410 read
    /// as `server_unavailable`, "try another location". Not retryable, except
    /// a subscription that changed (its `retryable` says so).
    VoucherRefused,
    /// This computer would not send the handshake: a firewall, a security
    /// program or a policy here forbids UDP to the relay. Never said of a block
    /// of our own ([`IpcError::from_tunnel_failure_under`]). Its own code because
    /// "try another location" cannot help, and neither can a reinstall.
    /// Retryable: it can pass once BirdoVPN is allowed there.
    ConnectionBlocked,
    Unknown,
}

impl IpcErrorCode {
    /// Whether repeating the same action, unchanged, can succeed. This is the
    /// default for `IpcError::retryable`; the UI uses it to decide whether to
    /// offer "Try again" at all.
    pub fn retryable(self) -> bool {
        !matches!(
            self,
            IpcErrorCode::SessionExpired
                | IpcErrorCode::Revoked
                | IpcErrorCode::Evicted
                | IpcErrorCode::SessionLost
                | IpcErrorCode::QuotaExceeded
                | IpcErrorCode::DeviceLimit
                | IpcErrorCode::SubscriptionRequired
                | IpcErrorCode::MultiHopNotInPlan
                | IpcErrorCode::MultiHopSameCountry
                | IpcErrorCode::MultiHopExitChange
                | IpcErrorCode::UpgradeRequired
                | IpcErrorCode::ClientAttestationRequired
                | IpcErrorCode::InvalidCredentials
                | IpcErrorCode::NotElevated
                | IpcErrorCode::Cancelled
                | IpcErrorCode::ConsentRequired
                | IpcErrorCode::AccountRestricted
                | IpcErrorCode::RegistrationNotAllowed
                | IpcErrorCode::AppleReauthRequired
                | IpcErrorCode::HoldUnavailable
                | IpcErrorCode::StepUpNoFactor
                | IpcErrorCode::EmailNotVerified
                | IpcErrorCode::PqKeyMismatch
                | IpcErrorCode::VoucherRefused
                | IpcErrorCode::SettingsAdminOwned
        )
    }

    /// A refusal no automatic retry can overcome. Auto-reconnect stops on the
    /// FIRST one instead of spending its budget re-asking a backend that has
    /// already said no (contract §3.4: nothing loops silently).
    pub fn is_hard_refusal(self) -> bool {
        matches!(
            self,
            IpcErrorCode::SessionExpired
                | IpcErrorCode::Revoked
                | IpcErrorCode::Evicted
                | IpcErrorCode::SessionLost
                | IpcErrorCode::QuotaExceeded
                | IpcErrorCode::DeviceLimit
                | IpcErrorCode::SubscriptionRequired
                | IpcErrorCode::MultiHopNotInPlan
                | IpcErrorCode::MultiHopSameCountry
                | IpcErrorCode::MultiHopExitChange
                | IpcErrorCode::UpgradeRequired
                | IpcErrorCode::ClientAttestationRequired
                | IpcErrorCode::NotElevated
                | IpcErrorCode::AccountRestricted
                | IpcErrorCode::PqKeyMismatch
        )
    }
}

/// How the establish-time WireGuard handshake failed. Internal only: it picks
/// the Adaptive Transport `fallbackReason` wire value and never crosses IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailure {
    /// No answer inside the receive window: the network silently ate it.
    NoResponse,
    /// The receive itself failed (ICMP unreachable, reset): actively refused.
    Refused,
    /// This computer refused to send it: a firewall or a policy here, or no
    /// route. The transport is blocked, but not by the server.
    NotSent,
}

/// `{ code, message, retryable, retry_after_secs }` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IpcError {
    pub code: IpcErrorCode,
    /// A user-safe English sentence. Always passed through `sanitize_always`,
    /// so no address, key or token can reach the renderer through it.
    pub message: String,
    pub retryable: bool,
    pub retry_after_secs: Option<u64>,
    /// Settings reapply only (REVIEW-WIN4-004): the previous settings were
    /// saved back before this failure, so the UI re-reads them. Absent from
    /// the wire unless set: a refused restore saved nothing, and re-reading
    /// would hydrate defaults the next save writes over the user's file.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub settings_restored: bool,
    #[serde(skip)]
    pub transport: Option<TransportFailure>,
    /// Internal only: the backend did not grant the stealth transport the
    /// Adaptive Transport asked for ([`IpcError::stealth_not_granted`]). The
    /// SERVER did not serve, unlike a failure of the local Stealth helper,
    /// so the relay retry may move the connect (MR-2514, review L5 of #470).
    #[serde(skip)]
    pub stealth_not_granted: bool,
    /// `account_restricted` only: when it ends and where to ask for a review,
    /// both already checked (`Restriction::from_wire`). Absent from the wire
    /// otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restriction: Option<Restriction>,
    /// `rate_limited` only, for a connect over a limit of its own (MR-3654):
    /// the server's sentence, which the UI shows in place of its own words.
    /// Not `message` alone: that one is on every rate limit, and a give-up
    /// puts words in front of it. Absent from the wire otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_sentence: Option<String>,
}

/// What the UI is shown beside an `account_restricted` refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Restriction {
    /// ISO-8601 server time at which the pause ends (shown, never parsed here).
    pub until: Option<String>,
    /// A path on the website (`/...`), never a full URL: the UI builds the link.
    pub appeal_path: Option<String>,
}

impl Restriction {
    /// The server's values, kept only if they have the shape the UI relies on:
    /// a short timestamp-like string, and a same-site absolute path. Anything
    /// else is dropped, so a value that cannot be shown or opened safely is
    /// simply absent and the refusal still reads from `message`.
    pub fn from_wire(wire: &crate::api::types::AccountRestriction) -> Self {
        let until = wire
            .until
            .as_deref()
            .filter(|u| {
                (10..=40).contains(&u.len())
                    && u.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+'))
            })
            .map(str::to_string);
        let appeal_path = wire.appeal_path.as_deref().and_then(site_path);
        Self { until, appeal_path }
    }
}

/// A path on the website the server named (`/dashboard/devices`), or `None`:
/// the UI builds the link, so only a plain same-site path may pass, never
/// `//host`, a scheme, a backslash, whitespace or something long.
pub fn site_path(path: &str) -> Option<String> {
    (path.len() <= 200
        && path.starts_with('/')
        && !path.starts_with("//")
        && path
            .chars()
            .all(|c| c.is_ascii_graphic() && c as u32 != 0x5c))
    .then(|| path.to_string())
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl IpcError {
    pub fn new(code: IpcErrorCode, message: impl AsRef<str>) -> Self {
        Self {
            code,
            // Always redacted, debug builds included: this text reaches the
            // renderer and whatever it shows or copies, not a local log.
            message: crate::utils::redact::sanitize_always(message.as_ref()),
            retryable: code.retryable(),
            retry_after_secs: None,
            settings_restored: false,
            transport: None,
            stealth_not_granted: false,
            restriction: None,
            server_sentence: None,
        }
    }

    pub fn cancelled() -> Self {
        Self::new(
            IpcErrorCode::Cancelled,
            "The connection attempt was cancelled.",
        )
    }

    /// The Adaptive Transport's stealth retry came back without the stealth
    /// transport: the BACKEND did not grant it for this server (a node with no
    /// Xray, or a grant it refused). Its own constructor, so the relay retry
    /// can tell it from a failure of the local Stealth helper (MR-2514,
    /// review L5 of #470).
    pub fn stealth_not_granted() -> Self {
        let mut error = Self::new(
            IpcErrorCode::StealthFailed,
            "This network blocks standard VPN traffic, and the server could not provide \
             Stealth Mode. Please try a different server.",
        );
        error.stealth_not_granted = true;
        error
    }

    /// MR-2417: the server's BirdoPQ key-confirmation tag did not match
    /// (`vpn::birdo_pq::KeyMismatch`). The sentence names no key, tag or
    /// address; the UI shows its own copy for the code.
    pub fn pq_key_mismatch() -> Self {
        Self::new(
            IpcErrorCode::PqKeyMismatch,
            "Security handshake mismatch: this app and the server derived different \
             quantum-protection keys, so BirdoVPN did not connect. Update BirdoVPN; if that \
             does not help, contact support.",
        )
    }

    pub fn not_elevated() -> Self {
        Self::new(
            IpcErrorCode::NotElevated,
            crate::utils::elevation::elevation_required_message(),
        )
    }

    pub fn session_expired() -> Self {
        Self::new(
            IpcErrorCode::SessionExpired,
            "Your session has expired. Sign in again.",
        )
    }

    pub fn unknown(message: impl AsRef<str>) -> Self {
        Self::new(IpcErrorCode::Unknown, message)
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    /// The single mapping from a control-plane failure to a code.
    pub fn from_api(error: &ApiError) -> Self {
        match error {
            ApiError::Network(_) => Self::new(
                IpcErrorCode::NetworkOffline,
                "Couldn't reach BirdoVPN. Check your internet connection.",
            ),
            // `SignedOut` is a refresh's answer and reaches a caller as
            // `Unauthorized`; the reason travels with `session-expired`.
            ApiError::NotAuthenticated | ApiError::Unauthorized | ApiError::SignedOut(_) => {
                Self::session_expired()
            }
            // Said to nobody, and it ends no session: the one that asked is
            // over, and the one signed in now did not ask.
            ApiError::SessionReplaced => Self::new(IpcErrorCode::Cancelled, error.to_string()),
            // MR-3169: not the API's answer, so nothing about the plan.
            ApiError::Forbidden => Self::new(
                IpcErrorCode::RequestBlocked,
                "Something between this computer and BirdoVPN refused the connection. Try again \
                 in a moment, or use a different network.",
            ),
            ApiError::AddressBlocked => Self::new(
                IpcErrorCode::AddressBlocked,
                // Shorter than the app's own words (errors.ts): `new` cuts a
                // message at 200 characters, and auto-reconnect's give-up
                // puts about 50 of its own in front of this one.
                "BirdoVPN has blocked this network's address for a while. On a shared network this \
                 can be somebody else. Try again later, or use a different network.",
            ),
            ApiError::NotFound => Self::new(
                IpcErrorCode::ServerUnavailable,
                "This server is no longer available.",
            ),
            // MR-1808: with the server's `Retry-After` when it sent one; the UI
            // then says how long to wait.
            ApiError::RateLimited { retry_after_secs } => {
                let err = Self::new(
                    IpcErrorCode::RateLimited,
                    "Too many attempts. Please wait a moment.",
                );
                match retry_after_secs {
                    Some(secs) => err.with_retry_after(*secs),
                    None => err,
                }
            }
            // MR-3654: the server's own words, whole or not at all. One that
            // `new` cut or cleaned (a host, a link, an address, a tag), or one
            // with a control character, is not shown: then it reads as every
            // other rate limit.
            ApiError::ConnectLimited(sentence) => {
                let mut err = Self::new(IpcErrorCode::RateLimited, sentence);
                if err.message != *sentence || sentence.chars().any(char::is_control) {
                    return Self::from_api(&ApiError::RateLimited {
                        retry_after_secs: None,
                    });
                }
                err.server_sentence = Some(sentence.clone());
                err
            }
            ApiError::UpgradeRequired(_) => {
                Self::new(IpcErrorCode::UpgradeRequired, error.to_string())
            }
            ApiError::ServerError(503) => Self::new(
                IpcErrorCode::ServerUnavailable,
                "This server is unavailable right now. Try another location.",
            ),
            ApiError::ServerError(_) | ApiError::Parse(_) => Self::new(
                IpcErrorCode::ServerError,
                "BirdoVPN had a problem answering. Please try again.",
            ),
            // MR-1808: a 5xx that named its wait is busy, not gone — the SAME
            // request after the wait (both dial paths honour it, as for the
            // two refusals below), never "try another location".
            ApiError::ServerBusy {
                retry_after_secs, ..
            } => Self::transient(
                "BirdoVPN is busy right now. Please try again in a moment.",
                Some(*retry_after_secs),
            ),
            // Answered by the API client's retry gate without being sent: the
            // user is told exactly what the server's own answer said.
            ApiError::Held {
                status: 429,
                retry_after_secs,
            } => Self::from_api(&ApiError::RateLimited {
                retry_after_secs: Some(*retry_after_secs),
            }),
            ApiError::Held {
                status,
                retry_after_secs,
            } => Self::from_api(&ApiError::ServerBusy {
                status: *status,
                retry_after_secs: *retry_after_secs,
            }),
            // MR-1944: its own words, not the plan copy a bare 403 gets.
            // Attestation is log-only on the server today, so this is rare;
            // the sentence says what helps without alarming anyone.
            ApiError::ClientAttestationRequired(_) => Self::new(
                IpcErrorCode::ClientAttestationRequired,
                "BirdoVPN couldn't verify this copy of the app. Install the latest version from \
                 birdo.app, then try again.",
            ),
            // The server's own words: nothing else says why this account
            // cannot be created. Empty only if the server sent no sentence.
            ApiError::RegistrationNotAllowed(message) if !message.is_empty() => {
                Self::new(IpcErrorCode::RegistrationNotAllowed, message)
            }
            ApiError::RegistrationNotAllowed(_) => Self::new(
                IpcErrorCode::RegistrationNotAllowed,
                "BirdoVPN cannot create new accounts from your country right now.",
            ),
            ApiError::EmailNotVerified => Self::new(
                IpcErrorCode::EmailNotVerified,
                "Please verify your email address first. Open birdo.app/verify-email to get a new link.",
            ),
            ApiError::CertificatePinningFailed(_) => {
                Self::new(IpcErrorCode::CertPinFailed, error.to_string())
            }
            ApiError::TlsIntercepted => Self::new(IpcErrorCode::TlsIntercepted, error.to_string()),
            // A sign-up proof of work the server refused twice: its sentence
            // ("The security check expired. Please try again.") is the advice.
            ApiError::PowRefused { message, .. } => Self::new(IpcErrorCode::ServerError, message),
            ApiError::Rejected { status, message } => Self::from_rejection(*status, message),
            ApiError::TwoFactorRequired(message) => {
                Self::new(IpcErrorCode::TwoFactorRequired, message)
            }
            ApiError::TwoFactorInvalid(message) => {
                Self::new(IpcErrorCode::TwoFactorInvalid, message)
            }
            ApiError::StepUp { kind, message } => Self::new(
                match kind {
                    StepUpKind::AccountNumberRequired => IpcErrorCode::AccountNumberRequired,
                    StepUpKind::AccountNumberInvalid => IpcErrorCode::AccountNumberInvalid,
                    StepUpKind::EmailCodeRequired => IpcErrorCode::EmailCodeRequired,
                    StepUpKind::EmailCodeInvalid => IpcErrorCode::EmailCodeInvalid,
                    StepUpKind::AppleReauth => IpcErrorCode::AppleReauthRequired,
                    StepUpKind::HoldUnavailable => IpcErrorCode::HoldUnavailable,
                    StepUpKind::NoFactor => IpcErrorCode::StepUpNoFactor,
                    StepUpKind::Unavailable => IpcErrorCode::StepUpUnavailable,
                },
                message,
            ),
            // MR-2335: `request_deletion_hold` reads the waiting hold from the
            // pending-change list; this is only what is left when it cannot.
            // The server's sentence ("A deletion is already on hold. Cancel it
            // first ...") is the explanation.
            ApiError::DeletionAlreadyOnHold(message) if !message.is_empty() => {
                Self::new(IpcErrorCode::HoldUnavailable, message)
            }
            ApiError::DeletionAlreadyOnHold(_) => Self::new(
                IpcErrorCode::HoldUnavailable,
                "A deletion is already on hold for this account.",
            ),
            // `cancel_pending_change` answers this itself (already gone).
            ApiError::PendingChangeNotFound => Self::new(
                IpcErrorCode::Unknown,
                "That change is no longer pending.",
            ),
            // MR-2672: retryable by nature (birdo-web #999): nothing was
            // applied, and the SAME request runs against the subscription as
            // it is now. `redeem_voucher` words it for the voucher dialog.
            ApiError::SubscriptionChanged => Self::transient(
                "Your subscription changed while this was being applied, so nothing was changed. \
                 Please try again.",
                None,
            ),
            // Review of #485, L1: retryable as well (MR-2424). Polar could
            // not say just now when the card subscription's period ends, and
            // nothing was applied.
            ApiError::PolarPeriodUnknown => Self::transient(
                "BirdoVPN couldn't check your card subscription just now, so nothing was \
                 changed. Please try again in a few minutes.",
                None,
            ),
            // Review of #485, L1: refused for as long as the card subscription
            // sets the plan (MR-1906); only the voucher route says it.
            ApiError::CardSubscriptionUpgrade => Self::new(
                IpcErrorCode::VoucherRefused,
                "Your card subscription sets your plan, so this wasn't applied.",
            ),
            // Retryable by nature: the check is down, the account was not refused.
            ApiError::QuotaCheckUnavailable { retry_after_secs } => Self::transient(
                "BirdoVPN couldn't check your plan's data allowance just now. Please try again \
                 in a moment.",
                *retry_after_secs,
            ),
            // MR-1639: retryable by nature too. The server rolled the peer back
            // rather than install it without its pre-shared key; the SAME
            // request (same Quantum Protection) succeeds once that temporary,
            // server-side condition clears. Not `server_unavailable`: its
            // advice, "try another location", cannot help — the condition
            // holds for every relay at once.
            ApiError::PskDeliveryUnavailable { retry_after_secs } => Self::transient(
                "BirdoVPN couldn't set up a secure connection to this server just now. Please \
                 try again in a moment.",
                *retry_after_secs,
            ),
            // MR-2057: retryable as well (birdo-web #711). The allocator failed
            // closed on a reservation it could not read; the SAME request
            // succeeds once that clears. Not `server_unavailable` either: the
            // server is fine, and "try another location" is not the advice.
            ApiError::TunnelAddressUnavailable { retry_after_secs } => Self::transient(
                "BirdoVPN couldn't assign your connection an address on this server just now. \
                 Please try again in a moment.",
                *retry_after_secs,
            ),
            // MR-1707: the number-replacement commands read the code
            // themselves; this is only the generic fallback.
            ApiError::AnonNumberRefused(_) => Self::new(
                IpcErrorCode::ServerError,
                "The account number could not be replaced right now.",
            ),
            ApiError::Unknown(message) => Self::unknown(message),
        }
    }

    /// A refusal the server marked retryable, with the wait it asked for
    /// (already clamped by `api::error::retry_after_secs`).
    fn transient(message: &str, retry_after_secs: Option<u64>) -> Self {
        let err = Self::new(IpcErrorCode::ServerError, message);
        match retry_after_secs {
            Some(secs) => err.with_retry_after(secs),
            None => err,
        }
    }

    /// How long the server asked this client to wait before sending the SAME
    /// request again: `Some` only for a retryable `server_error` that carries
    /// a wait, i.e. `quota_check_unavailable`, `psk_delivery_unavailable`
    /// (MR-1639), `tunnel_address_unavailable` (MR-2057) and a busy 5xx's
    /// `Retry-After` (MR-1808). A connect retries
    /// its request once after it (`session::attempt`); a rate limit is not
    /// retried there, the user is told how long to wait instead.
    pub fn server_asked_to_wait(&self) -> Option<std::time::Duration> {
        if self.code != IpcErrorCode::ServerError {
            return None;
        }
        self.retry_wait()
    }

    /// The wait any retryable error names before the SAME request may go out
    /// again — the ones above and a rate limit's `Retry-After` (MR-1808).
    /// Auto-reconnect never re-dials sooner (`ReconnectPolicy::decide`): a
    /// re-dial inside the wait would be refused again (or held by the API
    /// client's `retry_gate` without being sent) and only spend an attempt.
    /// The local sign-in limiters' waits never reach a dial path.
    pub fn retry_wait(&self) -> Option<std::time::Duration> {
        if !self.retryable {
            return None;
        }
        self.retry_after_secs.map(std::time::Duration::from_secs)
    }

    /// A non-2xx answer that carried the backend's own sentence. The status
    /// picks the code; the sentence stays as the (secondary) message, because
    /// it is usually the specific one ("Stealth mode requires an Operative or
    /// Sovereign subscription").
    fn from_rejection(status: u16, message: &str) -> Self {
        let code = match status {
            401 => IpcErrorCode::InvalidCredentials,
            402 => IpcErrorCode::SubscriptionRequired,
            403 | 409 if is_device_limit_message(message) => IpcErrorCode::DeviceLimit,
            403 => IpcErrorCode::SubscriptionRequired,
            404 | 409 | 410 | 503 => IpcErrorCode::ServerUnavailable,
            429 => IpcErrorCode::RateLimited,
            500..=599 => IpcErrorCode::ServerError,
            _ => IpcErrorCode::Unknown,
        };
        Self::new(code, message)
    }

    /// `/vpn/connect` answered 2xx with `success:false`: the backend refused
    /// THIS server (full, offline, removed), the device limit, the plan, or
    /// (`quotaExceeded`, birdo-web #590) the Free allowance.
    ///
    /// MR-139: the code is keyed on the refusal's `refusalReason` (contract
    /// `$defs/ConnectRefusal`), never on the wording, which is what Windows
    /// used to read the device limit from:
    ///
    /// | `refusalReason`                         | code                    |
    /// |-----------------------------------------|-------------------------|
    /// | `device_limit`                          | `device_limit`          |
    /// | `plan`                                  | `subscription_required` |
    /// | `quota_exceeded`                        | `quota_exceeded`        |
    /// | `server_capacity`, `server_unavailable` | `server_unavailable`    |
    /// | `account_restricted`                    | `account_restricted`    |
    ///
    /// A refusal without one (an older server) or with a value newer than
    /// this build is handled as before: the `quotaExceeded` flag, then the
    /// wording. A plan refusal used to read as "server unavailable", which is
    /// retryable and offers "try another location"; a re-dial asked again
    /// for a server the plan does not include until its budget ran out.
    ///
    /// The allowance is a hard refusal with the canonical copy, exactly as
    /// when the heartbeat brings it. It used to read as "server unavailable",
    /// which is retryable: the re-dial after an over-cap session was ended
    /// spent its whole budget, then held a lockdown block with the generic
    /// give-up text (REVIEW-WIN2-002).
    #[cfg(test)]
    pub fn connect_refused(
        message: &str,
        quota_exceeded: bool,
        refusal_reason: Option<&str>,
    ) -> Self {
        Self::connect_refused_with(message, quota_exceeded, refusal_reason, None)
    }

    /// [`Self::connect_refused`] with the refusal's `accountRestriction`, which
    /// `account_restricted` carries to the UI. `account_restricted` is keyed on
    /// `refusalReason` alone (the object only adds the time and the link), and
    /// it never overrides the allowance flag: a `quotaExceeded` answer is the
    /// allowance whatever else it says.
    pub fn connect_refused_with(
        message: &str,
        quota_exceeded: bool,
        refusal_reason: Option<&str>,
        restriction: Option<&crate::api::types::AccountRestriction>,
    ) -> Self {
        if quota_exceeded || refusal_reason == Some("quota_exceeded") {
            return crate::vpn::reconnect_policy::quota_exceeded_error();
        }
        let code = match refusal_reason {
            Some("device_limit") => IpcErrorCode::DeviceLimit,
            Some("plan") => IpcErrorCode::SubscriptionRequired,
            Some("server_capacity" | "server_unavailable") => IpcErrorCode::ServerUnavailable,
            Some("account_restricted") => IpcErrorCode::AccountRestricted,
            // Absent, or newer than this build: today's handling.
            _ if is_device_limit_message(message) => IpcErrorCode::DeviceLimit,
            _ => IpcErrorCode::ServerUnavailable,
        };
        let mut error = Self::new(code, message);
        if code == IpcErrorCode::AccountRestricted {
            error.restriction = restriction.map(Restriction::from_wire);
        }
        error
    }

    /// `/vpn/multi-hop/connect` refused the route from `entry_id` to `exit_id`:
    /// [`Self::connect_refused_with`], except for what is about the route. That
    /// has codes of its own, by the server's fields and never by its wording:
    ///   * "plan" (MR-3510);
    ///   * a rebuild with another exit behind the same entry;
    ///   * two servers in one country. The server names no reason for
    ///     it, so this goes by the lists the app has fetched
    ///     (`relay_retry::same_country`). A server that is offline, gone or
    ///     full is named as such, and stays so.
    pub fn multi_hop_refused(
        response: &crate::api::types::ConnectResponse,
        entry_id: &str,
        exit_id: &str,
    ) -> Self {
        let error = Self::connect_refused_with(
            response
                .message
                .as_deref()
                .unwrap_or("Multi-hop connection failed"),
            response.quota_exceeded,
            response.refusal_reason.as_deref(),
            response.account_restriction.as_ref(),
        );
        let code = match error.code {
            IpcErrorCode::SubscriptionRequired => IpcErrorCode::MultiHopNotInPlan,
            IpcErrorCode::ServerUnavailable => {
                let rebuild = response.rebuild_refused.as_deref();
                let named = matches!(
                    response.refusal_reason.as_deref(),
                    Some("server_capacity" | "server_unavailable")
                );
                if rebuild == Some(crate::api::types::SAME_ENTRY_EXIT_CHANGE) {
                    IpcErrorCode::MultiHopExitChange
                } else if rebuild.is_none()
                    && !named
                    && crate::vpn::relay_retry::same_country(entry_id, exit_id)
                {
                    IpcErrorCode::MultiHopSameCountry
                } else {
                    return error;
                }
            }
            _ => return error,
        };
        Self::new(code, &error.message)
    }

    /// The tunnel stage failed (`VpnManager::connect`). The only distinction
    /// the error text is trusted for is the establish-time handshake, whose
    /// four markers are load-bearing constants in `wireguard_new.rs`; every
    /// other failure at this stage is adapter, route or DNS setup.
    pub fn from_tunnel_failure(error: &str) -> Self {
        // P3-5: pf refusing to enforce our rules is the kill switch failing,
        // and says so — it used to read as "couldn't start the VPN network
        // adapter … reinstall BirdoVPN", which sends the user the wrong way.
        // N11: this also covers the IPv6 leak block, which is enforced with
        // the kill switch OFF, so the kill-switch copy then shows to a user who
        // turned it off. It is still the nearest true message (the same pf);
        // copy of its own needs a new IPC code, i.e. a contract change.
        if error.contains(crate::vpn::ERR_FIREWALL_NOT_ENFORCED) {
            return Self::new(
                IpcErrorCode::KillswitchFailed,
                "The firewall could not be enforced, so BirdoVPN did not connect.",
            );
        }
        let transport = if error.contains(crate::vpn::ERR_HANDSHAKE_NO_RESPONSE) {
            Some(TransportFailure::NoResponse)
        } else if error.contains(crate::vpn::ERR_HANDSHAKE_RECV) {
            Some(TransportFailure::Refused)
        } else if error.contains(crate::vpn::ERR_HANDSHAKE_BLOCKED)
            || error.contains(crate::vpn::ERR_HANDSHAKE_NO_ROUTE)
        {
            Some(TransportFailure::NotSent)
        } else {
            None
        };
        let mut err = match transport {
            // Nothing left this computer, so nothing is said about the server.
            Some(TransportFailure::NotSent)
                if error.contains(crate::vpn::ERR_HANDSHAKE_NO_ROUTE) =>
            {
                Self::new(
                    IpcErrorCode::NetworkOffline,
                    "There is no network route to this server. Check your internet connection.",
                )
            }
            Some(TransportFailure::NotSent) => Self::new(
                IpcErrorCode::ConnectionBlocked,
                "A firewall or security program on this computer blocked the connection.",
            ),
            Some(_) => Self::new(
                IpcErrorCode::ServerUnreachable,
                "Couldn't establish a secure tunnel to this server. Try another location.",
            ),
            None => Self::new(
                IpcErrorCode::AdapterFailed,
                "The VPN network adapter could not be set up.",
            ),
        };
        err.transport = transport;
        err
    }

    /// [`Self::from_tunnel_failure`], for a tunnel built while a block of our
    /// own was in force or not (`our_block`: the kill switch's, or the hold of a
    /// server switch). With one in force, a handshake that a firewall here kept
    /// from leaving can have met ours, and the user must never be sent to look
    /// for somebody else's: it reads as the kill switch, as pf's refusal above
    /// does. The transport outcome stays, so the one Stealth Mode try is the same.
    pub fn from_tunnel_failure_under(error: &str, our_block: bool) -> Self {
        let err = Self::from_tunnel_failure(error);
        let firewall_here = error.contains(crate::vpn::ERR_HANDSHAKE_BLOCKED)
            || error.contains(crate::vpn::ERR_HANDSHAKE_NO_ROUTE_OR_PF);
        if !(our_block && firewall_here) {
            return err;
        }
        let mut ours = Self::new(
            IpcErrorCode::KillswitchFailed,
            "The kill switch did not let the new connection through.",
        );
        ours.transport = err.transport;
        ours
    }
}

/// Whether a backend refusal names the device limit. Read only where the
/// server sent no machine-readable code for it: a connect refusal without a
/// `refusalReason` (a server older than MR-139) and a 403/409 answer;
/// everything else is classified by HTTP status or by its code.
fn is_device_limit_message(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("device") && (m.contains("limit") || m.contains("maximum"))
}

impl From<ApiError> for IpcError {
    fn from(error: ApiError) -> Self {
        Self::from_api(&error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REVIEW-WIN4-004: `settings_restored` is on the wire only when set, so
    /// every other error keeps the contract shape.
    #[test]
    fn settings_restored_is_sent_only_when_set() {
        let mut error = IpcError::new(IpcErrorCode::ServerUnreachable, "x");
        let plain = serde_json::to_value(&error).unwrap();
        assert!(plain.get("settings_restored").is_none(), "{plain}");
        error.settings_restored = true;
        let marked = serde_json::to_value(&error).unwrap();
        assert_eq!(marked["settings_restored"], serde_json::json!(true));
    }

    #[test]
    fn serializes_to_the_contract_shape() {
        let err = IpcError::new(IpcErrorCode::RateLimited, "Slow down").with_retry_after(30);
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "code": "rate_limited",
                "message": "Slow down",
                "retryable": true,
                "retry_after_secs": 30
            })
        );
    }

    #[test]
    fn every_code_serializes_snake_case() {
        let pairs = [
            (IpcErrorCode::NetworkOffline, "network_offline"),
            (IpcErrorCode::ServerUnreachable, "server_unreachable"),
            (IpcErrorCode::ServerUnavailable, "server_unavailable"),
            (IpcErrorCode::SessionExpired, "session_expired"),
            (IpcErrorCode::Revoked, "revoked"),
            (IpcErrorCode::Evicted, "evicted"),
            (IpcErrorCode::SessionLost, "session_lost"),
            (IpcErrorCode::QuotaExceeded, "quota_exceeded"),
            (IpcErrorCode::DeviceLimit, "device_limit"),
            (IpcErrorCode::SubscriptionRequired, "subscription_required"),
            (IpcErrorCode::MultiHopNotInPlan, "multi_hop_not_in_plan"),
            (IpcErrorCode::MultiHopSameCountry, "multi_hop_same_country"),
            (IpcErrorCode::MultiHopExitChange, "multi_hop_exit_change"),
            (IpcErrorCode::UpgradeRequired, "upgrade_required"),
            (IpcErrorCode::RateLimited, "rate_limited"),
            (IpcErrorCode::InvalidCredentials, "invalid_credentials"),
            (IpcErrorCode::TwoFactorRequired, "two_factor_required"),
            (IpcErrorCode::TwoFactorInvalid, "two_factor_invalid"),
            (
                IpcErrorCode::AccountNumberRequired,
                "account_number_required",
            ),
            (IpcErrorCode::AccountNumberInvalid, "account_number_invalid"),
            (IpcErrorCode::EmailCodeRequired, "email_code_required"),
            (IpcErrorCode::EmailCodeInvalid, "email_code_invalid"),
            (IpcErrorCode::AppleReauthRequired, "apple_reauth_required"),
            (IpcErrorCode::HoldUnavailable, "hold_unavailable"),
            (IpcErrorCode::StepUpNoFactor, "step_up_no_factor"),
            (IpcErrorCode::StepUpUnavailable, "step_up_unavailable"),
            (IpcErrorCode::CertPinFailed, "cert_pin_failed"),
            (IpcErrorCode::TlsIntercepted, "tls_intercepted"),
            (IpcErrorCode::RequestBlocked, "request_blocked"),
            (IpcErrorCode::AddressBlocked, "address_blocked"),
            (IpcErrorCode::StealthFailed, "stealth_failed"),
            (IpcErrorCode::PqFailed, "pq_failed"),
            (IpcErrorCode::PqKeyMismatch, "pq_key_mismatch"),
            (IpcErrorCode::KillswitchFailed, "killswitch_failed"),
            (IpcErrorCode::AdapterFailed, "adapter_failed"),
            (IpcErrorCode::NotElevated, "not_elevated"),
            (IpcErrorCode::Cancelled, "cancelled"),
            (IpcErrorCode::ServerError, "server_error"),
            (IpcErrorCode::SettingsUnverified, "settings_unverified"),
            (IpcErrorCode::SettingsAdminOwned, "settings_admin_owned"),
            (
                IpcErrorCode::ClientAttestationRequired,
                "client_attestation_required",
            ),
            (IpcErrorCode::ConsentRequired, "consent_required"),
            (IpcErrorCode::AccountRestricted, "account_restricted"),
            (
                IpcErrorCode::RegistrationNotAllowed,
                "registration_not_allowed",
            ),
            (IpcErrorCode::EmailNotVerified, "email_not_verified"),
            (IpcErrorCode::VoucherRefused, "voucher_refused"),
            (IpcErrorCode::ConnectionBlocked, "connection_blocked"),
            (IpcErrorCode::Unknown, "unknown"),
        ];
        for (code, wire) in pairs {
            assert_eq!(serde_json::to_value(code).unwrap(), wire);
        }
    }

    #[test]
    fn the_message_is_sanitized() {
        let err = IpcError::unknown("relay 203.0.113.7 refused");
        assert!(!err.message.contains("203.0.113.7"), "{}", err.message);
    }

    #[test]
    fn api_errors_map_to_codes() {
        let cases = [
            (ApiError::Network("x".into()), IpcErrorCode::NetworkOffline),
            (ApiError::Unauthorized, IpcErrorCode::SessionExpired),
            (
                ApiError::SignedOut(crate::api::error::SignedOutReason::SessionLimit),
                IpcErrorCode::SessionExpired,
            ),
            (ApiError::NotAuthenticated, IpcErrorCode::SessionExpired),
            (ApiError::SessionReplaced, IpcErrorCode::Cancelled),
            (ApiError::Forbidden, IpcErrorCode::RequestBlocked),
            (ApiError::AddressBlocked, IpcErrorCode::AddressBlocked),
            (
                ApiError::Rejected {
                    status: 403,
                    message: "x".into(),
                },
                IpcErrorCode::SubscriptionRequired,
            ),
            (ApiError::NotFound, IpcErrorCode::ServerUnavailable),
            (
                ApiError::RateLimited {
                    retry_after_secs: None,
                },
                IpcErrorCode::RateLimited,
            ),
            (
                ApiError::ServerBusy {
                    status: 503,
                    retry_after_secs: 30,
                },
                IpcErrorCode::ServerError,
            ),
            (
                ApiError::ClientAttestationRequired("x".into()),
                IpcErrorCode::ClientAttestationRequired,
            ),
            (
                ApiError::Held {
                    status: 429,
                    retry_after_secs: 30,
                },
                IpcErrorCode::RateLimited,
            ),
            (
                ApiError::Held {
                    status: 503,
                    retry_after_secs: 30,
                },
                IpcErrorCode::ServerError,
            ),
            (ApiError::ServerError(502), IpcErrorCode::ServerError),
            (ApiError::ServerError(503), IpcErrorCode::ServerUnavailable),
            (ApiError::Parse("x".into()), IpcErrorCode::ServerError),
            (
                ApiError::CertificatePinningFailed("x".into()),
                IpcErrorCode::CertPinFailed,
            ),
            (ApiError::TlsIntercepted, IpcErrorCode::TlsIntercepted),
            (
                ApiError::UpgradeRequired(crate::api::upgrade_gate::RequiredUpdate {
                    required_version: None,
                    download_url: None,
                    message: None,
                }),
                IpcErrorCode::UpgradeRequired,
            ),
            (ApiError::Unknown("x".into()), IpcErrorCode::Unknown),
            (
                ApiError::TwoFactorRequired("x".into()),
                IpcErrorCode::TwoFactorRequired,
            ),
            (
                ApiError::TwoFactorInvalid("x".into()),
                IpcErrorCode::TwoFactorInvalid,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::AccountNumberRequired,
                    message: "x".into(),
                },
                IpcErrorCode::AccountNumberRequired,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::AccountNumberInvalid,
                    message: "x".into(),
                },
                IpcErrorCode::AccountNumberInvalid,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::EmailCodeRequired,
                    message: "x".into(),
                },
                IpcErrorCode::EmailCodeRequired,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::EmailCodeInvalid,
                    message: "x".into(),
                },
                IpcErrorCode::EmailCodeInvalid,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::AppleReauth,
                    message: "x".into(),
                },
                IpcErrorCode::AppleReauthRequired,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::HoldUnavailable,
                    message: "x".into(),
                },
                IpcErrorCode::HoldUnavailable,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::NoFactor,
                    message: "x".into(),
                },
                IpcErrorCode::StepUpNoFactor,
            ),
            (
                ApiError::StepUp {
                    kind: StepUpKind::Unavailable,
                    message: "x".into(),
                },
                IpcErrorCode::StepUpUnavailable,
            ),
            (
                ApiError::DeletionAlreadyOnHold("x".into()),
                IpcErrorCode::HoldUnavailable,
            ),
            (
                ApiError::DeletionAlreadyOnHold(String::new()),
                IpcErrorCode::HoldUnavailable,
            ),
            (ApiError::PendingChangeNotFound, IpcErrorCode::Unknown),
            (ApiError::SubscriptionChanged, IpcErrorCode::ServerError),
            (ApiError::PolarPeriodUnknown, IpcErrorCode::ServerError),
            (
                ApiError::CardSubscriptionUpgrade,
                IpcErrorCode::VoucherRefused,
            ),
            (
                ApiError::QuotaCheckUnavailable {
                    retry_after_secs: Some(30),
                },
                IpcErrorCode::ServerError,
            ),
            (
                ApiError::PskDeliveryUnavailable {
                    retry_after_secs: Some(30),
                },
                IpcErrorCode::ServerError,
            ),
            (
                ApiError::TunnelAddressUnavailable {
                    retry_after_secs: Some(15),
                },
                IpcErrorCode::ServerError,
            ),
        ];
        // Cases are named by index, not by `{api:?}`: an ApiError can carry what a
        // user typed, and CodeQL reads formatting it as cleartext logging.
        for (i, (api, code)) in cases.iter().enumerate() {
            assert_eq!(IpcError::from_api(api).code, *code, "case {i}");
        }
    }

    /// MR-2335: a hold that is switched off, or an account the app cannot
    /// verify, is refused the same way every time; a check that could not run
    /// is worth asking again. None of them is about a connection.
    #[test]
    fn deletion_hold_codes_say_whether_a_retry_can_help() {
        assert!(!IpcErrorCode::HoldUnavailable.retryable());
        assert!(!IpcErrorCode::StepUpNoFactor.retryable());
        assert!(IpcErrorCode::StepUpUnavailable.retryable());
        for code in [
            IpcErrorCode::HoldUnavailable,
            IpcErrorCode::StepUpNoFactor,
            IpcErrorCode::StepUpUnavailable,
        ] {
            assert!(!code.is_hard_refusal(), "{code:?}");
        }
        // The server's sentence is what the UI shows for a refused hold.
        let held = IpcError::from_api(&ApiError::StepUp {
            kind: StepUpKind::HoldUnavailable,
            message: "A delayed deletion is not available. Nothing was deleted.".into(),
        });
        assert_eq!(
            held.message,
            "A delayed deletion is not available. Nothing was deleted."
        );
    }

    #[test]
    fn rejections_map_by_status_and_keep_the_backend_sentence() {
        let rejected = |status, message: &str| ApiError::Rejected {
            status,
            message: message.to_string(),
        };
        let plan = IpcError::from_api(&rejected(
            403,
            "Stealth mode requires an Operative or Sovereign subscription",
        ));
        assert_eq!(plan.code, IpcErrorCode::SubscriptionRequired);
        assert!(plan.message.contains("Stealth mode requires"));

        assert_eq!(
            IpcError::from_api(&rejected(403, "Device limit reached for your plan")).code,
            IpcErrorCode::DeviceLimit
        );
        assert_eq!(
            IpcError::from_api(&rejected(409, "Maximum number of devices connected")).code,
            IpcErrorCode::DeviceLimit
        );
        assert_eq!(
            IpcError::from_api(&rejected(409, "Mesh identity conflict")).code,
            IpcErrorCode::ServerUnavailable
        );
        assert_eq!(
            IpcError::from_api(&rejected(401, "Incorrect password")).code,
            IpcErrorCode::InvalidCredentials
        );
        assert_eq!(
            IpcError::from_api(&rejected(429, "Slow down")).code,
            IpcErrorCode::RateLimited
        );
        assert_eq!(
            IpcError::from_api(&rejected(500, "boom")).code,
            IpcErrorCode::ServerError
        );
        assert_eq!(
            IpcError::from_api(&rejected(400, "bad")).code,
            IpcErrorCode::Unknown
        );
    }

    /// W1-024's own example: a route failure used to be shown as a Wintun
    /// driver problem. The tunnel stage is now classified by stage, not by
    /// words in the message.
    #[test]
    fn tunnel_failures_classify_by_stage_not_wording() {
        let route = IpcError::from_tunnel_failure(
            "Failed to start tunnel: Failed to add endpoint host route - VPN would create a \
             routing loop",
        );
        assert_eq!(route.code, IpcErrorCode::AdapterFailed);
        assert_eq!(route.transport, None);

        let silent = IpcError::from_tunnel_failure(&format!(
            "Failed to start tunnel: Handshake failed after 3 attempts: {}",
            crate::vpn::ERR_HANDSHAKE_NO_RESPONSE
        ));
        assert_eq!(silent.code, IpcErrorCode::ServerUnreachable);
        assert_eq!(silent.transport, Some(TransportFailure::NoResponse));

        let refused = IpcError::from_tunnel_failure(&format!(
            "{}: An existing connection was forcibly closed (os error 10054)",
            crate::vpn::ERR_HANDSHAKE_RECV
        ));
        assert_eq!(refused.code, IpcErrorCode::ServerUnreachable);
        assert_eq!(refused.transport, Some(TransportFailure::Refused));

        // Not sent by this computer: the code names the cause, not the server.
        for (marker, code) in [
            (
                crate::vpn::ERR_HANDSHAKE_BLOCKED,
                IpcErrorCode::ConnectionBlocked,
            ),
            (
                crate::vpn::ERR_HANDSHAKE_NO_ROUTE,
                IpcErrorCode::NetworkOffline,
            ),
        ] {
            let not_sent = IpcError::from_tunnel_failure(&format!(
                "Failed to start tunnel: {marker}: Failed to connect to endpoint: (os error 1)"
            ));
            assert_eq!(not_sent.code, code);
            assert_eq!(not_sent.transport, Some(TransportFailure::NotSent));
            assert!(not_sent.retryable && !not_sent.code.is_hard_refusal());
        }
    }

    /// While a block of our own is in force, a handshake that a firewall here
    /// kept from leaving is never blamed on another program: it is the kill
    /// switch. Every other failure reads the same with and without one.
    #[test]
    fn a_block_of_our_own_is_never_called_another_firewall() {
        let under = |cause: &str, our_block| {
            let text = format!("Failed to start tunnel: {cause}: Failed to send handshake: x");
            IpcError::from_tunnel_failure_under(&text, our_block)
        };
        for (marker, without) in [
            (
                crate::vpn::ERR_HANDSHAKE_BLOCKED,
                IpcErrorCode::ConnectionBlocked,
            ),
            (
                crate::vpn::ERR_HANDSHAKE_NO_ROUTE_OR_PF,
                IpcErrorCode::NetworkOffline,
            ),
        ] {
            assert_eq!(under(marker, false).code, without);
            let ours = under(marker, true);
            assert_eq!(ours.code, IpcErrorCode::KillswitchFailed);
            assert_eq!(ours.transport, Some(TransportFailure::NotSent));
            assert!(ours.retryable && !ours.code.is_hard_refusal());
        }
        for cause in [
            crate::vpn::ERR_HANDSHAKE_NO_ROUTE,
            crate::vpn::ERR_HANDSHAKE_NO_RESPONSE,
            crate::vpn::ERR_HANDSHAKE_RECV,
            crate::vpn::ERR_FIREWALL_NOT_ENFORCED,
            "Failed to create utun device: errno 1",
        ] {
            assert_eq!(under(cause, true), under(cause, false), "{cause}");
        }
    }

    /// P3-5: macOS connects now fail when pf cannot be enforced (the IPv6
    /// leak block, or the kill switch letting the new tunnel through). That
    /// is the kill switch, not the adapter, and the user must be told so.
    #[test]
    fn a_firewall_that_cannot_be_enforced_reads_as_the_kill_switch() {
        for cause in [
            "Failed to block IPv6 leaks: IPv6 leak block is not enforced: pf is not enabled",
            "The kill switch could not let the new tunnel through: the live block-all does \
             not permit the tunnel's interface utun17",
        ] {
            let err = IpcError::from_tunnel_failure(&format!(
                "{}: {cause}",
                crate::vpn::ERR_FIREWALL_NOT_ENFORCED
            ));
            assert_eq!(err.code, IpcErrorCode::KillswitchFailed, "{cause}");
            assert_eq!(err.transport, None);
        }
        // Everything else keeps its stage.
        let adapter = IpcError::from_tunnel_failure("Failed to create utun device: errno 1");
        assert_eq!(adapter.code, IpcErrorCode::AdapterFailed);
    }

    #[test]
    fn hard_refusals_are_exactly_the_ones_a_retry_cannot_fix() {
        for code in [
            IpcErrorCode::SessionExpired,
            IpcErrorCode::Revoked,
            IpcErrorCode::Evicted,
            IpcErrorCode::SessionLost,
            IpcErrorCode::QuotaExceeded,
            IpcErrorCode::DeviceLimit,
            IpcErrorCode::SubscriptionRequired,
            IpcErrorCode::MultiHopNotInPlan,
            IpcErrorCode::MultiHopSameCountry,
            IpcErrorCode::MultiHopExitChange,
            IpcErrorCode::UpgradeRequired,
            IpcErrorCode::ClientAttestationRequired,
            IpcErrorCode::NotElevated,
            IpcErrorCode::PqKeyMismatch,
        ] {
            assert!(code.is_hard_refusal(), "{code:?}");
            assert!(!code.retryable(), "{code:?}");
        }
        for code in [
            IpcErrorCode::ServerUnreachable,
            IpcErrorCode::NetworkOffline,
            IpcErrorCode::RequestBlocked,
            IpcErrorCode::AddressBlocked,
            IpcErrorCode::AdapterFailed,
            IpcErrorCode::StealthFailed,
            IpcErrorCode::KillswitchFailed,
            IpcErrorCode::ServerError,
            // MR-2417: a failed decapsulation may be worth a retry; a key
            // mismatch (above) is not.
            IpcErrorCode::PqFailed,
        ] {
            assert!(!code.is_hard_refusal(), "{code:?}");
        }
    }

    /// birdo-web #590: a Free connect while the allowance check is down is a
    /// retryable server error with the server's wait, never "this server is
    /// unavailable, try another location".
    #[test]
    fn an_unavailable_quota_check_is_retryable_with_its_wait() {
        let body = r#"{"statusCode":503,"error":"quota_check_unavailable","message":"Try again shortly","details":{"retryable":true,"retryAfterSeconds":30}}"#;
        let api = crate::api::BirdoApi::classify_error_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            body,
        );
        assert!(matches!(
            api,
            ApiError::QuotaCheckUnavailable {
                retry_after_secs: Some(30)
            }
        ));
        let err = IpcError::from_api(&api);
        assert_eq!(err.code, IpcErrorCode::ServerError);
        assert!(err.retryable);
        assert_eq!(err.retry_after_secs, Some(30));

        // Without `details`, still retryable, just without a wait.
        let bare = IpcError::from_api(&crate::api::BirdoApi::classify_error_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"quota_check_unavailable"}"#,
        ));
        assert_eq!(bare.code, IpcErrorCode::ServerError);
        assert!(bare.retryable);
        assert_eq!(bare.retry_after_secs, None);

        // Any other 503 maps as before.
        let other = crate::api::BirdoApi::classify_error_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "",
        );
        assert_eq!(
            IpcError::from_api(&other).code,
            IpcErrorCode::ServerUnavailable
        );
    }

    fn classify_503(body: &str) -> ApiError {
        crate::api::BirdoApi::classify_error_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            body,
        )
    }

    /// MR-1639: birdo-web's `psk_delivery_unavailable`, byte for byte as
    /// GlobalExceptionFilter writes it (vpn.controller.ts
    /// `rethrowPskDeliveryRefusal`; PskOverSshRefusedError.RETRY_AFTER_SECONDS
    /// = 30). It used to fall through to `Rejected { 503 }`, i.e.
    /// `server_unavailable` — "try another location" — when the server says
    /// "the same request, in 30 s".
    #[test]
    fn a_psk_delivery_refusal_is_retryable_with_its_wait() {
        let body = r#"{"statusCode":503,"message":"We could not set up a secure connection to this server just now. Please try again in a moment.","error":"psk_delivery_unavailable","timestamp":"2026-10-13T09:00:00.000Z","path":"/api/v1/vpn/connect","requestId":"req-1","details":{"retryable":true,"retryAfterSeconds":30}}"#;
        let api = classify_503(body);
        assert!(matches!(
            api,
            ApiError::PskDeliveryUnavailable {
                retry_after_secs: Some(30)
            }
        ));
        let err = IpcError::from_api(&api);
        assert_eq!(err.code, IpcErrorCode::ServerError);
        assert!(err.retryable);
        assert!(!err.code.is_hard_refusal());
        assert_eq!(err.retry_after_secs, Some(30));
        assert_eq!(
            err.server_asked_to_wait(),
            Some(std::time::Duration::from_secs(30))
        );
        assert!(err.message.contains("secure connection"), "{}", err.message);
        // Never read as a transport failure: no Adaptive Transport fallback
        // (a different transport) can follow it.
        assert_eq!(err.transport, None);
        assert_eq!(crate::commands::vpn::transport_fallback_reason(&err), None);
        // The wire shape the UI reads.
        let wire = serde_json::to_value(&err).unwrap();
        assert_eq!(wire["code"], "server_error");
        assert_eq!(wire["retryable"], true);
        assert_eq!(wire["retry_after_secs"], 30);

        // Without `retryAfterSeconds` (or without `details`): still the same
        // retryable refusal, just without a wait.
        for bare in [
            r#"{"statusCode":503,"message":"m","error":"psk_delivery_unavailable","details":{"retryable":true}}"#,
            r#"{"statusCode":503,"message":"m","error":"psk_delivery_unavailable"}"#,
            r#"{"error":"psk_delivery_unavailable","details":"not an object"}"#,
        ] {
            let api = classify_503(bare);
            assert!(
                matches!(
                    api,
                    ApiError::PskDeliveryUnavailable {
                        retry_after_secs: None
                    }
                ),
                "{bare}"
            );
            let err = IpcError::from_api(&api);
            assert_eq!(err.code, IpcErrorCode::ServerError, "{bare}");
            assert!(err.retryable, "{bare}");
            assert_eq!(err.retry_after_secs, None, "{bare}");
            assert_eq!(err.server_asked_to_wait(), None, "{bare}");
        }
    }

    /// MR-2057: birdo-web #711's `tunnel_address_unavailable`, byte for byte as
    /// GlobalExceptionFilter writes it (vpn.controller.ts
    /// `rethrowRetryableConnectRefusal`;
    /// TunnelAddressUnavailableError.RETRY_AFTER_SECONDS = 15). On main it fell
    /// through to `Rejected { 503 }`: `server_unavailable`, no wait, and so no
    /// retry of the connect and a re-dial on the plain backoff.
    #[test]
    fn a_tunnel_address_refusal_is_retryable_with_its_wait() {
        let body = r#"{"statusCode":503,"message":"We could not assign your connection an address on this server just now. Please try again in a moment.","error":"tunnel_address_unavailable","timestamp":"2026-10-15T09:00:00.000Z","path":"/api/v1/vpn/connect","requestId":"req-1","details":{"retryable":true,"retryAfterSeconds":15}}"#;
        let api = classify_503(body);
        assert!(matches!(
            api,
            ApiError::TunnelAddressUnavailable {
                retry_after_secs: Some(15)
            }
        ));
        let err = IpcError::from_api(&api);
        assert_eq!(err.code, IpcErrorCode::ServerError);
        assert!(err.retryable);
        assert!(!err.code.is_hard_refusal());
        assert_eq!(err.retry_after_secs, Some(15));
        assert_eq!(
            err.server_asked_to_wait(),
            Some(std::time::Duration::from_secs(15))
        );
        assert!(err.message.contains("address"), "{}", err.message);
        assert!(!err.message.contains("another location"), "{}", err.message);
        assert_eq!(err.transport, None);
        assert_eq!(crate::commands::vpn::transport_fallback_reason(&err), None);
        let wire = serde_json::to_value(&err).unwrap();
        assert_eq!(wire["code"], "server_error");
        assert_eq!(wire["retryable"], true);
        assert_eq!(wire["retry_after_secs"], 15);

        // The multi-hop connect sends the same refusal; without a wait it is
        // still retryable, and the clamp applies as for the other two.
        let bare = classify_503(
            r#"{"statusCode":503,"message":"m","error":"tunnel_address_unavailable"}"#,
        );
        assert!(matches!(
            bare,
            ApiError::TunnelAddressUnavailable {
                retry_after_secs: None
            }
        ));
        assert!(IpcError::from_api(&bare).retryable);
        assert!(matches!(
            classify_503(
                r#"{"error":"tunnel_address_unavailable","details":{"retryable":true,"retryAfterSeconds":86400}}"#
            ),
            ApiError::TunnelAddressUnavailable {
                retry_after_secs: Some(crate::api::error::RETRY_AFTER_MAX_SECS)
            }
        ));
    }

    fn classify_409(body: &str) -> ApiError {
        crate::api::BirdoApi::classify_error_response(reqwest::StatusCode::CONFLICT, body)
    }

    /// MR-2672: birdo-web #999's 409 `subscription_changed`, byte for byte as
    /// GlobalExceptionFilter writes it. `VouchersService.redeem` throws only
    /// the code, so Nest's generic `message` goes out. The subscription
    /// changed under every guarded write and nothing was applied: the SAME
    /// request is worth sending again. On main it was `Rejected { 409 }`:
    /// `server_unavailable`, carrying "Conflict Exception".
    #[test]
    fn a_subscription_that_changed_is_worth_the_same_request_again() {
        let body = r#"{"statusCode":409,"message":"Conflict Exception","error":"subscription_changed","timestamp":"2026-12-04T09:00:00.000Z","path":"/api/v1/vouchers/redeem","requestId":"req-1"}"#;
        let err = IpcError::from_api(&classify_409(body));
        assert_eq!(err.code, IpcErrorCode::ServerError);
        assert!(err.retryable);
        assert_eq!(err.retry_after_secs, None);
        assert!(err.message.contains("Please try again"), "{}", err.message);
        assert!(!err.message.contains("Exception"), "{}", err.message);
        assert!(!err.message.contains("another location"), "{}", err.message);

        // The route's other 409s keep the status mapping (the voucher command
        // words them), and the code means this only on a 409.
        for other in [
            r#"{"statusCode":409,"message":"Conflict Exception","error":"already_redeemed"}"#,
            r#"{"statusCode":409,"message":"Conflict Exception","error":"plan_downgrade"}"#,
        ] {
            let refused = classify_409(other);
            assert!(matches!(refused, ApiError::Rejected { status: 409, .. }));
        }
        let at_503 = r#"{"statusCode":503,"message":"m","error":"subscription_changed"}"#;
        let refused = classify_503(at_503);
        assert!(matches!(refused, ApiError::Rejected { status: 503, .. }));
    }

    /// Review of #485, L1: two more of the voucher route's 409s are typed, as
    /// `subscription_changed` is, so the dialog can say what they are: not a
    /// code used up. Polar could not say when the card subscription's period
    /// ends (MR-2424): worth a retry. The card subscription sets the plan
    /// (MR-1906): not while it runs. Each only on a 409; the dialog's own
    /// sentences are pinned in `commands::vouchers`.
    #[test]
    fn a_card_subscription_conflict_is_not_a_code_used_up() {
        let polar = r#"{"statusCode":409,"message":"m","error":"polar_period_unknown"}"#;
        let polar = classify_409(polar);
        assert!(matches!(polar, ApiError::PolarPeriodUnknown));
        let polar = IpcError::from_api(&polar);
        assert_eq!(polar.code, IpcErrorCode::ServerError);
        assert!(polar.retryable);
        let card = r#"{"statusCode":409,"message":"m","error":"card_subscription_upgrade"}"#;
        let card = classify_409(card);
        assert!(matches!(card, ApiError::CardSubscriptionUpgrade));
        let card = IpcError::from_api(&card);
        assert_eq!(card.code, IpcErrorCode::VoucherRefused);
        assert!(!card.retryable);
        for at_503 in [
            r#"{"statusCode":503,"message":"m","error":"polar_period_unknown"}"#,
            r#"{"statusCode":503,"message":"m","error":"card_subscription_upgrade"}"#,
        ] {
            let refused = classify_503(at_503);
            assert!(matches!(refused, ApiError::Rejected { status: 503, .. }));
        }
    }

    /// MR-1639: `retryAfterSeconds` is clamped to 1..=RETRY_AFTER_MAX_SECS, so
    /// no single answer can park a connect or a re-dial, nor make one spin.
    /// Anything that is not a non-negative number is no wait at all.
    #[test]
    fn the_server_wait_is_clamped() {
        use crate::api::error::RETRY_AFTER_MAX_SECS;
        let wait = |value: &str| {
            let body = format!(
                r#"{{"statusCode":503,"message":"m","error":"psk_delivery_unavailable","details":{{"retryable":true,"retryAfterSeconds":{value}}}}}"#
            );
            match classify_503(&body) {
                ApiError::PskDeliveryUnavailable { retry_after_secs } => retry_after_secs,
                other => panic!("{value}: {other:?}"),
            }
        };
        assert_eq!(wait("30"), Some(30));
        assert_eq!(wait("3600"), Some(RETRY_AFTER_MAX_SECS));
        assert_eq!(wait("18446744073709551615"), Some(RETRY_AFTER_MAX_SECS));
        assert_eq!(wait("1e300"), Some(RETRY_AFTER_MAX_SECS));
        assert_eq!(wait("0"), Some(1));
        assert_eq!(wait("12.2"), Some(13));
        assert_eq!(wait("-5"), None);
        assert_eq!(wait("\"30\""), None);
        assert_eq!(wait("null"), None);
        assert_eq!(wait("true"), None);
        assert_eq!(RETRY_AFTER_MAX_SECS, 60);
        // The allowance check is read through the same clamp.
        assert!(matches!(
            classify_503(
                r#"{"error":"quota_check_unavailable","details":{"retryable":true,"retryAfterSeconds":86400}}"#
            ),
            ApiError::QuotaCheckUnavailable {
                retry_after_secs: Some(RETRY_AFTER_MAX_SECS)
            }
        ));
    }

    /// MR-1639: a code this build does not know decodes to the generic
    /// fallback — by status, keeping the server's sentence — and never fails
    /// the decode, panics, or borrows a known code's handling (no wait, even
    /// when its `details` look like one). A body that is not the envelope at
    /// all falls back to the bare status.
    #[test]
    fn an_unknown_error_code_falls_back_by_status() {
        let unknown = classify_503(
            r#"{"statusCode":503,"message":"Something new is down.","error":"some_future_code","details":{"retryable":true,"retryAfterSeconds":30}}"#,
        );
        match &unknown {
            ApiError::Rejected { status, message } => {
                assert_eq!(*status, 503);
                assert_eq!(message, "Something new is down.");
            }
            other => panic!("{other:?}"),
        }
        let err = IpcError::from_api(&unknown);
        assert_eq!(err.code, IpcErrorCode::ServerUnavailable);
        assert!(err.retryable);
        assert_eq!(err.retry_after_secs, None);
        assert_eq!(err.server_asked_to_wait(), None);

        // The envelope's own default `error` (the status name) is not a code.
        assert!(matches!(
            classify_503(r#"{"statusCode":503,"message":"Down","error":"Service Unavailable"}"#),
            ApiError::Rejected { status: 503, .. }
        ));
        // Wrong types, no message, not JSON, HTML from a proxy: bare status.
        for body in [
            r#"{"statusCode":503,"error":42,"message":"m"}"#,
            r#"{"statusCode":503,"error":"some_future_code"}"#,
            "<html>503 Service Temporarily Unavailable</html>",
            "",
        ] {
            let api = classify_503(body);
            assert!(matches!(api, ApiError::ServerError(503)), "{body}: {api:?}");
            assert_eq!(
                IpcError::from_api(&api).code,
                IpcErrorCode::ServerUnavailable,
                "{body}"
            );
        }
        // Any other status: the same fallback, by that status.
        assert!(matches!(
            crate::api::BirdoApi::classify_error_response(
                reqwest::StatusCode::BAD_REQUEST,
                r#"{"statusCode":400,"message":"Bad thing","error":"some_future_code"}"#,
            ),
            ApiError::Rejected { status: 400, .. }
        ));
    }

    /// A refusal without a `refusalReason` (a server older than MR-139) is
    /// read as before: the device limit by its wording, anything else as an
    /// unavailable server.
    #[test]
    fn connect_refusals_distinguish_the_device_limit() {
        assert_eq!(
            IpcError::connect_refused("All VPN servers are currently offline", false, None).code,
            IpcErrorCode::ServerUnavailable
        );
        assert_eq!(
            IpcError::connect_refused("You have reached your device limit", false, None).code,
            IpcErrorCode::DeviceLimit
        );
    }

    /// MR-139: the code comes from `refusalReason`, whatever the wording. On
    /// main the device limit was found only by its wording (a reworded one
    /// read as "server unavailable", which is retryable), and a plan refusal
    /// always read as "server unavailable". The sentences are birdo-web's
    /// (`vpn.service.ts`, `multi-hop.service.ts`) and reworded ones.
    #[test]
    fn connect_refusals_are_keyed_on_their_refusal_reason() {
        let cases = [
            (
                "device_limit",
                "Device limit reached (3 devices for OPERATIVE plan)",
                IpcErrorCode::DeviceLimit,
            ),
            // Reworded: nothing in it says "device".
            (
                "device_limit",
                "Sign another computer out first.",
                IpcErrorCode::DeviceLimit,
            ),
            (
                "plan",
                "Selected server is not included in your RECON plan. Upgrade to access more \
                 locations.",
                IpcErrorCode::SubscriptionRequired,
            ),
            (
                "quota_exceeded",
                "Free-tier data limit reached",
                IpcErrorCode::QuotaExceeded,
            ),
            (
                "server_capacity",
                "Selected server is currently at capacity. Please try another server.",
                IpcErrorCode::ServerUnavailable,
            ),
            // The reason wins over a wording that would have read as the
            // device limit.
            (
                "server_unavailable",
                "Device maximum: server offline",
                IpcErrorCode::ServerUnavailable,
            ),
        ];
        for (reason, message, code) in cases {
            let err = IpcError::connect_refused(message, false, Some(reason));
            assert_eq!(err.code, code, "{reason}: {message}");
            assert_eq!(err.retryable, code.retryable(), "{reason}");
        }
        // A plan or device-limit refusal is hard: a re-dial stops at once
        // instead of asking again for what the plan does not include.
        for reason in ["device_limit", "plan", "quota_exceeded"] {
            assert!(
                IpcError::connect_refused("x", false, Some(reason))
                    .code
                    .is_hard_refusal(),
                "{reason}"
            );
        }
        // A value newer than this build is a refusal without one: the
        // wording, as before.
        assert_eq!(
            IpcError::connect_refused("Device limit reached", false, Some("some_future_reason"))
                .code,
            IpcErrorCode::DeviceLimit
        );
        assert_eq!(
            IpcError::connect_refused("Full", false, Some("some_future_reason")).code,
            IpcErrorCode::ServerUnavailable
        );
    }

    /// MR-3510: a Multi-Hop refusal over the plan has its own code, for both of
    /// the server's plan refusals (`multi-hop.service.ts`: no Multi-Hop in the
    /// plan, or not one of the two servers) and whatever the wording. Every
    /// other refusal of that route reads as it does for one server.
    #[test]
    fn a_multi_hop_refusal_over_the_plan_has_its_own_code() {
        use crate::api::types::{ConnectResponse, MultiHopConnectResponse};
        let answered = |body: serde_json::Value| {
            ConnectResponse::from(serde_json::from_value::<MultiHopConnectResponse>(body).unwrap())
        };
        for message in [
            "Multi-Hop routing requires a SOVEREIGN subscription",
            "Selected server is not included in your SOVEREIGN plan. Upgrade to access more \
             locations.",
            "Reworded.",
        ] {
            let refusal = answered(serde_json::json!({
                "success": false, "refusalReason": "plan", "message": message
            }));
            let err = IpcError::multi_hop_refused(&refusal, "a", "b");
            assert_eq!(err.code, IpcErrorCode::MultiHopNotInPlan, "{message}");
            assert_eq!(err.message, message);
            assert!(err.code.is_hard_refusal() && !err.retryable, "{message}");
        }
        for (reason, code) in [
            (Some("device_limit"), IpcErrorCode::DeviceLimit),
            (Some("quota_exceeded"), IpcErrorCode::QuotaExceeded),
            (Some("account_restricted"), IpcErrorCode::AccountRestricted),
            (Some("server_capacity"), IpcErrorCode::ServerUnavailable),
            (Some("server_unavailable"), IpcErrorCode::ServerUnavailable),
            (Some("some_future_reason"), IpcErrorCode::ServerUnavailable),
            (None, IpcErrorCode::ServerUnavailable),
        ] {
            let mut body = serde_json::json!({ "success": false, "message": "No." });
            if let Some(reason) = reason {
                body["refusalReason"] = reason.into();
            }
            let response = answered(body);
            let err = IpcError::multi_hop_refused(&response, "a", "b");
            assert_eq!(err.code, code, "{reason:?}");
            assert_eq!(
                err,
                IpcError::connect_refused_with(
                    "No.",
                    false,
                    reason,
                    response.account_restriction.as_ref()
                ),
                "{reason:?}"
            );
        }
        // The allowance flag wins over the reason, as for one server.
        let used_up = answered(serde_json::json!({
            "success": false, "quotaExceeded": true, "refusalReason": "plan", "message": "x"
        }));
        let used_up = IpcError::multi_hop_refused(&used_up, "a", "b");
        assert_eq!(used_up.code, IpcErrorCode::QuotaExceeded);
    }

    /// What `multi-hop.service.ts` answers about the pair
    /// itself, each with a code of its own, so that the app can say
    /// what to do.
    #[test]
    fn a_multi_hop_refusal_of_the_pair_has_its_own_code() {
        use crate::api::types::{ConnectResponse, MultiHopConnectResponse, VpnServer};
        const US: [&str; 2] = ["mr3525-nyc", "mr3525-lax"];
        const ABROAD: &str = "mr3525-ams";
        let listed: Vec<VpnServer> = serde_json::from_value(serde_json::json!([
            { "id": US[0], "name": "x", "country": "United States", "countryCode": "US" },
            { "id": US[1], "name": "x", "country": "United States", "countryCode": "US" },
            { "id": ABROAD, "name": "x", "country": "Netherlands", "countryCode": "NL" },
        ]))
        .unwrap();
        crate::vpn::relay_retry::remember(&listed);
        let refused = |fields: serde_json::Value, exit: &str| {
            let mut body = serde_json::json!({
                "success": false,
                "message": "Entry and exit servers must be in different countries for Multi-Hop \
                            to provide meaningful privacy"
            });
            let fields = fields.as_object().unwrap().clone();
            body.as_object_mut().unwrap().extend(fields);
            let response: MultiHopConnectResponse = serde_json::from_value(body).unwrap();
            IpcError::multi_hop_refused(&ConnectResponse::from(response), US[0], exit)
        };

        let none = serde_json::json!({});
        let same = refused(none.clone(), US[1]);
        assert_eq!(same.code, IpcErrorCode::MultiHopSameCountry);
        assert!(same.code.is_hard_refusal() && !same.retryable);
        // A reason newer than this build is as good as none.
        let newer = refused(serde_json::json!({ "refusalReason": "newer" }), US[1]);
        assert_eq!(newer.code, IpcErrorCode::MultiHopSameCountry);

        // Not by the sentence: the servers are in two countries, or no list
        // has said where one of them is.
        for exit in [ABROAD, "mr3525-unlisted"] {
            let other = refused(none.clone(), exit);
            assert_eq!(other.code, IpcErrorCode::ServerUnavailable, "{exit}");
        }
        // Nor over a reason that the server names.
        for (reason, code) in [
            ("server_unavailable", IpcErrorCode::ServerUnavailable),
            ("server_capacity", IpcErrorCode::ServerUnavailable),
            ("plan", IpcErrorCode::MultiHopNotInPlan),
            ("device_limit", IpcErrorCode::DeviceLimit),
        ] {
            let named = refused(serde_json::json!({ "refusalReason": reason }), US[1]);
            assert_eq!(named.code, code, "{reason}");
        }

        for (rebuild, code) in [
            ("same-entry-exit-change", IpcErrorCode::MultiHopExitChange),
            ("lookup-failed", IpcErrorCode::ServerUnavailable),
        ] {
            for exit in [ABROAD, US[1]] {
                let err = refused(serde_json::json!({ "rebuildRefused": rebuild }), exit);
                assert_eq!(err.code, code, "{rebuild}, {exit}");
            }
        }
        let change = IpcErrorCode::MultiHopExitChange;
        assert!(change.is_hard_refusal() && !change.retryable());
    }

    /// REVIEW-WIN2-002: birdo-web #590's connect gate, as the backend sends it
    /// (`{success:false, quotaExceeded:true, message}`, HTTP 200), single-hop
    /// and Multi-Hop, read through the real response types. A hard refusal
    /// with the allowance code — never "server unavailable", which is
    /// retryable and offers "try another location".
    #[test]
    fn a_used_up_allowance_at_connect_is_a_hard_quota_refusal() {
        use crate::api::types::{ConnectResponse, MultiHopConnectResponse};
        let body = serde_json::json!({
            "success": false,
            "quotaExceeded": true,
            "message": "Free-tier data limit reached (50.0 / 50 GB this period). Your allowance \
                        resets after 12 Oct. Upgrade to Operative for unlimited data."
        });
        let single: ConnectResponse = serde_json::from_value(body.clone()).unwrap();
        let multi: ConnectResponse =
            ConnectResponse::from(serde_json::from_value::<MultiHopConnectResponse>(body).unwrap());
        for response in [single, multi] {
            assert!(!response.success);
            let err = IpcError::connect_refused(
                response.message.as_deref().unwrap_or_default(),
                response.quota_exceeded,
                response.refusal_reason.as_deref(),
            );
            assert_eq!(err.code, IpcErrorCode::QuotaExceeded);
            // MR-1979: what the user reads is the canonical sentence, not the
            // server's, and it names no cap. The free cap is the server's to
            // set (10 GB, then 50 GB from 2026-10-13), so a figure written
            // here would go stale the next time it moves; the Limit tab shows
            // the account's real cap from `/vpn/stats`.
            assert_eq!(
                err.message,
                crate::vpn::reconnect_policy::quota_exceeded_error().message
            );
            assert!(
                !err.message.chars().any(|c| c.is_ascii_digit()) && !err.message.contains("GB"),
                "the quota message must not hard-code a cap: {}",
                err.message
            );
            assert!(err.code.is_hard_refusal());
            assert!(!err.retryable);
            assert!(!crate::vpn::reconnect_policy::give_up_keeps_block(
                err.code, true
            ));
        }

        // An older server's refusal says nothing about the allowance.
        let old: ConnectResponse =
            serde_json::from_value(serde_json::json!({ "success": false, "message": "Full" }))
                .unwrap();
        assert!(!old.quota_exceeded);
        assert_eq!(old.refusal_reason, None);
        assert_eq!(
            IpcError::connect_refused("Full", old.quota_exceeded, None).code,
            IpcErrorCode::ServerUnavailable
        );
    }

    /// MR-1808: a 429 answers `rate_limited` with the server's `Retry-After`
    /// — whatever its body says, so the UI can say how long to wait — and a
    /// 5xx that named its wait answers a retryable `server_error` carrying it,
    /// which both dial paths honour. Neither is ever `session_expired`, the
    /// one code that signs the user out: not on its own, and not when it was
    /// the answer to the refresh a 401 ran (REVIEW-WIN2-003, in 1.4.46).
    #[test]
    fn a_429_or_a_busy_5xx_carries_its_wait_and_never_ends_the_session() {
        use crate::api::BirdoApi;
        use reqwest::StatusCode;
        let throttled = r#"{"statusCode":429,"message":"ThrottlerException: Too Many Requests","error":"Too Many Requests"}"#;
        let deploying = r#"{"statusCode":503,"message":"Service Unavailable"}"#;
        let cases = [
            (
                StatusCode::TOO_MANY_REQUESTS,
                throttled,
                IpcErrorCode::RateLimited,
            ),
            (StatusCode::TOO_MANY_REQUESTS, "", IpcErrorCode::RateLimited),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                deploying,
                IpcErrorCode::ServerError,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "",
                IpcErrorCode::ServerError,
            ),
            (StatusCode::BAD_GATEWAY, "", IpcErrorCode::ServerError),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "",
                IpcErrorCode::ServerError,
            ),
        ];
        for (status, body, code) in cases {
            let api = BirdoApi::classify_error_response_after(status, body, Some(42));
            for err in [
                IpcError::from_api(&api),
                // The same answer to the refresh a 401 ran.
                IpcError::from_api(&crate::api::session_gate::error_after_failed_refresh(
                    BirdoApi::classify_error_response_after(status, body, Some(42)),
                )),
            ] {
                assert_eq!(err.code, code, "{status} {body}");
                assert_ne!(err.code, IpcErrorCode::SessionExpired);
                assert!(err.retryable, "{status}");
                assert!(!err.code.is_hard_refusal(), "{status}");
                assert_eq!(err.retry_after_secs, Some(42), "{status} {body}");
                assert_eq!(
                    err.retry_wait(),
                    Some(std::time::Duration::from_secs(42)),
                    "{status}"
                );
                // The connect's one automatic retry is for the busy server;
                // a rate limit is reported with its wait instead.
                assert_eq!(
                    err.server_asked_to_wait().is_some(),
                    code == IpcErrorCode::ServerError,
                    "{status}"
                );
                assert_eq!(serde_json::to_value(&err).unwrap()["retry_after_secs"], 42);
            }
        }

        // The retry gate's local answer (nothing sent) reads exactly like the
        // server's own, wait included, and is never `session_expired` either.
        for (status, code) in [
            (429, IpcErrorCode::RateLimited),
            (503, IpcErrorCode::ServerError),
        ] {
            let err = IpcError::from_api(&ApiError::Held {
                status,
                retry_after_secs: 42,
            });
            assert_eq!(err.code, code, "{status}");
            assert_eq!(err.retry_after_secs, Some(42), "{status}");
            assert_eq!(
                err.retry_wait(),
                Some(std::time::Duration::from_secs(42)),
                "{status}"
            );
        }

        // Without `Retry-After` nothing changes for a 5xx: a 503 is still
        // "this server is unavailable", a 502 a server error, neither with a
        // wait; a 429 is still a rate limit, just without one.
        for (status, body, code) in [
            (
                StatusCode::SERVICE_UNAVAILABLE,
                deploying,
                IpcErrorCode::ServerUnavailable,
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "",
                IpcErrorCode::ServerUnavailable,
            ),
            (StatusCode::BAD_GATEWAY, "", IpcErrorCode::ServerError),
            (
                StatusCode::TOO_MANY_REQUESTS,
                throttled,
                IpcErrorCode::RateLimited,
            ),
        ] {
            let err = IpcError::from_api(&BirdoApi::classify_error_response(status, body));
            assert_eq!(err.code, code, "{status} {body}");
            assert_eq!(err.retry_after_secs, None, "{status} {body}");
            assert_eq!(err.retry_wait(), None, "{status}");
        }

        // A typed refusal keeps the wait its body names, and falls back to
        // the header when the body names none.
        let quota = r#"{"statusCode":503,"error":"quota_check_unavailable","message":"m","details":{"retryable":true,"retryAfterSeconds":30}}"#;
        let quota_bare = r#"{"statusCode":503,"error":"quota_check_unavailable","message":"m"}"#;
        for (body, wait) in [(quota, 30), (quota_bare, 42)] {
            let err = IpcError::from_api(&BirdoApi::classify_error_response_after(
                StatusCode::SERVICE_UNAVAILABLE,
                body,
                Some(42),
            ));
            assert_eq!(err.code, IpcErrorCode::ServerError);
            assert_eq!(err.retry_after_secs, Some(wait), "{body}");
        }

        // A 401 stays the token's business, whatever else it carries.
        assert!(matches!(
            BirdoApi::classify_error_response_after(StatusCode::UNAUTHORIZED, "", Some(42)),
            ApiError::Unauthorized
        ));
    }

    /// What the window is told of a 429 that a connect was answered with.
    fn connect_429(body: &str, retry_after: Option<u64>) -> IpcError {
        IpcError::from_api(&crate::api::BirdoApi::classify_connect_error_after(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            body,
            retry_after,
        ))
    }

    /// The API's own 429 with `sentence`, as its error filter writes it.
    fn api_429(sentence: &str) -> serde_json::Value {
        serde_json::json!({
            "statusCode": 429,
            "message": sentence,
            "error": "TOO_MANY_REQUESTS",
            "timestamp": "2026-12-24T09:00:00.000Z",
            "path": "/vpn/connect",
        })
    }

    /// MR-3654: a connect over a limit of its own keeps the server's sentence,
    /// also the one that says another location would work. In every other way it
    /// is the rate limit it was: the same code, worth another try, no wait, and
    /// nothing in it that makes the app try Stealth Mode or another server by
    /// itself.
    #[test]
    fn a_connect_limit_keeps_its_sentence_and_is_a_rate_limit_otherwise() {
        let longest = "busy ".repeat(40);
        for sentence in [
            "Too many connection attempts. Please wait a moment and try again.",
            "This server is busy. Please try again shortly or pick another location.",
            // Shown, never read: any other words will do.
            "Trop de connexions à ce serveur.",
            longest.trim(),
        ] {
            let told = connect_429(&api_429(sentence).to_string(), None);
            assert_eq!(
                serde_json::to_value(&told).unwrap(),
                serde_json::json!({
                    "code": "rate_limited",
                    "message": sentence,
                    "retryable": true,
                    "retry_after_secs": null,
                    "server_sentence": sentence,
                })
            );
            assert!(!told.code.is_hard_refusal());
            assert_eq!(told.retry_wait(), None);
            assert_eq!(told.server_asked_to_wait(), None);
            assert_eq!(told.transport, None);
            assert!(!told.stealth_not_granted);
        }
    }

    /// Every other 429 of a connect reads as before, with its wait: the limits
    /// in front of the route name one, and a sentence that cannot be shown
    /// whole is not shown.
    #[test]
    fn every_other_429_of_a_connect_keeps_the_apps_words_and_the_wait() {
        let mut coded = api_429("Too many requests. Please slow down.");
        coded["details"] = serde_json::json!({ "code": "rate_limited" });
        let mut waits = coded.clone();
        waits["details"]["retryAfter"] = serde_json::json!(17);
        let own = api_429("Too many requests. Please try again later.").to_string();
        let mut cases = vec![
            (own, Some(42), Some(42)),
            (waits.to_string(), Some(42), Some(42)),
            (waits.to_string(), None, Some(17)),
            (coded.to_string(), None, None),
        ];
        let not_the_apis = [
            "",
            "Too many requests",
            "<html>Too many requests</html>",
            r#"{"message":"busy"}"#,
            r#"{"statusCode":"429","message":"busy"}"#,
            r#"{"statusCode":503,"message":"busy"}"#,
            r#"{"statusCode":429,"message":["busy"]}"#,
            r#"{"statusCode":429,"message":"  "}"#,
            r#"{"statusCode":429}"#,
        ];
        cases.extend(not_the_apis.map(|body| (body.to_owned(), None, None)));
        let too_long = "busy ".repeat(41);
        let not_whole = [
            too_long.trim(),
            "Busy. Read https://birdo.app/status for more.",
            "Busy. Ask birdo.app about it.",
            "The server 203.0.113.7 is busy.",
            "This server is <b>busy</b>.",
            "This server\nis busy.",
            "This server\u{1b}[31m is busy.",
        ];
        cases.extend(not_whole.map(|sentence| (api_429(sentence).to_string(), None, None)));
        for (body, header, wait) in cases {
            assert_eq!(
                serde_json::to_value(connect_429(&body, header)).unwrap(),
                serde_json::json!({
                    "code": "rate_limited",
                    "message": "Too many attempts. Please wait a moment.",
                    "retryable": true,
                    "retry_after_secs": wait,
                }),
                "{body}"
            );
        }
    }

    /// A connect's other refusals are read as on every other route.
    #[test]
    fn a_connects_other_refusals_are_read_as_before() {
        use crate::api::BirdoApi;
        for (status, body, header) in [
            (401, r#"{"statusCode":401,"message":"Unauthorized"}"#, None),
            (402, r#"{"statusCode":402,"message":"Pay first"}"#, None),
            (403, r#"{"statusCode":403,"message":"Upgrade"}"#, None),
            (403, "", None),
            (409, r#"{"statusCode":409,"message":"Conflict"}"#, None),
            (426, "", None),
            (503, r#"{"statusCode":503,"message":"Busy"}"#, None),
            (503, r#"{"statusCode":503,"message":"Busy"}"#, Some(20)),
            // The status decides, not the body's own.
            (503, r#"{"statusCode":429,"message":"Busy"}"#, None),
        ] {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            let connect = BirdoApi::classify_connect_error_after(status, body, header);
            let other = BirdoApi::classify_error_response_after(status, body, header);
            assert_eq!(
                IpcError::from_api(&connect),
                IpcError::from_api(&other),
                "{status} {body}"
            );
        }
    }

    /// MR-1944: `client_attestation_required` has its own code and plain
    /// words. It used to fall to its 403 and read as `subscription_required`
    /// ("upgrade your plan"). Still a hard refusal: the same build is refused
    /// the same way, so auto-reconnect must not spend its budget on it.
    #[test]
    fn an_attestation_refusal_is_not_a_plan_refusal() {
        let body = r#"{"statusCode":403,"message":"This VPN requires an official, unmodified BirdoVPN client.","error":"client_attestation_required","timestamp":"2026-10-13T09:00:00.000Z","path":"/api/v1/vpn/connect"}"#;
        let api =
            crate::api::BirdoApi::classify_error_response(reqwest::StatusCode::FORBIDDEN, body);
        assert!(
            matches!(api, ApiError::ClientAttestationRequired(_)),
            "{api:?}"
        );
        let err = IpcError::from_api(&api);
        assert_eq!(err.code, IpcErrorCode::ClientAttestationRequired);
        assert_ne!(err.code, IpcErrorCode::SubscriptionRequired);
        assert!(!err.retryable);
        assert!(err.code.is_hard_refusal());
        assert_eq!(
            serde_json::to_value(&err).unwrap()["code"],
            "client_attestation_required"
        );
        // Plain, not alarming, and nothing about plans.
        let words = err.message.to_ascii_lowercase();
        for alarming in ["unmodified", "tamper", "plan", "subscription", "upgrade"] {
            assert!(!words.contains(alarming), "{}", err.message);
        }
        // Any other 403 is still the plan refusal it was.
        let plan = crate::api::BirdoApi::classify_error_response(
            reqwest::StatusCode::FORBIDDEN,
            r#"{"statusCode":403,"message":"Stealth mode requires a plan","error":"Forbidden"}"#,
        );
        assert_eq!(
            IpcError::from_api(&plan).code,
            IpcErrorCode::SubscriptionRequired
        );
    }

    /// P1-dk-redaction-incomplete: the commands outside the contract still
    /// answer `Result<_, String>`, and their text reaches the renderer as
    /// written. Every one of them passes its error through
    /// `redact::for_ipc`, like `IpcError::new` does for the rest — scanned
    /// from the source, so a new String command cannot skip it.
    #[test]
    fn every_string_error_command_redacts_its_error() {
        // Answers `Result<_, String>` but has no error path: every registry
        // read that fails is skipped, not reported.
        const NO_ERROR_PATH: &[&str] = &["list_installed_apps"];
        let sources = [
            ("auth.rs", include_str!("auth.rs")),
            ("biometric.rs", include_str!("biometric.rs")),
            ("killswitch.rs", include_str!("killswitch.rs")),
            ("oauth.rs", include_str!("oauth.rs")),
            ("servers.rs", include_str!("servers.rs")),
            ("session.rs", include_str!("session.rs")),
            ("settings.rs", include_str!("settings.rs")),
            ("speed_test.rs", include_str!("speed_test.rs")),
            ("split_tunnel.rs", include_str!("split_tunnel.rs")),
            ("tray.rs", include_str!("tray.rs")),
            ("updater.rs", include_str!("updater.rs")),
            ("vouchers.rs", include_str!("vouchers.rs")),
            ("vpn.rs", include_str!("vpn.rs")),
            ("vpn_multi_hop.rs", include_str!("vpn_multi_hop.rs")),
            ("vpn_port_forward.rs", include_str!("vpn_port_forward.rs")),
        ];
        let mut string_commands = 0;
        let mut unredacted = Vec::new();
        for (file, source) in sources {
            // A Windows checkout has CRLF endings (core.autocrlf).
            let source = source.replace('\r', "");
            for item in source.split("#[tauri::command]\n").skip(1) {
                let item = &item[..item.find("\n}\n").unwrap_or(item.len())];
                let signature = &item[..item.find('{').unwrap_or(item.len())];
                let squashed: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
                if !squashed.ends_with(",String>") {
                    continue;
                }
                let name = signature
                    .split("fn ")
                    .nth(1)
                    .and_then(|rest| rest.split('(').next())
                    .unwrap_or(signature);
                string_commands += 1;
                if !item.contains("for_ipc") && !NO_ERROR_PATH.contains(&name) {
                    unredacted.push(format!("{file}: {name}"));
                }
            }
        }
        // The settings commands answer an IpcError since the review of #222;
        // these six still answer String.
        assert!(
            string_commands >= 6,
            "the scan found {string_commands} commands"
        );
        assert!(
            unredacted.is_empty(),
            "unredacted String errors: {unredacted:?}"
        );

        // install_update answers an UpdateFailure, whose message is built in
        // two places; both redact.
        let updater = include_str!("updater.rs").replace('\r', "");
        assert!(updater.contains("message: for_ipc(message),"));
        assert!(updater.contains("message: for_ipc(format!(\"Update failed: {error}\")),"));
    }

    /// MR-3075: the sign-in commands answer a `LoginResponse`, and a failed
    /// one carries its error text in `message`. That text is a fixed sentence
    /// or goes through `redact`, scanned from the source like the commands
    /// above: the scan there sees only `Result<_, String>`.
    #[test]
    fn every_sign_in_message_is_a_fixed_sentence_or_redacted() {
        const FIELD: &str = "message: Some(";
        let mut fields = 0;
        let mut raw = Vec::new();
        for (file, source) in [
            ("auth.rs", include_str!("auth.rs")),
            ("oauth.rs", include_str!("oauth.rs")),
        ] {
            let source = source.replace('\r', "");
            for (at, _) in source.match_indices(FIELD) {
                fields += 1;
                let value = source[at + FIELD.len()..].trim_start();
                let fixed = value
                    .strip_prefix('"')
                    .and_then(|text| text.split_once('"'))
                    .is_some_and(|(_, rest)| rest.starts_with(".to_string()"));
                if !fixed && !value.starts_with("crate::utils::redact::") {
                    let line = source[..at].matches('\n').count() + 1;
                    raw.push(format!("{file}:{line}"));
                }
            }
        }
        assert!(fields >= 12, "the scan found {fields} messages");
        assert!(raw.is_empty(), "error text handed on as it is: {raw:?}");
    }

    /// What `for_ipc` does to a raw transport error a String command used to
    /// pass through untouched.
    #[test]
    fn a_raw_transport_error_reaches_the_renderer_redacted() {
        let raw = "error sending request for url (https://api.birdo.app/vpn/speed-test/ping): \
                   connection refused by 185.199.110.153:443";
        let shown = crate::utils::redact::for_ipc(raw);
        assert!(!shown.contains("birdo.app"), "{shown}");
        assert!(!shown.contains("185.199"), "{shown}");
        assert!(shown.contains("connection refused"), "{shown}");
    }
}
