//! API request and response types
//!
//! These types are defined for serialization/deserialization with the API.
//! W1-035: no module-wide `allow(dead_code)` any more — a field nobody reads
//! is deleted (serde ignores the key), and the few that must stay for the
//! wire's sake say why where they are.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroize;

// ============================================================================
// RETIRED: ProtocolErrorCode (owner decision, 2026-09-20)
// ============================================================================
//
// A 25-value enum mirroring `definitions.ErrorCode` in birdo-shared's
// protocol.json, with a `user_message()` arm for every value. It was wired
// into two real user-facing paths and still never ran once, because the
// server has never populated the field that feeds it:
//
//   * ApiErrorBody.error_code  -> ApiError::Protocol(code) in client.rs,
//     rendered by error.rs's Display arm.
//   * ConnectResponse.error_code -> the middle fallback in
//     commands/vpn.rs::connect_failure_message.
//
// Both deserialise the camelCase key `errorCode`. That key appears NOWHERE
// in birdo-web — the only `errorCode` in that repo is Turnstile's unrelated
// `errorCodes` array — so both fields were always None and both branches
// were unreachable. protocol.json's own `_status.authoritative` is false,
// and birdo-shared's README posed the choice explicitly: populate it on the
// wire, or delete the enum and both client mirrors. The owner chose delete.
//
// Removing it is behaviour-preserving precisely BECAUSE it never ran. The
// connect message now falls `message` -> "Connection failed", which is what
// every real response already produced.
//
// To bring it back, implement it server-side FIRST and pin it with a
// wire-level test, the way `update_required` is pinned in
// backend/src/vpn/contract/protocol-schema.ts. A contract the code does not
// honour is worse than no contract: it reads as a promise.

/// Parsed error body from API responses
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorBody {
    #[serde(default)]
    pub message: Option<String>,
    /// The backend's machine-readable reason, where it sends one
    /// (`two_factor_required`, `two_factor_invalid` — Account API contract
    /// 2026-10-01, item 85; `quota_check_unavailable`, birdo-web #590;
    /// `psk_delivery_unavailable`, MR-1639). Clients map by THIS, never by
    /// `message`; a code this build does not know is not an error.
    #[serde(default)]
    pub error: Option<String>,
    /// Structured extras (`retryAfterSeconds`), read leniently where used.
    #[serde(default)]
    pub details: Option<serde_json::Value>,
}

/// Body of `DELETE /api/v1/gdpr/delete`. Password-less accounts (SSO and
/// anonymous) send whatever the UI collected; the backend only checks it when
/// the account has a password hash (`deleteAccountSchema`, max 256 chars).
///
/// `twoFactorCode` (Account API contract item 85): the TOTP or backup code an
/// account with 2FA must add, sent only once the server has asked for it — so
/// a backend that predates the field never sees it.
// No `Debug`: it carries the password, the 2FA code, the account number and the
// e-mailed code, and a derived one would print them.
#[derive(Serialize)]
pub struct DeleteAccountBody<'a> {
    pub password: &'a str,
    #[serde(rename = "twoFactorCode", skip_serializing_if = "Option::is_none")]
    pub two_factor_code: Option<&'a str>,
    /// MR-179 (owner 2026-11-13): the 24-digit number an anonymous account
    /// re-enters. Sent only once the server asked for it, or the preflight said
    /// to, so a backend that predates it never sees the key.
    #[serde(rename = "accountNumber", skip_serializing_if = "Option::is_none")]
    pub account_number: Option<&'a str>,
    /// MR-179: the 6-digit code `POST /api/v1/gdpr/delete/code` e-mailed to an
    /// SSO account with no 2FA.
    #[serde(rename = "emailCode", skip_serializing_if = "Option::is_none")]
    pub email_code: Option<&'a str>,
    /// MR-2335 (MR-179 hold fallback): `"hold"` asks the server to delete in 24
    /// hours instead of now, cancellable, for a user who cannot present the
    /// number or the e-mailed code. Sent only by `request_deletion_hold`, so the
    /// immediate deletion's body is unchanged.
    #[serde(rename = "stepUpMethod", skip_serializing_if = "Option::is_none")]
    pub step_up_method: Option<&'a str>,
}

/// Success body of `DELETE /api/v1/gdpr/delete`: birdo-web
/// `GdprController.deleteData` answers `{ success: true, message,
/// deletedItems, anonymizedItems, storeSubscriptionsStillBilling }`, and has
/// sent `success: true` since the route's first version.
///
/// MR-2370: only a body that says `success: true` confirms the deletion (see
/// [`Self::confirmation`]). An empty, cut-off or foreign 2xx body (a proxy's
/// page, a body the read lost) is not one: the app cannot tell it from a
/// request that never reached the account, and wiping the sign-in on it
/// would leave the user signed out of an account that may still exist. The
/// caller reports it as an error the user can retry; if the account really
/// is gone, the retry says so the ordinary way (the session has ended).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountResponse {
    /// App Store / Google Play subscriptions the deletion could NOT cancel
    /// (Birdo cannot cancel a store subscription; only Polar web subscriptions
    /// are cancelled server-side). The backend is adding this field as part of
    /// the same remediation and its exact shape is not fixed yet, so it is kept
    /// as raw JSON and read by [`store_subscription_labels`]; absent on today's
    /// backend.
    #[serde(default)]
    pub store_subscriptions_still_billing: Option<serde_json::Value>,
}

impl DeleteAccountResponse {
    /// MR-2370: the deletion confirmation a 2xx body carries, or `None` when
    /// the body cannot be read as one. A JSON object whose `success` is the
    /// boolean `true` confirms; anything else (no body, not JSON, not an
    /// object, `success` missing, false or not a boolean) does not. The other
    /// fields stay lenient: `storeSubscriptionsStillBilling` is read whatever
    /// its shape.
    pub fn confirmation(body: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(body).ok()?;
        if value.get("success") != Some(&serde_json::Value::Bool(true)) {
            return None;
        }
        serde_json::from_value(value).ok()
    }
}

/// Body of `GET /api/v1/gdpr/delete/preflight` (second-pass #9): backend
/// `{ success, storeSubscriptionsStillBilling: [{store, productId, expiresAt}],
/// webSubscriptionWillBeCancelled }`. Every field optional; the list is read
/// by [`store_subscription_labels`], exactly like the deletion response's.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionPreflightResponse {
    #[serde(default)]
    pub store_subscriptions_still_billing: Option<serde_json::Value>,
    #[serde(default)]
    pub web_subscription_will_be_cancelled: Option<bool>,
    /// MR-179: what this account is asked for before a deletion. Absent from a
    /// backend older than birdo-web #766.
    #[serde(default)]
    pub step_up: Option<DeletionStepUp>,
}

/// `stepUp` of the deletion preflight: the server's factor tokens (`password`,
/// `account_number`, `email_code`, `apple_reauth`, `two_factor`) and whether it
/// refuses a deletion that lacks them.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeletionStepUp {
    #[serde(default)]
    pub factors: Vec<String>,
    #[serde(default)]
    pub enforced: bool,
    /// MR-2335: the 24-hour hold can be asked for (birdo-web #883, its own
    /// switch, independent of `enforced`). Kept raw: only a JSON `true` offers
    /// the hold, and a value of any other type must not fail the preflight.
    #[serde(default, rename = "holdAvailable")]
    pub hold_available: Option<serde_json::Value>,
}

impl DeletionStepUp {
    /// `holdAvailable === true`, and nothing else.
    pub fn hold_available(&self) -> bool {
        matches!(self.hold_available, Some(serde_json::Value::Bool(true)))
    }
}

/// MR-2335: a deletion on hold, as a 202 `change_pending` or a 409
/// `change_already_pending` names it in `stepUp` (an OBJECT there; on every
/// refusal `stepUp` is the factor ARRAY). Nothing is deleted yet: the server
/// erases the account at `apply_after` unless the hold is cancelled first.
///
/// WHERE `stepUp` IS (birdo-web #883 @ 003e0ce7). The 202 is a handler's
/// return value and arrives as written, `stepUp` at the top. An ERROR body is
/// rebuilt by birdo-web's GlobalExceptionFilter, which keeps only
/// `statusCode`, `message`, `error` and a plain-object `details`, so every
/// refusal sends `details: { stepUp }`: the hold object on the 409, the factor
/// array otherwise. The hold is looked for at the top, then under
/// `details.stepUp`, then as `details` itself; when none of them has it, the
/// 409's caller asks `GET /auth/pending-changes` instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionHold {
    /// The pending change's id, for `POST /auth/pending-changes/:id/cancel`.
    pub pending_change_id: String,
    /// ISO-8601 server time the deletion applies at (shown, never computed on).
    pub apply_after: String,
    /// The server's sentence, if it sent one.
    pub message: Option<String>,
    /// The 409: this hold was filed earlier, not by this request.
    pub already_pending: bool,
}

impl DeletionHold {
    /// The hold a 202 / 409 body names, or `None` when `stepUp` is not the
    /// object with a usable id and time. `None` is never a success: the caller
    /// reports a reply it could not read.
    pub fn from_body(body: &str, already_pending: bool) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(body).ok()?;
        let details = value.get("details");
        let (pending_change_id, apply_after) = [
            value.get("stepUp"),
            details.and_then(|d| d.get("stepUp")),
            details,
        ]
        .into_iter()
        .flatten()
        .find_map(hold_fields)?;
        let message = value
            .get("message")
            .and_then(|m| m.as_str())
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string);
        Some(Self {
            pending_change_id,
            apply_after,
            message,
            already_pending,
        })
    }
}

/// `{ pendingChangeId, applyAfter }` of one candidate `stepUp` object, both
/// usable, or `None` (an array, a missing or malformed field).
fn hold_fields(candidate: &serde_json::Value) -> Option<(String, String)> {
    let step_up = candidate.as_object()?;
    let pending_change_id = step_up
        .get("pendingChangeId")?
        .as_str()
        .filter(|id| pending_change_id_ok(id))?
        .to_string();
    let apply_after = step_up
        .get("applyAfter")?
        .as_str()
        .filter(|at| apply_after_ok(at))?
        .to_string();
    Some((pending_change_id, apply_after))
}

/// A short timestamp-like string (ISO-8601), shown and never parsed here.
pub fn apply_after_ok(at: &str) -> bool {
    (10..=40).contains(&at.len())
        && at
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+'))
}

/// Whether a 2xx deletion body says the deletion was put on hold rather than
/// done (`pending: true` or `code: "change_pending"`). The server answers a hold
/// with 202 only; any other 2xx that says this is refused as unexpected, so it
/// is never read as a deletion.
pub fn deletion_body_says_pending(body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    value.get("pending").and_then(|p| p.as_bool()) == Some(true)
        || value.get("code").and_then(|c| c.as_str()) == Some("change_pending")
}

/// A pending change's id as the server mints it (a cuid / uuid): goes into a
/// URL path, so only a short run of letters, digits, `-` and `_` passes.
pub fn pending_change_id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// One row of `GET /auth/pending-changes` (`{ pendingChanges: [...] }`): a
/// sensitive change waiting out its 24 hours. Read leniently: a row without a
/// usable id or action is dropped, an unknown action is kept (the UI acts on
/// `account_delete` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingChange {
    pub id: String,
    pub action: String,
    pub description: Option<String>,
    pub apply_after: Option<String>,
    pub created_at: Option<String>,
    pub detail: Option<String>,
}

/// `{ pendingChanges: [...] }`, row by row (see [`PendingChange`]). A body that
/// is not an object, or a list that is not an array, is `None`.
pub fn pending_changes_from(value: &serde_json::Value) -> Option<Vec<PendingChange>> {
    let rows = value.as_object()?.get("pendingChanges")?.as_array()?;
    let text = |row: &serde_json::Value, key: &str| {
        row.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty() && v.len() <= 200)
            .map(str::to_string)
    };
    Some(
        rows.iter()
            .filter_map(|row| {
                let id = text(row, "id").filter(|id| pending_change_id_ok(id))?;
                let action = text(row, "action")?;
                Some(PendingChange {
                    id,
                    action,
                    description: text(row, "description"),
                    apply_after: text(row, "applyAfter").filter(|at| apply_after_ok(at)),
                    created_at: text(row, "createdAt").filter(|at| apply_after_ok(at)),
                    detail: text(row, "detail"),
                })
            })
            .collect(),
    )
}

/// Body of `POST /api/v1/gdpr/delete/code`: the e-mailed deletion code went to
/// `sentTo`, a masked address ("j***@example.com").
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionCodeResponse {
    #[serde(default)]
    pub sent_to: Option<String>,
    #[serde(default)]
    pub expires_in_minutes: Option<u64>,
}

/// Turn `storeSubscriptionsStillBilling` into user-facing store names,
/// whatever reasonable shape the backend settles on: an array of store
/// strings (`"APP_STORE"`, `"GOOGLE_PLAY"`), an array of objects carrying a
/// `store` / `provider` / `platform` / `source` string, or a bare `true`.
/// Anything it cannot name still produces a generic entry, so a subscription
/// that is billing can never be silently dropped from the warning.
pub fn store_subscription_labels(value: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    const GENERIC: &str = "App Store or Google Play subscription";

    fn name(raw: &str) -> &'static str {
        let s = raw.to_ascii_lowercase();
        if s.contains("apple")
            || s.contains("app_store")
            || s.contains("appstore")
            || s.contains("app store")
            || s == "ios"
            || s == "macos"
        {
            "Apple App Store"
        } else if s.contains("google") || s.contains("play") || s == "android" {
            "Google Play"
        } else {
            GENERIC
        }
    }

    let mut out: Vec<String> = Vec::new();
    let mut push = |label: &str| {
        if !out.iter().any(|l| l == label) {
            out.push(label.to_string());
        }
    };
    match value {
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) => push(name(s)),
                    Value::Object(map) => {
                        let store = ["store", "provider", "platform", "source"]
                            .iter()
                            .find_map(|k| map.get(*k).and_then(Value::as_str));
                        push(store.map(name).unwrap_or(GENERIC));
                    }
                    Value::Null | Value::Bool(false) => {}
                    _ => push(GENERIC),
                }
            }
        }
        Value::Bool(true) => push(GENERIC),
        Value::Number(n) if n.as_f64().unwrap_or(0.0) > 0.0 => push(GENERIC),
        Value::String(s) if !s.trim().is_empty() => push(name(s)),
        _ => {}
    }
    out
}

/// The `details` object of a canonical 426 body.
///
/// The backend puts its structured payload here and NOWHERE else:
/// GlobalExceptionFilter copies `details` onto the response verbatim but
/// deliberately drops any other extra top-level key, so `details` is the only
/// place these values can actually arrive.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeRequiredDetails {
    #[serde(default, alias = "min_version")]
    pub min_version: Option<String>,
    #[serde(default, alias = "update_url")]
    pub update_url: Option<String>,
}

/// Body of a 426 Upgrade Required — the forced client-version floor.
///
/// CANONICAL SHAPE, agreed with the backend and covered on both sides by tests
/// that assert the SERIALIZED body (birdo-web
/// `backend/src/vpn/vpn-version-floor.wire.spec.ts`):
///
/// ```json
/// {
///   "statusCode": 426,
///   "error": "update_required",
///   "message": "This version of Birdo VPN is no longer supported. ...",
///   "details": { "minVersion": "1.4.36", "currentVersion": "1.4.9",
///                "updateUrl": "https://birdo.app/clients" }
/// }
/// ```
///
/// This struct previously guessed at `requiredVersion` / `downloadUrl` with a
/// doc comment admitting the shape was ASSUMED. It was wrong twice over: the
/// backend never used those names, AND the names it did use were being stripped
/// by the global exception filter before reaching the wire, so this parser was
/// matching a body that could not exist. Both sides are now pinned by tests.
///
/// The legacy names are kept as tolerated fallbacks (as are top-level
/// `minVersion` / `updateUrl`) purely so a body we cannot fully read degrades
/// the MESSAGE only. The STATUS CODE is what blocks; parsing must never be able
/// to weaken the gate.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeRequiredBody {
    /// Machine token, e.g. `"update_required"`. For code to branch on — see
    /// `human_message()` for why this is not shown to a user as-is.
    #[serde(default)]
    pub error: Option<String>,
    /// The backend's human-readable sentence. This is what a user should read.
    #[serde(default)]
    pub message: Option<String>,
    /// The canonical structured payload.
    #[serde(default)]
    pub details: Option<UpgradeRequiredDetails>,

    // ── Tolerated fallbacks. Never the primary source. ──────────────────────
    /// Top-level `minVersion`, i.e. the pre-`details` backend layout.
    #[serde(default, alias = "min_version")]
    pub min_version: Option<String>,
    /// Top-level `updateUrl`, i.e. the pre-`details` backend layout.
    #[serde(default, alias = "update_url")]
    pub update_url: Option<String>,
    /// Legacy name this client invented before the contract was agreed.
    #[serde(default, alias = "required_version")]
    pub required_version: Option<String>,
    /// Legacy name this client invented before the contract was agreed.
    #[serde(default, alias = "download_url")]
    pub download_url: Option<String>,
}

impl UpgradeRequiredBody {
    /// The minimum version the backend will accept.
    ///
    /// Canonical `details.minVersion` first, then the tolerated fallbacks.
    pub fn resolved_min_version(&self) -> Option<String> {
        self.details
            .as_ref()
            .and_then(|d| d.min_version.clone())
            .or_else(|| self.min_version.clone())
            .or_else(|| self.required_version.clone())
            .filter(|v| !v.trim().is_empty())
    }

    /// Where to get the update — the URL behind the "Download manually" button,
    /// which is the ONLY escape hatch a blocked user has that does not depend on
    /// the in-app updater. Losing it strands them, so it reads every layout we
    /// have ever emitted.
    pub fn resolved_update_url(&self) -> Option<String> {
        self.details
            .as_ref()
            .and_then(|d| d.update_url.clone())
            .or_else(|| self.update_url.clone())
            .or_else(|| self.download_url.clone())
            .filter(|v| !v.trim().is_empty())
    }

    /// Text fit for a human to read, or `None`.
    ///
    /// Precedence is `message` then `error`, because the backend puts its
    /// sentence in `message` and a machine token in `error` — and this client
    /// used to read `error` into the message slot, so a blocked user was shown
    /// the literal string "update_required" as their explanation.
    ///
    /// `error` is still consulted, but only when it does not look like a machine
    /// token, so older/other backends that put a real sentence there are not
    /// lost. A token (`update_required`, `client_too_old`) is all lowercase
    /// word characters with no whitespace; anything with a space or capital is
    /// treated as prose. When nothing usable survives we return `None` and the
    /// caller falls back to its own wording, which is always better than showing
    /// an identifier.
    pub fn human_message(&self) -> Option<String> {
        let usable = |s: &Option<String>| -> Option<String> {
            s.as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
        };

        usable(&self.message).or_else(|| usable(&self.error).filter(|t| !is_machine_token(t)))
    }
}

/// True when a string looks like a machine identifier rather than prose:
/// lowercase letters, digits, `_`, `-`, `.` only, and no whitespace.
fn is_machine_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.'))
}

/// Heartbeat response from the backend
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatResponse {
    pub valid: bool,
    #[serde(default = "default_true")]
    pub server_online: bool,
    #[serde(default)]
    pub message: Option<String>,
    /// The Free plan's monthly allowance is used up (birdo-web #590; absent on
    /// older servers). With `valid:true` the session is inside its grace
    /// window; with `valid:false` it is over and the peer already removed.
    #[serde(default)]
    pub quota_exceeded: bool,
    /// Seconds left in the grace window, when the server says.
    #[serde(default, deserialize_with = "seconds_or_none")]
    pub quota_grace_seconds_remaining: Option<u64>,
    /// Why `valid:false` (`"quota_exceeded"`); absent on older servers.
    #[serde(default)]
    pub reason: Option<String>,
}

/// A count of seconds as sent, or `None` for anything else: an odd value must
/// not fail the whole heartbeat, which would also hide a `valid:false`.
fn seconds_or_none<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw.as_ref().and_then(|v| {
        v.as_u64().or_else(|| {
            v.as_f64()
                .filter(|s| s.is_finite() && *s >= 0.0)
                .map(|s| s.ceil() as u64)
        })
    }))
}

fn default_true() -> bool {
    true
}

// P6-CLI-X-01: `QualityReport` and the 60-second connection telemetry that sent
// it are GONE. See `api::client` and `vpn::auto_reconnect` for the rationale.

// ============================================================================
// Authentication Types
// ============================================================================

/// Email + password body for POST /auth/login/desktop.
///
/// This used to be `{ email, password }` and NOTHING else, even though the
/// backend's LoginSchema merges DeviceInfoSchema and every other native
/// sign-in path (SSO handoff, anonymous register/login) already sent device
/// context. Two things broke because of it:
///
///  * The trusted-device 2FA skip is keyed on `deviceId`. With no id in the
///    body the backend's `isTrustedDevice` short-circuits to false, so a user
///    who ticked "trust this device" was still challenged for a TOTP code on
///    every single desktop login — the feature could not work at all.
///  * With `deviceId` absent the backend falls back to hashing
///    `userId|x-desktop-client|user-agent`, and our User-Agent embeds
///    CARGO_PKG_VERSION. Every app update therefore minted a BRAND-NEW device
///    row: the account's device list filled up with duplicates of one machine
///    and "revoke this device" could no longer target the right one.
///
/// So the body now carries the same stable identity as the rest of the client
/// (`utils::get_device_id`) plus the descriptive fields. The descriptors are
/// not optional politeness: `registerDevice` refreshes `deviceName`/`platform`
/// on every upsert, so a login that sent only the id would rename the row to
/// the backend's generic "Desktop client" / UNKNOWN placeholders and undo the
/// labels anonymous registration set.
///
/// Fields are private on purpose — construct via `LoginRequest::new` so no
/// future caller can rebuild this body and drop the device context again.
#[derive(Debug, Serialize)]
pub struct LoginRequest {
    email: String,
    password: String,
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "deviceType")]
    device_type: String,
    platform: String,
    #[serde(rename = "appVersion")]
    app_version: String,
    /// A solved `login` challenge (`api::pow`), only on the one retry the
    /// server asked for with 429 `pow_required` (A-M77 / MR-2139).
    #[serde(skip_serializing_if = "Option::is_none")]
    pow: Option<super::pow::PowSolution>,
}

/// Clamp a device label to what DeviceInfoSchema accepts: 1..=`max` characters.
/// Byte slicing would panic mid-codepoint on a non-ASCII hostname, and an empty
/// label fails the schema's `.min(1)` — either would reject the whole login
/// before the credentials are even looked at, so both are handled here.
pub(super) fn clamp_device_name(s: &str, max: usize) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "Desktop".to_string();
    }
    trimmed.chars().take(max).collect()
}

impl LoginRequest {
    /// Build the desktop login body, deriving the device context here rather
    /// than taking it from the caller. `get_device_id()` is the same value the
    /// SSO exchange and the anonymous flows send, which is what keeps all of a
    /// machine's sign-ins on one `(userId, deviceId)` row.
    pub fn new(email: &str, password: &str) -> Self {
        Self {
            email: email.to_string(),
            password: password.to_string(),
            device_id: crate::utils::get_device_id(),
            // DeviceInfoSchema caps deviceName at 100 chars and the whole body
            // is validated before the password is ever checked — an unusually
            // long hostname must not turn a valid login into a 400. Truncate on
            // a char boundary (hostnames can be non-ASCII).
            device_name: clamp_device_name(&crate::utils::get_device_name(), 100),
            device_type: "DESKTOP".to_string(),
            platform: crate::utils::device_platform().to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            pow: None,
        }
    }

    /// Attach the solved `login` challenge of the one retry a 429
    /// `pow_required` asked for (A-M77 / MR-2139).
    pub fn with_pow(mut self, pow: Option<super::pow::PowSolution>) -> Self {
        self.pow = pow;
        self
    }
}

/// FIX-1-3: Zeroize password from heap memory when LoginRequest is dropped.
impl Drop for LoginRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// Token pair returned from desktop login
#[derive(Debug, Deserialize, Clone)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

/// CR-1 FIX: Zeroize auth tokens from heap memory when TokenPair is dropped.
/// Prevents tokens from lingering in freed memory where they could be read
/// via memory dumps or cold-boot attacks.
impl Drop for TokenPair {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

/// FIX C-2: Response from /auth/login/desktop endpoint.
/// When 2FA is enabled, the server returns a challenge token instead of auth tokens.
/// serde(untagged) tries each variant in order until one matches.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum LoginResult {
    /// 2FA required — must be tried FIRST because untagged tries in order,
    /// and TwoFactorChallenge has a distinctive `requires_two_factor` field.
    TwoFactorChallenge {
        // Never read: its PRESENCE is what makes serde(untagged) pick this
        // variant over `Success`.
        #[allow(dead_code)]
        #[serde(rename = "requiresTwoFactor")]
        requires_two_factor: bool,
        #[serde(rename = "challengeToken")]
        challenge_token: String,
    },
    /// Successful login with tokens
    Success {
        // Never read: required so a body without it cannot match.
        #[allow(dead_code)]
        ok: bool,
        tokens: TokenPair,
    },
}

/// FIX C-2: Request body for 2FA TOTP verification
#[derive(Debug, Serialize)]
pub struct TwoFactorVerifyRequest {
    #[serde(rename = "challengeToken")]
    pub challenge_token: String,
    pub token: String,
}

/// Zeroize sensitive 2FA material (challenge token + TOTP code) from heap
/// memory when the request is dropped, consistent with LoginRequest/TokenPair.
impl Drop for TwoFactorVerifyRequest {
    fn drop(&mut self) {
        self.challenge_token.zeroize();
        self.token.zeroize();
    }
}

/// FIX C-2: Response from 2FA verification — returns tokens on success
#[derive(Debug, Deserialize)]
pub struct TwoFactorVerifyResponse {
    pub ok: bool,
    pub tokens: Option<TokenPair>,
}

/// Native SSO exchange request. Presents the single-use handoff code the web
/// broker delivered to our loopback redirect, plus the PKCE code_verifier this
/// process generated at the start of the flow (proves we are the same client the
/// challenge was bound to). deviceId is the usual trusted-device context.
#[derive(Debug, Serialize)]
pub struct NativeExchangeRequest {
    pub code: String,
    #[serde(rename = "code_verifier")]
    pub code_verifier: String,
    #[serde(rename = "deviceId")]
    pub device_id: String,
}

impl Drop for NativeExchangeRequest {
    fn drop(&mut self) {
        self.code.zeroize();
        self.code_verifier.zeroize();
    }
}

/// Anonymous login request. The backend's AnonymousLoginSchema requires the
/// account's 24-digit anonymousId (this endpoint NEVER creates accounts) plus
/// an optional password (if one was set on the website). deviceId is optional
/// context the backend uses for trusted-device 2FA skip + device tracking.
#[derive(Debug, Serialize)]
pub struct AnonymousLoginRequest {
    #[serde(rename = "anonymousId")]
    pub anonymous_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(rename = "deviceId")]
    pub device_id: String,
    /// A solved `login` challenge, only on the retry a 429 `pow_required` asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pow: Option<super::pow::PowSolution>,
}

/// Per-user monthly bandwidth usage + cap (backend GET /vpn/stats), for the
/// data-usage meter. All bandwidth fields are nullable: a plan with no cap, or a
/// node that has never synced usage, leaves them null so the UI can show
/// "unlimited" / "awaiting first sync" instead of a misleading 0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageStats {
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(rename = "bandwidthLimitGb", default)]
    pub bandwidth_limit_gb: Option<f64>,
    #[serde(rename = "bandwidthUsedGb", default)]
    pub bandwidth_used_gb: Option<f64>,
    #[serde(rename = "bandwidthPeriodEnd", default)]
    pub bandwidth_period_end: Option<String>,
    #[serde(rename = "bandwidthLastSyncAt", default)]
    pub bandwidth_last_sync_at: Option<String>,
    #[serde(rename = "bandwidthIsFresh", default)]
    pub bandwidth_is_fresh: Option<bool>,
}

/// In-app anonymous account creation (native clients). Body is device info only;
/// the server generates the 24-digit ID (matches backend DeviceInfoSchema — all
/// fields optional). Reuses `AnonymousLoginResult` for the response shape
/// ({ ok, anonymousId, tokens }).
/// `POST /auth/anonymous/rotate-number/prepare` (MR-1707, birdo-web #850):
/// the step-up proof for a replacement number. The current number is the
/// account's only credential, so it is wiped on drop and never logged.
#[derive(Serialize)]
pub struct RotatePrepareBody {
    #[serde(rename = "currentNumber")]
    pub current_number: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(rename = "twoFactorCode", skip_serializing_if = "Option::is_none")]
    pub two_factor_code: Option<String>,
}

impl Drop for RotatePrepareBody {
    fn drop(&mut self) {
        self.current_number.zeroize();
        self.password.zeroize();
        self.two_factor_code.zeroize();
    }
}

impl std::fmt::Debug for RotatePrepareBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RotatePrepareBody(<redacted>)")
    }
}

/// The prepare answer: the NEW number, shown once. Redacted in `Debug`.
#[derive(Deserialize)]
pub struct RotatePrepareResponse {
    #[serde(rename = "newNumber")]
    pub new_number: String,
    #[serde(default, rename = "expiresInSeconds")]
    pub expires_in_seconds: Option<u64>,
}

impl Drop for RotatePrepareResponse {
    fn drop(&mut self) {
        self.new_number.zeroize();
    }
}

impl std::fmt::Debug for RotatePrepareResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RotatePrepareResponse(<redacted>)")
    }
}

/// `POST /auth/anonymous/rotate-number/confirm`: the user re-types the whole
/// new number; device fields are optional, as at login.
#[derive(Serialize)]
pub struct RotateConfirmBody {
    #[serde(rename = "newNumber")]
    pub new_number: String,
    #[serde(rename = "deviceId")]
    pub device_id: String,
    #[serde(rename = "deviceName", skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub platform: String,
}

impl Drop for RotateConfirmBody {
    fn drop(&mut self) {
        self.new_number.zeroize();
    }
}

impl std::fmt::Debug for RotateConfirmBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RotateConfirmBody(<redacted>)")
    }
}

/// The confirm answer: the caller's fresh session, minted after every other
/// session was ended.
#[derive(Deserialize)]
pub struct RotateConfirmResponse {
    #[serde(default)]
    pub ok: bool,
    pub tokens: Option<TokenPair>,
}

/// Manual: `TokenPair`'s derived `Debug` would print the tokens.
impl std::fmt::Debug for RotateConfirmResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateConfirmResponse")
            .field("ok", &self.ok)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize)]
pub struct AnonymousRegisterRequest {
    #[serde(rename = "deviceId")]
    pub device_id: String,
    #[serde(rename = "deviceName", skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(rename = "deviceType")]
    pub device_type: String,
    pub platform: String,
    #[serde(rename = "appVersion", skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// A solved `signup` challenge (`api::pow`). Absent when none could be
    /// had: the server then judges the request on its fallback tier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pow: Option<super::pow::PowSolution>,
}

/// Anonymous login response. Success = { ok, anonymousId, tokens }; accounts
/// with 2FA enabled instead return { requiresTwoFactor, challengeToken }.
#[derive(Debug, Deserialize)]
pub struct AnonymousLoginResult {
    #[serde(default)]
    pub ok: bool,
    #[serde(rename = "anonymousId")]
    pub anonymous_id: Option<String>,
    pub tokens: Option<TokenPair>,
    #[serde(default, rename = "requiresTwoFactor")]
    pub requires_two_factor: bool,
    #[serde(rename = "challengeToken")]
    pub challenge_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

/// Zeroize the refresh token from heap memory when the request is dropped,
/// consistent with the TokenPair/LoginRequest patterns above.
impl Drop for RefreshRequest {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

/// FIX C-1: Updated refresh response to include new refresh token when server returns it
#[derive(Debug, Deserialize)]
pub struct RefreshResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub expires_in: Option<u64>,
}

// ============================================================================
// User Types
// ============================================================================

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserProfile {
    pub id: String,
    /// Optional (REVIEW-WIN2-009): phase 2 of the Account API contract (item
    /// 86) sends `email: null` for an anonymous account, and a required field
    /// failed the WHOLE `/auth/me` parse — the identity, `isAnonymous`, the
    /// number card and `hasPassword` with it, and a token rotation on every
    /// launch's retry.
    #[serde(default)]
    pub email: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub created_at: Option<String>,
    /// Whether the account has a password at all. SSO accounts sign in through
    /// Google/GitHub and have none, so a delete dialog that demands one can
    /// never be satisfied by them.
    ///
    /// Defaults to `true`: if the field is missing because we're talking to a
    /// backend that predates it, keep the old always-ask behaviour rather than
    /// dropping the prompt for accounts that genuinely need it.
    #[serde(default = "default_true")]
    pub has_password: bool,
    /// `alias` is REQUIRED here. The struct's `rename_all = "camelCase"` derives
    /// `isSso`, but the backend sends `isSSO` (auth.controller.ts `@Get("me")`),
    /// so without the alias this silently stayed `false` for every SSO account —
    /// a wrong value rather than a loud failure, because `#[serde(default)]`
    /// quietly fills the gap. The field is currently unused; the alias is here so
    /// the first consumer gets the truth instead of a plausible lie.
    #[serde(default, alias = "isSSO")]
    pub is_sso: bool,
    /// `"anonymous" | "standard"` (Account API contract item 86). Absent on a
    /// backend that predates it; see `UserProfile::is_anonymous_account`.
    #[serde(default)]
    pub account_type: Option<String>,
    /// Item 86, the boolean twin of `account_type`.
    #[serde(default)]
    pub is_anonymous: Option<bool>,
    /// Item 86: the user's own 24-digit anonymous account number, `null` for a
    /// standard account. A credential — see [`AccountNumber`].
    #[serde(default, deserialize_with = "account_number_or_none")]
    pub account_number: Option<AccountNumber>,
}

/// Manual, like `VpnConfig`'s: in phase 1 an anonymous account's email is
/// `anon_<the 24-digit number>@anonymous.local`, and the number is the
/// account's only credential (REVIEW-WIN2-027). A `{:?}` must never carry it.
impl std::fmt::Debug for UserProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserProfile")
            .field("id", &self.id)
            .field("email", &self.email.as_ref().map(|_| "<redacted>"))
            .field("name", &self.name.as_ref().map(|_| "<redacted>"))
            .field("email_verified", &self.email_verified)
            .field("has_password", &self.has_password)
            .field("is_sso", &self.is_sso)
            .field("account_type", &self.account_type)
            .field("is_anonymous", &self.is_anonymous)
            .field("account_number", &self.account_number)
            .finish_non_exhaustive()
    }
}

impl UserProfile {
    /// Whether this is an anonymous account, from the explicit fields
    /// (`isAnonymous`, else `accountType`). birdo-web's `/auth/me` sends both
    /// for every account, so `None` means only that no profile said; nothing
    /// — here or in the UI — reads the synthetic email's shape
    /// (`anon_<number>@anonymous.local`) any more (MR-918).
    pub fn is_anonymous_account(&self) -> Option<bool> {
        self.is_anonymous.or_else(|| {
            self.account_type
                .as_deref()
                .map(|t| t.eq_ignore_ascii_case("anonymous"))
        })
    }
}

/// An anonymous account number: the bare 24-digit id, and the account's ONLY
/// credential. Never logged: its `Debug` is redacted, and so are the emails of
/// the structs that carry it (phase 1's synthetic email holds the same
/// digits), so no `{:?}` of a profile or an auth state can print it. THIS copy
/// is wiped on drop; the others are not (REVIEW-WIN2-027): the response body
/// and serde's intermediate value it was parsed from, the IPC JSON, and the
/// webview's store all hold it in ordinary memory.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AccountNumber(String);

impl AccountNumber {
    /// Only the documented shape (`/^\d{24}$/`) is accepted, or the server's
    /// mask of it (MR-1707, birdo-web #850, `ANON_NUMBER_MASKING`): 24
    /// characters, stars then the last digits (`********************1234`).
    /// A mask is not a credential; the UI shows it and offers no copy.
    pub fn parse(raw: &str) -> Option<Self> {
        (raw.len() == 24 && (raw.bytes().all(|b| b.is_ascii_digit()) || Self::is_mask(raw)))
            .then(|| Self(raw.to_string()))
    }

    /// Stars, then digits only: `*` first, no digit before a star.
    fn is_mask(raw: &str) -> bool {
        let stars = raw.bytes().take_while(|b| *b == b'*').count();
        stars > 0 && raw.bytes().skip(stars).all(|b| b.is_ascii_digit())
    }
}

impl std::fmt::Debug for AccountNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountNumber(<redacted>)")
    }
}

impl Drop for AccountNumber {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// `accountNumber` as sent, or `None` for null, absence or anything that is
/// not the documented 24 digits — never a parse failure, which would blank
/// the whole identity.
fn account_number_or_none<'de, D>(deserializer: D) -> Result<Option<AccountNumber>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw
        .as_ref()
        .and_then(|v| v.as_str())
        .and_then(AccountNumber::parse))
}

/// `GET /api/client-config` — only the fields this client acts on.
///
/// Deliberately NOT a full mirror of the payload: the endpoint also serves
/// cert pins, the rest of the per-plan feature entitlements and consent copy,
/// none of which the desktop client reads (pins are vendored into
/// `third_party/` and enforced at build time). Adding fields here would create
/// a second source of truth for each of them. `plans` is here because the
/// Pricing screen does read it: it replaced the screen's own price table.
///
/// Every field is `Option` and defaulted: a payload from an OLDER web deploy —
/// one that predates the field — must deserialize, not error. `None` means
/// "the server did not say". For `dns_filtering_available` that is NOT "on"
/// (owner 2026-11-13; see the field).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfigResponse {
    /// BirdoShield (D18) fleet gate: is `DNS_FILTERING_ENABLED` on for the
    /// fleet this account dials? The per-device opt-in is the `dnsFiltering`
    /// connect flag; this says whether that flag can do anything at all.
    ///
    /// Owner 2026-11-13: only an explicit `true` is ON. Rust's gate
    /// (`api::client::note_dns_filtering_gate`) reads `false` and `None` alike
    /// as off, and sends no `dnsFiltering` flag then; the UI leaves the answer
    /// it had for a `None` (an older web deploy) or a failed fetch, and starts
    /// unknown, which HIDES the BirdoShield row (`useClientConfig.ts`). So a
    /// client that never learns the answer offers nothing, and the dishonest
    /// state this field exists to prevent (a toggle that reads ON while the
    /// server hands out its unfiltered resolver) cannot be shown. This used to
    /// say the UI's default was AVAILABLE; it has not been since #433.
    /// MR-2373: Rust's gate starts at the last answer an earlier run's fetch
    /// gave (`commands::shield_gate`).
    #[serde(default)]
    pub dns_filtering_available: Option<bool>,
    /// The per-plan `features` map, reduced to the flags this client acts
    /// on: `features.<PLAN>.customDns` (Account API contract item 40). Custom
    /// DNS is on every plan (owner decision D6), so the server sends `true`
    /// for each; only an explicit `false` turns it off for that plan, and an
    /// absent map or flag means ENABLED, as for `dns_filtering_available`.
    /// MR-1517: and the plan-gating table (`stealthMode`, `multiHop`,
    /// `portForwarding`), so the app gates and sells each feature on the
    /// plans the server says, not on a list of its own.
    #[serde(default, deserialize_with = "plan_features_or_none")]
    pub features: Option<BTreeMap<String, PlanFeatures>>,
    /// The price feed for the Pricing screen (birdo-web #708; MR-132 / MR-630
    /// / MR-1767 / MR-1979): `plans.<PLAN>` = prices, currency and data cap,
    /// derived server-side from the same table the web's /pricing renders.
    /// Only the three known plans are kept, and only entries that pass
    /// `PlanPrice::from_wire`; anything else is dropped rather than failing
    /// the config. `None` (older web deploy) and a plan missing from the map
    /// both mean "not said": the UI then shows its built-in fallback prices.
    #[serde(default, deserialize_with = "plan_prices_or_none")]
    pub plans: Option<BTreeMap<String, PlanPrice>>,
}

/// The plan ids `ClientConfigResponse::plans` is read for. Any other key is
/// ignored: a price for a plan this build cannot show is not a price for one
/// it can.
const PRICED_PLANS: [&str; 3] = ["RECON", "OPERATIVE", "SOVEREIGN"];

/// The largest data cap believed, in GB (100 TB). A bigger number is a typo on
/// the server, not a plan, and the entry is dropped for the fallback.
pub const MAX_PLAN_BANDWIDTH_GB: u64 = 100_000;

/// One plan's entry in `ClientConfigResponse::plans`, validated.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanPrice {
    /// The price of one month, billed monthly. Finite and non-negative.
    pub monthly_price: f64,
    /// The ANNUAL TOTAL, billed once a year (38, not 3.17). Finite and
    /// non-negative.
    pub yearly_price: f64,
    /// ISO 4217 code of both prices: three ASCII letters, upper-cased.
    pub currency: String,
    /// The data cap per billing period in GB. `None` (JSON `null`, which is
    /// how it reaches the UI too) is UNLIMITED; otherwise a whole number of GB
    /// from 1 to `MAX_PLAN_BANDWIDTH_GB`.
    pub bandwidth_limit_gb: Option<u64>,
}

impl PlanPrice {
    /// One `plans.<PLAN>` value, or `None` if any field is missing or out of
    /// shape. All four keys are required: an entry without
    /// `bandwidthLimitGb` is malformed, not unlimited, because reading a
    /// missing cap as "unlimited" would over-promise the free plan.
    fn from_wire(entry: &serde_json::Value) -> Option<Self> {
        let price = |key: &str| {
            entry
                .get(key)?
                .as_f64()
                .filter(|n| n.is_finite() && *n >= 0.0)
        };
        let currency = entry
            .get("currency")?
            .as_str()
            .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_alphabetic()))?
            .to_ascii_uppercase();
        let bandwidth_limit_gb = match entry.get("bandwidthLimitGb")? {
            serde_json::Value::Null => None,
            cap => {
                let gb = cap.as_f64().filter(|n| {
                    n.fract() == 0.0 && *n >= 1.0 && *n <= MAX_PLAN_BANDWIDTH_GB as f64
                })?;
                Some(gb as u64)
            }
        };
        Some(Self {
            monthly_price: price("monthlyPrice")?,
            yearly_price: price("yearlyPrice")?,
            currency,
            bandwidth_limit_gb,
        })
    }
}

/// `plans` read entry by entry, like `features`: an unknown plan key or a
/// malformed entry is dropped, and a `plans` that is not an object reads as
/// absent. Never an error, which would also lose `dnsFilteringAvailable`.
fn plan_prices_or_none<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, PlanPrice>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw.as_ref().and_then(|v| v.as_object()).map(|plans| {
        plans
            .iter()
            .filter(|(plan, _)| PRICED_PLANS.contains(&plan.as_str()))
            .filter_map(|(plan, entry)| PlanPrice::from_wire(entry).map(|p| (plan.clone(), p)))
            .collect()
    }))
}

/// One plan's entry in `ClientConfigResponse::features`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanFeatures {
    /// `None`: the server did not say, which counts as enabled.
    pub custom_dns: Option<bool>,
    /// MR-1517: the server's plan-gating table (birdo-web
    /// app/api/client-config/route.ts, the same `planAllows` rules the
    /// backend enforces). `None`: the server did not say, and the UI falls
    /// back to its built-in plan for the feature (`src/lib/plan.ts`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stealth_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multi_hop: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<bool>,
}

/// `features` read flag by flag: a plan entry, or a flag, of a shape this
/// build does not expect reads as "not said" instead of failing the whole
/// config, which would also lose `dnsFilteringAvailable`.
fn plan_features_or_none<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, PlanFeatures>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw.as_ref().and_then(|v| v.as_object()).map(|plans| {
        plans
            .iter()
            .map(|(plan, flags)| {
                let flag = |name: &str| flags.get(name).and_then(serde_json::Value::as_bool);
                (
                    plan.clone(),
                    PlanFeatures {
                        custom_dns: flag("customDns"),
                        stealth_mode: flag("stealthMode"),
                        multi_hop: flag("multiHop"),
                        port_forwarding: flag("portForwarding"),
                    },
                )
            })
            .collect()
    }))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionStatus {
    #[serde(default = "default_plan")]
    pub plan: String,
    #[serde(default = "default_status")]
    pub status: String,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub devices_used: u32,
    #[serde(default = "default_one")]
    pub devices_limit: u32,
    pub bandwidth_limit: Option<u64>,
    // MR-2396: the dates the website's billing page shows, from `/auth/me`
    // (web #1185, and `renews` from web #1220). `expires_at` above is when
    // access ends, credit included; these are additions. All are absent from
    // an older server, and each is read leniently: a shape this build does not
    // know is absent, never a failed decode of the whole plan.
    /// The next charge while a card subscription renews; otherwise the plan's
    /// end (once it is set to end, when access ends).
    #[serde(default, deserialize_with = "lenient")]
    pub next_billing_date: Option<String>,
    /// The plan is set to end at that date.
    #[serde(default, deserialize_with = "lenient")]
    pub cancel_at_period_end: Option<bool>,
    /// `Some(false)` on a paid plan: nothing is charged at that date (a
    /// voucher, referral, grant or crypto plan). Absent counts as renewing,
    /// as on the website.
    #[serde(default, deserialize_with = "lenient")]
    pub renews: Option<bool>,
    /// Only while a card subscription renews with credit kept for after it:
    /// how many days, and when access ends with them used.
    #[serde(default, deserialize_with = "lenient")]
    pub credit_days: Option<u32>,
    #[serde(default, deserialize_with = "lenient")]
    pub access_until: Option<String>,
    /// MR-3307: the App Store or Google Play could not take the last payment
    /// and is still trying. The plan works until `next_billing_date`, and
    /// nothing renews it meanwhile. Named as in `/vpn/stats`, which the phone
    /// apps read.
    #[serde(default, deserialize_with = "lenient")]
    pub in_grace_period: Option<bool>,
    /// Who takes the money for the plan: "WEB", "APPLE_APP_STORE",
    /// "GOOGLE_PLAY", or "FREE_FLOOR". Read only to name the store above.
    #[serde(default, deserialize_with = "lenient")]
    pub source: Option<String>,
}

fn default_plan() -> String {
    "recon".to_string()
}
fn default_status() -> String {
    "active".to_string()
}
fn default_one() -> u32 {
    1
}

// ============================================================================
// VPN Types
// ============================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnServer {
    pub id: String,
    pub name: String,
    pub country: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default, alias = "ip")]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub load: u8,
    #[serde(default)]
    pub is_premium: bool,
    /// Minimum plan required to connect: RECON | OPERATIVE | SOVEREIGN.
    /// Absent on pre-minPlan backends; `accessible` (computed server-side) is
    /// what gates the UI, so this is display/telemetry only.
    #[serde(default)]
    pub min_plan: Option<String>,
    /// Low-load / high-throughput node. Replaces the old `isStreaming` flag —
    /// Birdo does not and cannot promise streaming-service unblocking.
    #[serde(default)]
    pub is_high_speed: bool,
    /// Node supports inbound port forwarding. Replaces the old `isP2p` flag —
    /// this is the real capability; it is NOT an invitation to torrent.
    #[serde(default)]
    pub is_port_forwarding: bool,
    #[serde(default = "default_true")]
    pub is_online: bool,
    #[serde(default = "default_true")]
    pub accessible: bool,
}

/// The tunnel a connect builds: built by `commands::vpn::build_vpn_config` from
/// the server's connect response, and MOVED into the platform tunnel, which
/// keeps it for the session's routes, DNS and teardown.
///
/// MR-822: it carries no private key. The client's WireGuard key is a
/// `vpn::WgPrivateKey`, generated per connect attempt and moved to the tunnel
/// beside this config (`VpnManager::connect`), never inside it. This used to
/// hold the key as a plain `String` and derive `Clone`, `Serialize` and
/// `Deserialize`, so the key could be serialized, was cloned (the tunnel kept
/// an unwiped copy for the whole session) and was not wiped when a copy was
/// freed. Nothing serializes or deserializes a `VpnConfig` (the server sends
/// a `ConnectResponse`; the UI never sees this), so the derives are gone, and
/// a compile-time assertion below keeps `Clone` and `Serialize` from coming
/// back: the config still holds the PSK.
pub struct VpnConfig {
    pub server_id: String,
    pub key_id: String,
    pub public_key: String,
    pub server_public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    /// `dns` is the user's Custom DNS, not the server's resolvers. A private
    /// Custom DNS server with Local Network Sharing on is the user's own LAN
    /// resolver, reached outside the tunnel (`wfp_policy::split_resolvers`).
    pub custom_dns: bool,
    pub client_ip: String,
    /// Optional IPv6 tunnel address (e.g. "fd00::2/128"). When present, enables
    /// dual-stack routing through the tunnel.
    pub client_ipv6: Option<String>,
    /// IPv6 CIDRs to route through the tunnel (e.g. ["::/0"]). Empty = IPv4-only.
    pub allowed_ips_v6: Vec<String>,
    pub mtu: u16,
    pub persistent_keepalive: u16,
}

crate::utils::assert_not_impl_any!(VpnConfig: Clone, Serialize);

/// P1-dk-vpnconfig-debug-serialize-privkey: manual Debug so a careless
/// `tracing::debug!(?config)` or panic-context capture can never print the
/// PSK. Endpoint and addresses are connection history (LOG-001) — redact
/// those too. (The private key is no longer in the config at all: MR-822.)
impl std::fmt::Debug for VpnConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnConfig")
            .field("server_id", &self.server_id)
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key)
            .field("server_public_key", &self.server_public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[redacted]"),
            )
            .field("endpoint", &"[redacted]")
            .field("allowed_ips", &self.allowed_ips)
            .field("dns", &self.dns)
            .field("custom_dns", &self.custom_dns)
            .field("client_ip", &"[redacted]")
            .field(
                "client_ipv6",
                &self.client_ipv6.as_ref().map(|_| "[redacted]"),
            )
            .field("allowed_ips_v6", &self.allowed_ips_v6)
            .field("mtu", &self.mtu)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

/// FIX-R3: Zero sensitive key material before deallocation.
/// Prevents PSK recovery from freed heap memory (e.g., via core dump). The
/// private key wipes itself (`WgPrivateKey`, MR-822). Defense-in-depth only.
impl Drop for VpnConfig {
    fn drop(&mut self) {
        if let Some(ref mut psk) = self.preshared_key {
            psk.zeroize();
        }
        self.server_public_key.zeroize();
    }
}

// ============================================================================
// VPN Connection
// ============================================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_region: Option<String>,
    /// Stable per-installation id — the SAME `utils::get_device_id()` value the
    /// desktop login body already sends, so the backend's identity pair
    /// `(userId, deviceId)` names ONE row for the session and for the WireGuard
    /// key. Up to 1.4.42 desktop was the one client that omitted it on connect
    /// (K5 contract review): `vpn.service.ts evictForConnect` step (1), the
    /// same-device replacement that lets an install reclaim ITS OWN slot, only
    /// runs when the body carries a deviceId. Without it a crash / kill / update
    /// that skipped `disconnect_vpn` left the previous key active and the next
    /// connect burned a second slot until cap eviction tore down the OLDEST key
    /// — which on a multi-device plan can be a different machine's live tunnel.
    /// The connect-time appVersion touch is keyed on it too, so the fleet view
    /// never saw a desktop update. Contract: contract/vpn-protocol.schema.json
    /// `ConnectRequest.deviceId` (`^[A-Za-z0-9._:-]+$`, 1..=128) — the hex
    /// SHA-256 fits; api/contract_tests.rs pins that against the real producer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// FIX-1-1: Client-generated public key. When provided, the server does not
    /// generate a keypair and never sees the private key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_public_key: Option<String>,
    /// Request stealth mode (Xray Reality tunnel)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stealth_mode: Option<bool>,
    /// ADAPTIVE TRANSPORT: set on an automatic retry after direct WireGuard
    /// failed at establish time (no handshake response — the DPI-filtering
    /// signature). Unlike `stealth_mode` (a deliberate, plan-gated user
    /// preference) this is an observed-failure signal the backend honours on
    /// ANY plan, including anonymous — on a filtered network stealth is the
    /// only transport that carries packets.
    ///
    /// Wire values are pinned by the backend's ConnectDto/zod enum
    /// (`handshake-timeout` | `transport-blocked` | `dns-blocked`); anything
    /// else is a 400, which on the fallback retry would leave a censored user
    /// with no working transport — build it from the
    /// `commands::vpn::FALLBACK_*` constants, never a literal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// Request post-quantum protection: a BirdoPQ PSK (ML-KEM-1024,
    /// `vpn::birdo_pq`). Not Rosenpass: the `rosenpass*` response fields keep
    /// that name on the wire only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_protection: Option<bool>,
    /// AUDIT-C1: BirdoPQ v1 ML-KEM-1024 client public key (Base64).
    /// When present together with `quantum_protection=true`, the server
    /// encapsulates against this key and returns the ciphertext in
    /// `rosenpassPublicKey` so the client can derive the same PSK locally.
    /// Closes B1 (PQ claimed but not implemented on desktop).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_client_public_key: Option<String>,
    /// BirdoPQ HNDL opt-in (OPEN-WORK G5): `Some(true)` whenever
    /// `pq_client_public_key` is uploaded. It tells the backend this build
    /// WILL ML-KEM-decapsulate locally (`vpn::birdo_pq::try_decapsulate`), so
    /// `vpn.service.ts connect()` withholds the derived PSK from the CLIENT
    /// response instead of echoing it back over TLS — the
    /// harvest-now-decrypt-later hole the whole PQ exchange exists to close.
    /// The PSK still crosses a wire elsewhere: the hub pushes it to the relay
    /// under classical TLS (MR-1444). Absent, the backend keeps the compat path
    /// (quantumEnabled=true AND presharedKey returned), which every desktop
    /// build up to 1.4.41 relied on. `commands::vpn::derive_quantum_psk`
    /// already fails closed when decapsulation fails in quantum mode, so
    /// withholding the PSK can never silently downgrade. Mirrors Android
    /// BirdoRepository (`pqClientPublicKey != null`) and iOS APIClient
    /// (`pqPk == nil ? nil : true`), which have sent it since android-v1.4.24.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_client_can_decapsulate: Option<bool>,
    /// BirdoShield (OPEN-WORK D18): per-device DNS-filtering opt-in. The
    /// backend keys the fleet's filtering resolver on THIS flag for THIS
    /// connection (birdo-web #465 dropped the account-wide dashboard path),
    /// so the client owns the choice and must present it on every dial —
    /// user connect, quick-connect, the multi-hop twin AND auto-reconnect's
    /// unattended re-dial, or a drop would silently un-shield the session.
    /// `Some(true)` when the setting is on, ABSENT when off (never
    /// `Some(false)`): the server treats a missing flag as off, and a body
    /// from a user who never touched the toggle stays byte-identical to
    /// 1.4.42's. Contract: contract/vpn-protocol.schema.json
    /// `ConnectRequest.dnsFiltering` (boolean); the one rule that maps the
    /// preference to the wire is `client::dns_filtering_flag`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_filtering: Option<bool>,
    /// `Some(true)` on a request that goes out through the tunnel it is about
    /// to replace (a server switch, a settings change): the server then keeps
    /// that tunnel's key until the new one is in use. Without it the tunnel
    /// can end before the answer has come back through it. Set together with
    /// `current_key_id`, by [`ConnectRequest::riding`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuild: Option<bool>,
    /// With `rebuild`: the key of that tunnel, the one key to keep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_key_id: Option<String>,
    /// Ed25519 client attestation (`BIRDO-DESKTOP-ATTEST-v1`, see api::attestation).
    /// All five are absent on builds compiled without the signing key, so the
    /// request body is byte-identical to a pre-attestation client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_version: Option<String>,
}

impl ConnectRequest {
    /// The same request, sent through the live tunnel of `key_id`. `None`:
    /// there is none, and the body stays as it was.
    pub(crate) fn riding(mut self, key_id: Option<&str>) -> Self {
        self.rebuild = key_id.map(|_| true);
        self.current_key_id = key_id.map(str::to_string);
        self
    }
}

/// Single-use nonce the client signs (`GET /vpn/attestation/nonce`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationNonceResponse {
    pub nonce: String,
}

/// Decode `T` or fall back to `None`: an optional informational object whose
/// shape drifted must not turn a connect answer into a parse error.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|v| serde_json::from_value(v).ok()))
}

/// `accountRestriction` (contract `$defs/ConnectResponse`): with
/// `refusalReason: "account_restricted"`. `until` is ISO-8601 server time;
/// `appealPath` is a path on the website.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRestriction {
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub appeal_path: Option<String>,
}

/// `deviceNotice` (contract `$defs/ConnectResponse`): on a successful connect.
/// The contract's `code` is not read: there is one value and the client keys
/// on the presence of the object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceNotice {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub manage_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectResponse {
    pub success: bool,
    #[serde(default)]
    pub message: Option<String>,
    /// With `success:false`: the Free plan's monthly allowance is used up
    /// (birdo-web #590's connect gate; absent on older servers). A refusal no
    /// retry can change before the reset or an upgrade — and on Windows the
    /// ONLY way #590's end of a session reaches the client: the heartbeat that
    /// says so rides the peer the server has just removed (REVIEW-WIN2-002).
    #[serde(default)]
    pub quota_exceeded: bool,
    /// With `success:false`: WHY the connect was refused (MR-139, contract
    /// `$defs/ConnectRefusal`: `device_limit`, `plan`, `quota_exceeded`,
    /// `server_capacity`, `server_unavailable`). The error is keyed on it,
    /// never on `message`'s wording (`IpcError::connect_refused`). A string,
    /// not an enum, so a value newer than this build still decodes, and is
    /// then handled as absent; older servers never send it.
    #[serde(default)]
    pub refusal_reason: Option<String>,
    /// With `success:false`, to a request with `rebuild`: why the server did
    /// not rebuild. It has changed nothing then, and the old tunnel works on.
    /// One value is acted on, [`UNKNOWN_CURRENT_KEY`], and one has words of its
    /// own, [`SAME_ENTRY_EXIT_CHANGE`].
    #[serde(default)]
    pub rebuild_refused: Option<String>,
    /// With `refusalReason: "account_restricted"`: when new free-plan
    /// connections are allowed again, and where to ask for a review. Read
    /// leniently: a shape this build does not know is absent, never a failed
    /// decode of the whole answer.
    #[serde(default, deserialize_with = "lenient")]
    pub account_restriction: Option<AccountRestriction>,
    /// On a SUCCESSFUL connect: other devices on a free account kept taking its
    /// one connection. The connect went ahead; the client says so once.
    #[serde(default, deserialize_with = "lenient")]
    pub device_notice: Option<DeviceNotice>,
    #[serde(default)]
    pub key_id: Option<String>,
    // C-24 (W1-031): NO `private_key`. The client generates its WireGuard key
    // locally on every path (FIX-1-1); a server-generated one would mean the
    // backend knows the client's secret. serde ignores the field if an old
    // backend still sends it, so it can never be read, copied or kept.
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub assigned_ip: Option<String>,
    /// IPv6 tunnel address — present only for ipv6Enabled nodes (camelCase
    /// `clientIpv6` from the backend). Its presence makes the client route IPv6.
    #[serde(default)]
    pub client_ipv6: Option<String>,
    #[serde(default)]
    pub server_public_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub dns: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub server_node: Option<ServerNodeInfo>,
    // Stealth Mode (Xray Reality)
    #[serde(default, rename = "stealthEnabled")]
    pub stealth_enabled: Option<bool>,
    /// With `stealthEnabled: false`: why a connect that asked for Stealth Mode
    /// was made without it. `entitlement`: the plan does not include it.
    /// `unconfigured`: this server has none to give. Only the first lets the
    /// connect go on (`commands::vpn::stealth_not_in_plan`). Read leniently: a
    /// value that is not a string is absent, and absent is refused.
    #[serde(default, deserialize_with = "lenient")]
    pub stealth_unavailable_reason: Option<String>,
    #[serde(default, rename = "xrayEndpoint")]
    pub xray_endpoint: Option<String>,
    #[serde(default, rename = "xrayUuid")]
    pub xray_uuid: Option<String>,
    #[serde(default, rename = "xrayPublicKey")]
    pub xray_public_key: Option<String>,
    #[serde(default, rename = "xrayShortId")]
    pub xray_short_id: Option<String>,
    #[serde(default, rename = "xraySni")]
    pub xray_sni: Option<String>,
    #[serde(default, rename = "xrayFlow")]
    pub xray_flow: Option<String>,
    // Post-quantum (BirdoPQ, ML-KEM-1024). The `rosenpass*` names are the
    // wire's, kept from before BirdoPQ: the first carries the ciphertext.
    #[serde(default, rename = "quantumEnabled")]
    pub quantum_enabled: Option<bool>,
    #[serde(default, rename = "rosenpassPublicKey")]
    pub rosenpass_public_key: Option<String>,
    #[serde(default, rename = "rosenpassEndpoint")]
    pub rosenpass_endpoint: Option<String>,
    /// MR-2417: the BirdoPQ key-confirmation tag (base64 of 32 bytes) a server
    /// from contract 1.1.0 on sends with the two fields above.
    /// `vpn::birdo_pq::try_decapsulate` checks it before the PSK is used; an
    /// older server sends none, and the derivation is then what it always was.
    #[serde(default, rename = "pqKeyConfirmTag")]
    pub pq_key_confirm_tag: ConfirmTagField,
}

/// `rebuildRefused`: the server has no live key of this device under the
/// `currentKeyId` it was sent (contract `$defs/ConnectResponse`).
pub(crate) const UNKNOWN_CURRENT_KEY: &str = "unknown-current-key";

/// `rebuildRefused`, Multi-Hop only: the live route has the same entry and
/// another exit. Two exits cannot share the entry while the old tunnel is up.
pub(crate) const SAME_ENTRY_EXIT_CHANGE: &str = "same-entry-exit-change";

/// MR-2417: `pqKeyConfirmTag` as the server sent it. A missing key and JSON
/// `null` are the same, `Absent`: an older server, so the derivation is not
/// checked (review L2 of #476; the Mobile decoders read `null` the same way).
/// A string is checked by `vpn::birdo_pq`. Any other JSON value is
/// `NotAString`, a key mismatch there, never a failure to read the whole
/// response (which would be `server_error`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ConfirmTagField {
    #[default]
    Absent,
    Text(String),
    NotAString,
}

impl<'de> Deserialize<'de> for ConfirmTagField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Null => ConfirmTagField::Absent,
            serde_json::Value::String(text) => ConfirmTagField::Text(text),
            _ => ConfirmTagField::NotAString,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerNodeInfo {
    // Only `name` is read. The rest are REQUIRED by the wire contract — a
    // node block without them is refused rather than half-read — so they stay.
    #[allow(dead_code)]
    pub id: String,
    pub name: String,
    #[allow(dead_code)]
    pub region: String,
    #[allow(dead_code)]
    pub country: String,
    #[allow(dead_code)]
    pub hostname: String,
}

// ============================================================================
// Multi-Hop (Double VPN) Types
// ============================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopRoute {
    pub entry_node_id: String,
    pub exit_node_id: String,
    pub entry_country: String,
    pub exit_country: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopConnectRequest {
    pub entry_node_id: String,
    pub exit_node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Stable per-installation id — see `ConnectRequest::device_id`. The
    /// multi-hop zod schema declares the same field and MultiHopService
    /// forwards it into the same `connect()` eviction, so the twin must carry
    /// it too or a double-VPN reconnect keeps burning slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stealth_mode: Option<bool>,
    /// ADAPTIVE TRANSPORT — see `ConnectRequest::fallback_reason`. The
    /// multi-hop zod schema declares the same property and MultiHopService
    /// forwards it into the same connect() (MR-3520).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_protection: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_client_public_key: Option<String>,
    /// BirdoPQ HNDL opt-in — see `ConnectRequest`. Multi-hop is the twin of
    /// the single-hop request (multi-hop.service.ts forwards the flag into the
    /// same connect()); it must not drift.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_client_can_decapsulate: Option<bool>,
    /// BirdoShield per-device opt-in — see `ConnectRequest::dns_filtering`.
    /// The multi-hop zod schema declares the same property and
    /// MultiHopService forwards it into the same connect(); the twin must
    /// carry it or a double-VPN session is never shielded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_filtering: Option<bool>,
    /// See `ConnectRequest::rebuild`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuild: Option<bool>,
    /// See `ConnectRequest::current_key_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_key_id: Option<String>,
    /// Ed25519 client attestation — see `ConnectRequest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_attest_version: Option<String>,
}

impl MultiHopConnectRequest {
    /// See `ConnectRequest::riding`.
    pub(crate) fn riding(mut self, key_id: Option<&str>) -> Self {
        self.rebuild = key_id.map(|_| true);
        self.current_key_id = key_id.map(str::to_string);
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopConnectResponse {
    pub success: bool,
    #[serde(default)]
    pub message: Option<String>,
    /// See `ConnectResponse::quota_exceeded`: the Multi-Hop door runs the same
    /// connect gate (MultiHopService returns its refusal as-is).
    #[serde(default)]
    pub quota_exceeded: bool,
    /// See `ConnectResponse::refusal_reason`: the Multi-Hop door sends the
    /// same vocabulary (entry or exit full, outside the plan, …).
    #[serde(default)]
    pub refusal_reason: Option<String>,
    /// See `ConnectResponse::rebuild_refused`.
    #[serde(default)]
    pub rebuild_refused: Option<String>,
    /// With `refusalReason: "account_restricted"`: when new free-plan
    /// connections are allowed again, and where to ask for a review. Read
    /// leniently: a shape this build does not know is absent, never a failed
    /// decode of the whole answer.
    #[serde(default, deserialize_with = "lenient")]
    pub account_restriction: Option<AccountRestriction>,
    /// On a SUCCESSFUL connect: other devices on a free account kept taking its
    /// one connection. The connect went ahead; the client says so once.
    #[serde(default, deserialize_with = "lenient")]
    pub device_notice: Option<DeviceNotice>,
    #[serde(default)]
    pub key_id: Option<String>,
    // C-24 (W1-031): NO `private_key`. The client generates its WireGuard key
    // locally on every path (FIX-1-1); a server-generated one would mean the
    // backend knows the client's secret. serde ignores the field if an old
    // backend still sends it, so it can never be read, copied or kept.
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub assigned_ip: Option<String>,
    /// IPv6 tunnel address — present only for ipv6Enabled nodes (camelCase
    /// `clientIpv6` from the backend). Its presence makes the client route IPv6.
    #[serde(default)]
    pub client_ipv6: Option<String>,
    #[serde(default)]
    pub server_public_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub dns: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    pub multi_hop: Option<MultiHopInfo>,
    #[serde(default, rename = "stealthEnabled")]
    pub stealth_enabled: Option<bool>,
    /// See `ConnectResponse::stealth_unavailable_reason`: the Multi-Hop door
    /// runs the same connect.
    #[serde(default, deserialize_with = "lenient")]
    pub stealth_unavailable_reason: Option<String>,
    #[serde(default, rename = "xrayEndpoint")]
    pub xray_endpoint: Option<String>,
    #[serde(default, rename = "xrayUuid")]
    pub xray_uuid: Option<String>,
    #[serde(default, rename = "xrayPublicKey")]
    pub xray_public_key: Option<String>,
    #[serde(default, rename = "xrayShortId")]
    pub xray_short_id: Option<String>,
    #[serde(default, rename = "xraySni")]
    pub xray_sni: Option<String>,
    #[serde(default, rename = "xrayFlow")]
    pub xray_flow: Option<String>,
    #[serde(default, rename = "quantumEnabled")]
    pub quantum_enabled: Option<bool>,
    #[serde(default, rename = "rosenpassPublicKey")]
    pub rosenpass_public_key: Option<String>,
    #[serde(default, rename = "rosenpassEndpoint")]
    pub rosenpass_endpoint: Option<String>,
    /// MR-2417: the BirdoPQ key-confirmation tag, as on `ConnectResponse`
    /// (the multi-hop route returns the entry connect's fields).
    #[serde(default, rename = "pqKeyConfirmTag")]
    pub pq_key_confirm_tag: ConfirmTagField,
}

impl From<MultiHopConnectResponse> for ConnectResponse {
    /// A Multi-Hop answer carries the same tunnel fields as a single-hop one,
    /// so one `build_vpn_config` serves both. The route block is checked by
    /// the caller BEFORE converting (`session::verified_multi_hop_response`).
    fn from(response: MultiHopConnectResponse) -> Self {
        ConnectResponse {
            success: response.success,
            message: response.message,
            quota_exceeded: response.quota_exceeded,
            refusal_reason: response.refusal_reason,
            rebuild_refused: response.rebuild_refused,
            account_restriction: response.account_restriction,
            device_notice: response.device_notice,
            key_id: response.key_id,
            public_key: response.public_key,
            preshared_key: response.preshared_key,
            assigned_ip: response.assigned_ip,
            // Dual-stack parity with single-hop: the exit node's assigned IPv6
            // makes build_vpn_config route IPv6 exactly as single-hop does.
            client_ipv6: response.client_ipv6,
            server_public_key: response.server_public_key,
            endpoint: response.endpoint,
            dns: response.dns,
            allowed_ips: response.allowed_ips,
            mtu: response.mtu,
            persistent_keepalive: response.persistent_keepalive,
            server_node: None,
            stealth_enabled: response.stealth_enabled,
            stealth_unavailable_reason: response.stealth_unavailable_reason,
            xray_endpoint: response.xray_endpoint,
            xray_uuid: response.xray_uuid,
            xray_public_key: response.xray_public_key,
            xray_short_id: response.xray_short_id,
            xray_sni: response.xray_sni,
            xray_flow: response.xray_flow,
            quantum_enabled: response.quantum_enabled,
            rosenpass_public_key: response.rosenpass_public_key,
            rosenpass_endpoint: response.rosenpass_endpoint,
            pq_key_confirm_tag: response.pq_key_confirm_tag,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopInfo {
    pub entry_node: MultiHopNodeInfo,
    pub exit_node: MultiHopNodeInfo,
    pub route: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopNodeInfo {
    pub id: String,
    pub name: String,
    pub country: String,
    pub region: String,
}

// ============================================================================
// Port Forwarding Types
// ============================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortForward {
    pub id: String,
    pub external_port: u16,
    pub internal_port: u16,
    pub protocol: String,
    pub enabled: bool,
    pub server_node_id: String,
    pub created_at: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePortForwardRequest {
    pub internal_port: u16,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_port: Option<u16>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePortForwardResponse {
    pub success: bool,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub port_forward: Option<PortForward>,
}

/// Request body for `POST /vouchers/redeem`.
#[derive(Debug, Serialize)]
pub struct RedeemVoucherRequest {
    pub code: String,
}

/// Success body from `POST /vouchers/redeem`. On failure the backend returns a
/// non-2xx status with `{ error: <slug> }`; that is surfaced as an `ApiError`
/// and mapped to a friendly message in the command layer (see commands/vouchers.rs).
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedeemVoucherResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default = "default_plan")]
    pub plan: String,
    #[serde(default)]
    pub duration_days: i32,
    #[serde(default)]
    pub new_period_end: Option<String>,
    #[serde(default)]
    pub extended: bool,
}
