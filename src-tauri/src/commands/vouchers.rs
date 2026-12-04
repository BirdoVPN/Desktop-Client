//! Voucher commands
//!
//! In-app redemption of 30/90-day time-extension codes — parity with the
//! mobile client's `VoucherRedeemDialog`. Backend: `POST /vouchers/redeem`
//! (Bearer-authenticated, so it bypasses the server's CSRF guard).

use tauri::State;

use crate::api::error::ApiError;
use crate::api::types::RedeemVoucherResponse;
use crate::api::BirdoApi;
use crate::commands::ipc_error::{IpcError, IpcErrorCode};
use crate::commands::session::ensure_signed_in;
use crate::storage::CredentialStore;

// What the dialog says when the server refused the code itself
// ([`refusal_copy`]).
const FORMAT_COPY: &str =
    "That code doesn't look right. Check the format (BIRD-XXXX-XXXX-XXXX) and try again.";
const NOT_FOUND_COPY: &str = "We couldn't find that voucher code. Double-check it and try again.";
const EXPIRED_COPY: &str = "This voucher has expired and can no longer be redeemed.";
/// The 409s that say the code is used up or would lower the plan:
/// `already_redeemed`, `plan_downgrade`, and any 409 the API layer does not
/// type.
const CONFLICT_COPY: &str = "This code can't be applied — it may already have been redeemed, or \
                             it would downgrade your current plan.";
/// MR-2672: the 409 a retry can cure, `subscription_changed` (birdo-web #999).
const SUBSCRIPTION_CHANGED_COPY: &str = "Your subscription changed while this code was being \
                                         applied. Nothing was redeemed. Please try again.";
/// Review of #485, L1: the 409 `polar_period_unknown` (MR-2424), which a
/// retry in a few minutes can cure. The web dashboard's sentence.
const POLAR_PERIOD_COPY: &str = "We couldn't check your card subscription just now, so this \
                                 voucher wasn't applied. Please try again in a few minutes.";
/// Review of #485, L1: the 409 `card_subscription_upgrade` (MR-1906), a
/// voucher above the plan a card subscription sets. The web dashboard's
/// sentence, less its "Change plan above", a control the dialog does not
/// have. The code is kept for later: it is neither used up nor a downgrade.
const CARD_SUBSCRIPTION_COPY: &str = "Your card subscription sets your plan, so this higher-tier \
                                      voucher wasn't applied. Redeem it after the card \
                                      subscription ends.";

/// Maps a redeem failure to a user-facing message.
///
/// The backend signals failure with an HTTP status + `{ error: <slug> }` body:
///   400 invalid_format · 404 not_found · 409 already_redeemed | plan_downgrade
///   | card_subscription_upgrade | polar_period_unknown | subscription_changed
///   · 410 expired · 429 rate-limited. The server refusing the code itself is
///   worded by [`refusal_copy`]; everything else by its variant.
fn friendly_redeem_error(err: &ApiError) -> String {
    if let Some(copy) = refusal_copy(err) {
        return copy.to_string();
    }
    match err {
        ApiError::RateLimited { .. } | ApiError::Held { status: 429, .. } => {
            "Too many attempts. Please wait a minute and try again.".to_string()
        }
        ApiError::Unauthorized | ApiError::NotAuthenticated => {
            "Your session has expired. Please sign in again to redeem a voucher.".to_string()
        }
        // MR-2014: a busy 5xx that named its wait, and the same answer from
        // the API client's retry gate while that wait runs (MR-1808), say the
        // service is busy and for how long. They used to fall through to
        // their Display text, which for the held one reads "Not sent: the
        // server asked to wait (HTTP 503)".
        ApiError::ServerBusy {
            retry_after_secs, ..
        }
        | ApiError::Held {
            status: 500..=599,
            retry_after_secs,
        } => busy_copy(*retry_after_secs),
        // Network / server / parse / pinning errors keep their own descriptive text.
        other => other.to_string(),
    }
}

/// MR-2672: the dialog's sentence when the server refused the code itself,
/// or `None`. Worded by the status (400, 404, 409 or 410), however it
/// arrived: the API's own JSON error is `Rejected`, whose sentence is Nest's
/// generic "Conflict Exception" and the like, never one about a voucher; a
/// body-less answer is `NotFound` or `Unknown("HTTP <status>")`. The 409s
/// that are not a code used up are typed by the API layer and have sentences
/// of their own: a subscription that changed under the redemption, a card
/// subscription's period Polar could not give (review of #485, L1), and a
/// card subscription that sets the plan (L1).
fn refusal_copy(err: &ApiError) -> Option<&'static str> {
    let status = match err {
        ApiError::SubscriptionChanged => return Some(SUBSCRIPTION_CHANGED_COPY),
        ApiError::PolarPeriodUnknown => return Some(POLAR_PERIOD_COPY),
        ApiError::CardSubscriptionUpgrade => return Some(CARD_SUBSCRIPTION_COPY),
        ApiError::NotFound => 404,
        ApiError::Rejected { status, .. } => *status,
        ApiError::Unknown(msg) => msg.strip_prefix("HTTP ")?.parse().ok()?,
        _ => return None,
    };
    match status {
        400 => Some(FORMAT_COPY),
        404 => Some(NOT_FOUND_COPY),
        409 => Some(CONFLICT_COPY),
        410 => Some(EXPIRED_COPY),
        _ => None,
    }
}

/// "The voucher service is busy right now. Please try again in 20 seconds."
fn busy_copy(retry_after_secs: u64) -> String {
    let secs = retry_after_secs.max(1);
    format!(
        "The voucher service is busy right now. Please try again in {secs} second{}.",
        if secs == 1 { "" } else { "s" }
    )
}

/// Redeem a voucher code. Returns the updated plan + days added on success.
#[tauri::command]
pub async fn redeem_voucher(
    code: String,
    api: State<'_, BirdoApi>,
    credentials: State<'_, CredentialStore>,
) -> Result<RedeemVoucherResponse, IpcError> {
    // Trim + basic shape check before hitting the network (defense-in-depth;
    // the backend is the real validator). A renderer can bypass TS, so re-check.
    let code = code.trim().to_uppercase();
    if code.is_empty() {
        return Err(IpcError::unknown("Enter a voucher code."));
    }
    if code.len() > 64 {
        return Err(IpcError::unknown(
            "That code doesn't look right. Check the format and try again.",
        ));
    }

    // Rehydrate tokens the same way every other authenticated command does.
    ensure_signed_in(&api, &credentials).await?;

    api.redeem_voucher(&code)
        .await
        .map_err(|e| redeem_ipc_error(&e))
}

/// A redeem failure as it crosses IPC: the code and the wait `from_api` gives
/// it, in the voucher copy. MR-2014: the wait is carried, so a busy (or held)
/// 5xx reaches the dialog as `server_error` WITH `retry_after_secs` and reads
/// "busy … try again in N seconds"; dropped, the dialog fell back to the
/// generic "Something went wrong on our side".
///
/// MR-2672: the server refusing the code itself crosses as `voucher_refused`
/// with the sentence the dialog shows. By its status alone a 404, 409 or 410
/// was `server_unavailable`, which the dialog words "This server isn't
/// available right now. Try another location."
fn redeem_ipc_error(err: &ApiError) -> IpcError {
    if let Some(copy) = refusal_copy(err) {
        let mut refused = IpcError::new(IpcErrorCode::VoucherRefused, copy);
        // Only a refusal a moment can cure is worth the same code again: a
        // subscription that changed under the redemption, or a card
        // subscription's period Polar could not give just then.
        refused.retryable = matches!(
            err,
            ApiError::SubscriptionChanged | ApiError::PolarPeriodUnknown
        );
        return refused;
    }
    let mapped = IpcError::from_api(err);
    let out = IpcError::new(mapped.code, friendly_redeem_error(err));
    match mapped.retry_after_secs {
        Some(secs) => out.with_retry_after(secs),
        None => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;

    // Locks the user-facing copy for each backend failure mode. The backend
    // signals failure via HTTP status (+ `{error: slug}` body). An answer
    // with no readable body reaches here as `ApiError::Unknown("HTTP <code>")`
    // and is worded by its status; the API's own JSON error is `Rejected`
    // (or a typed variant), pinned from the real body further down.
    #[test]
    fn maps_known_failures_to_friendly_copy() {
        assert!(friendly_redeem_error(&ApiError::NotFound).contains("couldn't find"));
        assert!(friendly_redeem_error(&ApiError::RateLimited {
            retry_after_secs: None
        })
        .contains("Too many attempts"));
        assert!(friendly_redeem_error(&ApiError::Unauthorized).contains("session has expired"));
        assert!(friendly_redeem_error(&ApiError::NotAuthenticated).contains("session has expired"));

        // 400 invalid_format / 409 already-redeemed|downgrade / 410 expired
        assert!(friendly_redeem_error(&ApiError::Unknown("HTTP 400".into())).contains("format"));
        let conflict = friendly_redeem_error(&ApiError::Unknown("HTTP 409".into()));
        assert!(conflict.contains("already") || conflict.contains("downgrade"));
        assert!(friendly_redeem_error(&ApiError::Unknown("HTTP 410".into())).contains("expired"));
    }

    /// MR-2014: a busy 5xx, and the retry gate's answer while its wait runs,
    /// say the service is busy and how long to wait; on main the held one
    /// read "Not sent: the server asked to wait (HTTP 503); try again in 20 s".
    #[test]
    fn a_busy_or_held_5xx_says_the_service_is_busy() {
        for err in [
            ApiError::ServerBusy {
                status: 503,
                retry_after_secs: 20,
            },
            ApiError::Held {
                status: 503,
                retry_after_secs: 20,
            },
            ApiError::Held {
                status: 502,
                retry_after_secs: 20,
            },
        ] {
            assert_eq!(
                friendly_redeem_error(&err),
                "The voucher service is busy right now. Please try again in 20 seconds."
            );
        }
        assert!(friendly_redeem_error(&ApiError::Held {
            status: 503,
            retry_after_secs: 1,
        })
        .ends_with("in 1 second."));
        // A held 429 stays the rate-limit copy.
        assert!(friendly_redeem_error(&ApiError::Held {
            status: 429,
            retry_after_secs: 20,
        })
        .contains("Too many attempts"));
    }

    /// MR-2014, review of #329: what the dialog receives. The wait has to
    /// cross IPC, not only the sentence: the dialog keys a `server_error` on
    /// `retry_after_secs`, and without it shows the generic "Something went
    /// wrong on our side". This exact object is what the UI test
    /// (Screens.test.tsx, "a busy voucher service") rejects with.
    #[test]
    fn a_busy_or_held_5xx_crosses_ipc_with_its_wait() {
        for err in [
            ApiError::ServerBusy {
                status: 503,
                retry_after_secs: 20,
            },
            ApiError::Held {
                status: 503,
                retry_after_secs: 20,
            },
        ] {
            assert_eq!(
                serde_json::to_value(redeem_ipc_error(&err)).unwrap(),
                serde_json::json!({
                    "code": "server_error",
                    "message": "The voucher service is busy right now. Please try again in 20 seconds.",
                    "retryable": true,
                    "retry_after_secs": 20,
                }),
                "{err:?}"
            );
        }
        // A rate limit keeps the server's wait too (MR-1808)...
        let limited = redeem_ipc_error(&ApiError::Held {
            status: 429,
            retry_after_secs: 30,
        });
        assert_eq!(limited.code, IpcErrorCode::RateLimited);
        assert_eq!(limited.retry_after_secs, Some(30));
        // ...and a failure that named no wait still carries none.
        let gone = redeem_ipc_error(&ApiError::NotFound);
        assert_eq!(gone.retry_after_secs, None);
        assert!(gone.message.contains("couldn't find"));
    }

    /// MR-2672: what the dialog receives for each of the route's own
    /// refusals, from the body birdo-web's GlobalExceptionFilter writes for
    /// them: the code in `error`, and in `message` Nest's generic "Conflict
    /// Exception" and the like (`VouchersService.redeem` throws only the
    /// code). On main each one was `Rejected` by its status alone, so a
    /// 404, 409 or 410 crossed IPC as `server_unavailable` carrying "Conflict
    /// Exception", and the dialog said "This server isn't available right
    /// now. Try another location."
    #[test]
    fn the_servers_refusals_reach_the_dialog_in_the_voucher_copy() {
        let refused = |status: u16, slug: &str, generic: &str| {
            let body = serde_json::json!({
                "statusCode": status,
                "message": generic,
                "error": slug,
                "timestamp": "2026-12-04T09:00:00.000Z",
                "path": "/api/v1/vouchers/redeem",
            });
            let status = StatusCode::from_u16(status).unwrap();
            let err = BirdoApi::classify_error_response(status, &body.to_string());
            serde_json::to_value(redeem_ipc_error(&err)).unwrap()
        };
        let dialog = |message: &str, retryable: bool| {
            serde_json::json!({
                "code": "voucher_refused",
                "message": message,
                "retryable": retryable,
                "retry_after_secs": null,
            })
        };
        // The ones a retry can cure: nothing was redeemed, and the same code
        // can be tried again. The subscription changed under the redemption
        // (birdo-web #999, MR-2588), or Polar could not say just now when the
        // card subscription's period ends (MR-2424).
        let changed = "Your subscription changed while this code was being applied. Nothing \
                       was redeemed. Please try again.";
        assert_eq!(
            refused(409, "subscription_changed", "Conflict Exception"),
            dialog(changed, true)
        );
        let unchecked = "We couldn't check your card subscription just now, so this voucher \
                         wasn't applied. Please try again in a few minutes.";
        assert_eq!(
            refused(409, "polar_period_unknown", "Conflict Exception"),
            dialog(unchecked, true)
        );
        // Review of #485, L1: a voucher above the plan a card subscription
        // sets (MR-1906) is neither used up nor a downgrade; it can be
        // redeemed once that subscription ends.
        let card = "Your card subscription sets your plan, so this higher-tier voucher wasn't \
                    applied. Redeem it after the card subscription ends.";
        assert_eq!(
            refused(409, "card_subscription_upgrade", "Conflict Exception"),
            dialog(card, false)
        );
        // The other 409s keep the one sentence they had: a code used up, or a
        // plan it would downgrade.
        let conflict = "This code can't be applied — it may already have been redeemed, or it \
                        would downgrade your current plan.";
        for slug in ["already_redeemed", "plan_downgrade"] {
            assert_eq!(
                refused(409, slug, "Conflict Exception"),
                dialog(conflict, false),
                "{slug}"
            );
        }
        let not_found = "We couldn't find that voucher code. Double-check it and try again.";
        assert_eq!(
            refused(404, "not_found", "Not Found Exception"),
            dialog(not_found, false)
        );
        let expired = "This voucher has expired and can no longer be redeemed.";
        assert_eq!(
            refused(410, "expired", "Gone Exception"),
            dialog(expired, false)
        );
        let format = "That code doesn't look right. Check the format (BIRD-XXXX-XXXX-XXXX) and \
                      try again.";
        assert_eq!(
            refused(400, "invalid_format", "Bad Request Exception"),
            dialog(format, false)
        );
    }

    #[test]
    fn unmapped_errors_fall_through_to_their_own_text() {
        // A network error keeps its descriptive Display text rather than being
        // masked by a voucher-specific message.
        let msg = friendly_redeem_error(&ApiError::Network("dns failure".into()));
        assert!(msg.contains("Network error"));
    }
}
