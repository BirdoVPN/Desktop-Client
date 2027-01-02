//! TLS certificate pinning for the Birdo API client.
//!
//! Pins the **CA-chain SPKI** (SubjectPublicKeyInfo SHA-256), matching the
//! Android client (OkHttp `CertificatePinner` in `NetworkModule.kt`). Because we
//! pin the stable intermediate/root public keys — not the volatile leaf — the
//! edge cert can rotate every ~90 days WITHOUT a new desktop release. A release
//! IS needed the moment no path WebPKI verifies - leaf to the trust anchor it
//! ends at, anchor included - holds one of these pins any more, and a CA can
//! do that without notice: on 2026-09-06 Google Trust Services was
//! serving `dns.google` from a second hierarchy on some anycast edges and the
//! DoH pin set `vpn/doh.rs` then carried for it went dark there. Do not read
//! "years" into it.
//!
//! What the pins below do and do not buy: two `birdo.app` chains are measured
//! live, both from Google Trust Services. Every Birdo client gets WE1 <- GTS
//! Root R4; WR1 <- GTS Root R1 is served to a client that offers RSA only,
//! and no Birdo client does. So the second one covers a change at Cloudflare,
//! not a second path in use. The Let's Encrypt pins cover a move to Let's
//! Encrypt, where Cloudflare's Backup certificate for this name came from.
//! Nothing here covers any other CA, such as Sectigo or SSL.com.
//! `scripts/check-cert-pins.sh` check 2b fails this host if fewer than two
//! lineages are measured live and the SSOT carries no dated `_overlap_risk`.
//!
//! Implemented as a custom rustls `ServerCertVerifier` that WRAPS the default
//! WebPKI verifier: standard validation (chain-to-trusted-root, hostname,
//! validity period) runs first and unchanged; the SPKI pin is layered on top,
//! over the path that validation VERIFIED, from the leaf to the trust anchor
//! it ends at, never over whatever else the server sent ([`VerifiedPathPins`],
//! which the DoH verifier in `vpn/doh.rs` shares).
//! reqwest only exposes the leaf via `TlsInfo`, so chain pinning must happen
//! here, inside the TLS handshake.

use std::cell::Cell;
use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, OtherError,
    RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};

/// SPKI SHA-256 pins (base64) for `birdo.app` and its subdomains.
///
/// SOURCE OF TRUTH: `third_party/cert-pins.json` (vendored from
/// `birdo-shared/cert-pins.json`). This array must equal the `birdo.app` pin
/// set declared there, and so must the Android and iOS copies:
///   - `app/src/main/java/app/birdo/vpn/di/NetworkModule.kt`
///   - `app/src/main/res/xml/network_security_config.xml`
///   - `iosApp/iosApp/Services/APIClient.swift`
///
/// That equality is ENFORCED, not merely asserted: `scripts/check-cert-pins.sh`
/// (CI workflow `cert-pins.yml`, on every PR and daily) parses this array and
/// fails the build if it diverges from the SSOT by so much as one character.
/// An earlier version of this comment claimed the copies were "kept in sync"
/// with no mechanism behind the claim, and they had in fact diverged: this file
/// carried 8 pins while the Android and iOS clients carried 3.
///
/// A connection is accepted if a path WebPKI verifies, from the leaf to a
/// trusted root, holds one of these: an intermediate on that path, or the
/// root it ends at, whether or not the server sends that root (the meaning
/// Android's OkHttp gives a pin). A certificate the server sends that is on
/// no verified path does not count. Measured on `api.birdo.app` 2026-12-22:
/// leaf -> WE1 -> GTS Root R4 for the offer our clients make, and leaf -> WR1
/// -> GTS Root R1 for an RSA-only offer. So the first four pins below are
/// live and the rest are dormant backups.
///
/// A pinned ROOT therefore accepts EVERY chain that verifies to it, through
/// any intermediate, pinned or not, for EVERY host the API client dials - not
/// only `birdo.app` names. `rustls_config()` is `PinScope::AllHosts`, so the
/// pin never looks at the name (WebPKI has already matched it to the leaf),
/// and the API client follows reqwest's default redirect policy, so that
/// includes any HTTPS host a response redirects it to. GTS Root R4, GTS Root
/// R1, GlobalSign ECC Root CA - R4 and ISRG Root X1 below are webpki-roots
/// trust anchors. ISRG Root YE is not: its paths end at ISRG Root X2, which
/// is a trust anchor and is not pinned.
const PINNED_SPKI_SHA256: &[&str] = &[
    // Google Trust Services "WE1" intermediate — the cert api.birdo.app chained
    // through when it was last measured (2026-09-08, both vantages). PRIMARY
    // pin (also pinned on Android). NOT "stable for years": that is what this
    // comment used to say, and dns.google's set was described the same way
    // three days before a GTS hierarchy change took it dark on every ECDSA
    // edge, with no CA change and no announcement. What is true is narrower —
    // it is what the CA served the last time anyone looked.
    "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=",
    // GTS Root R4 — the actual trust anchor in the live chain (2026-06-08).
    "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=",
    // GTS Root R1 — the trust anchor of the chain Cloudflare serves for
    // birdo.app to an RSA-only offer (measured 2026-12-22). Until then it was
    // on the SSOT's retired list, because only dns.google had used it.
    "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=",
    // Google Trust Services "WR1" — the RSA issuing intermediate of that chain.
    "yDu9og255NN5GEf+Bwa9rTrqFQ0EydZ0r1FCh9TdAW4=",
    // GlobalSign ECC Root CA - R4 — alternate Google cross-sign anchor (kept for
    // chains that present GlobalSign instead of GTS Root R4; also on Android).
    "CLOmM1/OXvSPjw5UOYbAf9GKOxImEp9hhku9W90fHMk=",
    // ISRG Root X1 (Let's Encrypt) — cross-CA backup for ONE migration: Google
    // -> Let's Encrypt (also pinned on Android). It does not cover a migration
    // to any other CA, and Cloudflare can also use Sectigo and SSL.com, which
    // are NOT pinned — so "cannot brick installed clients", which is what this
    // comment used to say, is false. A renewal that lands outside these pins
    // bricks every installed client's API access with no remote recovery path.
    //
    // NOTE: a standard Let's Encrypt server chain presents the LEAF + one
    // ISSUING INTERMEDIATE, NOT ISRG Root X1 itself. The pin was first
    // checked against the PRESENTED chain, where the root pin alone could
    // never match a default LE deployment, so the four issuing intermediates
    // of that time are pinned below: R10, R11, E5 and E6 (computed 2026-08-18
    // from https://letsencrypt.org/certs/2024/{r10,r11,e5,e6}.pem). Let's
    // Encrypt has retired all four since.
    // The pin is now checked over the VERIFIED path, which ends at the trust
    // anchor, so this root pin on its own accepts every chain that verifies
    // to ISRG Root X1, through any intermediate. (E5 and E6 exist in two
    // copies: one signed by ISRG Root X1, one by ISRG Root X2, itself a trust
    // anchor. On a path that ends at X2, only the E5/E6 pins match. The paths
    // of YE1, YE2 and YE3 end at X2 too: see their pins at the end of this
    // list.)
    "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=",
    // Let's Encrypt R10 (RSA issuing intermediate)
    "K7rZOrXHknnsEhUH8nLL4MZkejquUuIvOIr6tCa0rbo=",
    // Let's Encrypt R11 (RSA issuing intermediate)
    "bdrBhpj38ffhxpubzkINl0rG+UyossdhcBYj+Zx2fcc=",
    // Let's Encrypt E5 (ECDSA issuing intermediate)
    "NYbU7PBwV4y9J67c4guWTki8FJ+uudrXL0a4V4aRcrg=",
    // Let's Encrypt E6 (ECDSA issuing intermediate)
    "0Bbh/jEZSKymTy3kTOhsmlHKBB32EDu1KojrP3YfV9c=",
    // Let's Encrypt YE1, YE2 and YE3 (ECDSA issuing intermediates) and ISRG
    // Root YE, which signed all three. Cloudflare's Backup certificate for
    // birdo.app, which it deploys by itself after a revocation, came from YE2
    // (2026-08-31 to 2026-11-29). ISRG Root YE is not a webpki-roots trust
    // anchor, so a path from these ends at ISRG Root X2, through the copy of
    // Root YE that X2 signed, and only if the server sends that copy. The pin
    // on ISRG Root X1 does not match such a path.
    "brzvtCELCIZUo4sD/qPX0ccRtPsd3DY6RfmxpOU9oB4=",
    "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=",
    "ppiiCCS+BOR6GjPE+kiHMb6SAR8jox6QDiyibJwqz84=",
    "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=",
];

/// base64(SHA-256(DER SubjectPublicKeyInfo)) for a certificate.
///
/// Identical to `openssl x509 -pubkey | openssl pkey -pubin -outform DER |
/// openssl dgst -sha256 -binary | base64` and OkHttp's `sha256/...` pin.
/// Returns `None` if the certificate cannot be parsed as X.509.
///
/// pub(crate): the DoH resolver's pinning verifier (vpn/doh.rs) reuses this
/// exact extraction so its pins stay byte-compatible with the API pins.
pub(crate) fn spki_sha256_b64(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let spki_der = parsed.tbs_certificate.subject_pki.raw;
    Some(base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki_der)))
}

/// Apex domain whose certificates are covered by [`PINNED_SPKI_SHA256`].
const BIRDO_APEX: &str = "birdo.app";

/// Which hosts a config enforces the SPKI pin for.
///
/// The pins above are the CA chain *Birdo's own* edge is issued from. They say
/// nothing about anybody else's CA, so enforcing them against a third-party
/// host does not harden that connection — it makes it permanently impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinScope {
    /// Pin every host. Correct for a client that only ever dials Birdo, and the
    /// strictest possible setting: an unexpected host is refused outright.
    AllHosts,
    /// Pin `birdo.app` and its subdomains; every other host gets full, ordinary
    /// WebPKI validation (chain-to-trusted-root, hostname, validity) and no pin.
    BirdoHostsOnly,
}

/// Is this connection going to a host our pins actually cover?
///
/// Matching is exact-or-dot-suffix so a lookalike registration such as
/// `notbirdo.app` or `birdo.app.example.com` does NOT count as a Birdo host.
/// `server_name` is the name WebPKI has just validated the certificate against
/// (step 1 runs first), so it cannot be steered independently of the cert.
fn is_birdo_host(server_name: &ServerName<'_>) -> bool {
    match server_name {
        ServerName::DnsName(name) => {
            let host = name.as_ref().to_ascii_lowercase();
            host == BIRDO_APEX || host.ends_with(&format!(".{BIRDO_APEX}"))
        }
        // Birdo is only ever reached by name; an IP literal is never one of our
        // pinned hosts.
        _ => false,
    }
}

/// Why the pin refused a chain that WebPKI had just accepted (MR-2537).
///
/// The verifier hands it to rustls as
/// `Error::InvalidCertificate(CertificateError::Other(..))`, the variant
/// rustls keeps for a custom verifier's own reason, and rustls aborts the
/// handshake with it, before any HTTP byte is written. The API client then
/// finds it again BY TYPE in the failed request's error chain
/// ([`PinRejection::in_chain`]) and tells the user a pin failure
/// (`ApiError::CertificatePinningFailed`, `cert_pin_failed`).
///
/// It used to be a `TlsError::General(String)`, which nothing told apart
/// from any other failed connection: a real pin failure reached the user as
/// `network_offline`, "Couldn't reach BirdoVPN. Check your internet
/// connection." `CertificatePinningFailed` was built only in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinRejection {
    /// No verified path carries a pinned SPKI, and a certificate on one of
    /// them could not be read to hash it, so the pin could not be fully
    /// checked: refused (fail closed).
    Unparseable,
    /// No path WebPKI verifies, leaf to trust anchor, carries a pinned SPKI.
    Mismatch,
}

impl PinRejection {
    /// A fixed description: no host, no URL, nothing taken from the chain.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Unparseable => "certificate chain SPKI unparseable — pin check impossible",
            Self::Mismatch => "certificate SPKI pin mismatch",
        }
    }

    /// The error the verifier fails the handshake with.
    pub(crate) fn into_tls_error(self) -> TlsError {
        TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(self))))
    }

    /// The pin's refusal `error` is, if it is one: matched on the type the
    /// verifier put in it, never on any text.
    pub(crate) fn of(error: &TlsError) -> Option<Self> {
        match error {
            TlsError::InvalidCertificate(CertificateError::Other(OtherError(reason))) => {
                (**reason).downcast_ref::<Self>().copied()
            }
            _ => None,
        }
    }

    /// The pin's refusal anywhere in `error` and the errors under it: what a
    /// request whose handshake the pin refused fails with. reqwest 0.12
    /// hands it up as `reqwest::Error` → `hyper_util` `Error` (Connect) →
    /// `io::Error` (hyper-rustls, kind Other) → `io::Error` (tokio-rustls,
    /// InvalidData) → `rustls::Error`; through a proxy, with one `io::Error`
    /// fewer.
    pub(crate) fn in_chain(error: &(dyn StdError + 'static)) -> Option<Self> {
        find_tls(error, CHAIN_DEPTH, &Self::of)
    }
}

/// MR-2548 (D468-I3 of the #468 review): whether a failed request's handshake
/// was refused by step 1 of the verifier, WebPKI, because the chain does not
/// end at a root it trusts (`CertificateError::UnknownIssuer`), anywhere in
/// `error` and the errors under it ([`PinRejection::in_chain`]'s walk).
///
/// The roots are the compiled-in webpki-roots, not the OS store, so a root
/// an antivirus's HTTPS scanning or an office proxy installed on the machine
/// is not one of them: that interception, probably the most common one on
/// Windows, fails HERE, before the pin is asked, and used to reach the user
/// as `network_offline` ("No internet connection"). Matched on the type
/// rustls puts in the chain, never on any text. Any other WebPKI refusal (an
/// expired certificate, a name mismatch) is not this.
pub(crate) fn untrusted_issuer_in_chain(error: &(dyn StdError + 'static)) -> bool {
    find_tls(error, CHAIN_DEPTH, &|tls| {
        matches!(
            tls,
            TlsError::InvalidCertificate(CertificateError::UnknownIssuer)
        )
        .then_some(())
    })
    .is_some()
}

impl fmt::Display for PinRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl StdError for PinRejection {}

/// How many errors deep [`PinRejection::in_chain`] looks. The chain of a
/// failed request is five; the bound only keeps a chain that loops (someone
/// else's bug) from looping here.
const CHAIN_DEPTH: u8 = 16;

/// The first rustls error in `error` and the errors under it that `found`
/// recognises.
fn find_tls<T>(
    error: &(dyn StdError + 'static),
    depth: u8,
    found: &dyn Fn(&TlsError) -> Option<T>,
) -> Option<T> {
    let depth = depth.checked_sub(1)?;
    if let Some(hit) = error.downcast_ref::<TlsError>().and_then(found) {
        return Some(hit);
    }
    // `io::Error::source()` skips the error an `io::Error` wraps (it answers
    // that error's own source), and the rustls error comes up inside two of
    // them. So each `io::Error` is looked into as well as past.
    if let Some(hit) = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
        .and_then(|wrapped| find_tls(wrapped, depth, found))
    {
        return Some(hit);
    }
    find_tls(error.source()?, depth, found)
}

/// The pin on ONE chain, given as its SPKI pins in order (`None` for a
/// certificate x509-parser cannot read): accepted when any one is in `pins`.
/// Otherwise refused: [`PinRejection::Mismatch`] when the chain could be
/// read, and [`PinRejection::Unparseable`] when not one certificate could
/// (FAIL CLOSED, see the verifier). Lazy: nothing after the first pinned
/// certificate is parsed. [`VerifiedPathPins`] asks it of each path WebPKI
/// verifies.
fn pin_verdict(
    pins: &[&str],
    chain: impl IntoIterator<Item = Option<String>>,
) -> Result<(), PinRejection> {
    let mut parsed_any = false;
    for spki in chain.into_iter().flatten() {
        parsed_any = true;
        if pins.contains(&spki.as_str()) {
            return Ok(());
        }
    }
    Err(if parsed_any {
        PinRejection::Mismatch
    } else {
        PinRejection::Unparseable
    })
}

/// Step 3 of both pinning verifiers, this one and the DoH one in
/// `vpn/doh.rs`: the pin, checked over the path WebPKI VERIFIED, from the
/// leaf through the intermediates it used to the trust anchor it ended at.
///
/// Never over the certificates the server merely SENT. The server chooses
/// what follows its leaf, and WebPKI ignores whatever no path needs, so a pin
/// over the sent chain accepted a chain that WebPKI had validated through a
/// CA nothing pins as soon as a pinned public certificate (ISRG Root X1, say)
/// was appended to it. Here a certificate counts only on a path that
/// verifies: WebPKI tries every path it can build from the sent certificates
/// to a trusted root, within its usual limits, and the chain is accepted if
/// one of them carries a pinned SPKI.
///
/// The trust anchor counts, whether or not the server sends it. That is the
/// meaning Android's OkHttp gives a pin (it pins the chain it has cleaned,
/// which ends at the root of the platform's store), and it means a pinned
/// ROOT accepts every chain that verifies to it.
///
/// The roots and the signature algorithms are the wrapped WebPKI verifier's
/// own, so the paths are the ones step 1 accepts.
#[derive(Debug)]
pub(crate) struct VerifiedPathPins {
    roots: Arc<RootCertStore>,
    algs: WebPkiSupportedAlgorithms,
}

impl VerifiedPathPins {
    pub(crate) fn new(roots: Arc<RootCertStore>, provider: &CryptoProvider) -> Self {
        Self {
            roots,
            algs: provider.signature_verification_algorithms,
        }
    }

    /// Accepted when a path that verifies from `end_entity` through
    /// `intermediates` to one of the roots, at `now`, for server
    /// authentication, holds one of `pins` (the leaf, an intermediate or the
    /// trust anchor). Otherwise refused, FAIL CLOSED:
    /// [`PinRejection::Unparseable`] when a certificate on a verified path
    /// could not be read to hash it, else [`PinRejection::Mismatch`], which
    /// is also the answer when no path verifies at all (step 1 has ruled that
    /// out before this runs).
    pub(crate) fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        pins: &[&str],
    ) -> Result<(), PinRejection> {
        let Ok(leaf) = webpki::EndEntityCert::try_from(end_entity) else {
            return Err(PinRejection::Unparseable);
        };
        let leaf_spki = spki_sha256_b64(end_entity);
        let unreadable = Cell::new(false);
        let pinned: &dyn Fn(&webpki::VerifiedPath<'_>) -> Result<(), webpki::Error> =
            &|path: &webpki::VerifiedPath<'_>| {
                let spkis: Vec<Option<String>> = std::iter::once(leaf_spki.clone())
                    .chain(
                        path.intermediate_certificates()
                            .map(|ca| spki_sha256_b64(&ca.der())),
                    )
                    .chain(std::iter::once(Some(anchor_spki_sha256_b64(path.anchor()))))
                    .collect();
                if spkis.iter().any(Option::is_none) {
                    unreadable.set(true);
                }
                // An error here is not the end: WebPKI goes on to the next
                // path it can build, and fails only when none is left.
                pin_verdict(pins, spkis).map_err(|_| webpki::Error::UnknownIssuer)
            };
        let verified = leaf.verify_for_usage(
            self.algs.all,
            &self.roots.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(pinned),
        );
        match verified {
            Ok(_) => Ok(()),
            Err(_) if unreadable.get() => Err(PinRejection::Unparseable),
            Err(_) => Err(PinRejection::Mismatch),
        }
    }
}

/// [`spki_sha256_b64`] for a trust anchor. A `TrustAnchor` carries the
/// SubjectPublicKeyInfo with its outer SEQUENCE stripped; wrapped back in
/// one, it is exactly the bytes `spki_sha256_b64` hashes for the root's
/// certificate (tested below on a P-256 root and an RSA 4096 one).
fn anchor_spki_sha256_b64(anchor: &TrustAnchor<'_>) -> String {
    let body: &[u8] = anchor.subject_public_key_info.as_ref();
    let mut der = vec![0x30];
    // DER definite length: the short form below 128, else 0x80 | the number
    // of big-endian length bytes that follow.
    let len = body.len();
    if len < 0x80 {
        der.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        der.push(0x80 | (bytes.len() - skip) as u8);
        der.extend_from_slice(&bytes[skip..]);
    }
    der.extend_from_slice(body);
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&der))
}

#[derive(Debug)]
struct SpkiPinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// Step 3: the pin over the paths `inner` verifies, on the same roots.
    path: VerifiedPathPins,
    /// [`PINNED_SPKI_SHA256`] in the app; other sets only in tests.
    pins: &'static [&'static str],
    scope: PinScope,
}

impl ServerCertVerifier for SpkiPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // 1) Full standard validation first — chain to a trusted root, hostname
        //    match, validity period. A failure here rejects the connection.
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // 2) Is this host in scope for the pin at all? Under `BirdoHostsOnly`
        //    a third-party host stops here with standard WebPKI validation —
        //    see `PinScope` for why pinning it would be a brick, not a lock.
        if self.scope == PinScope::BirdoHostsOnly && !is_birdo_host(server_name) {
            return Ok(ServerCertVerified::assertion());
        }

        // 3) SPKI pin check over the path WebPKI verified, leaf to trust
        //    anchor, never over what the server merely sent: a certificate
        //    appended to a chain that verifies through an unpinned CA is on no
        //    verified path, and does not count (`VerifiedPathPins`).
        let verdict = self.path.check(end_entity, intermediates, now, self.pins);
        let Err(rejection) = verdict else {
            return Ok(ServerCertVerified::assertion());
        };
        match rejection {
            // A certificate on a verified path could not be read by
            // x509-parser, and no path matched. FAIL CLOSED: WebPKI just
            // parsed and validated it, so a certificate our SPKI extractor
            // cannot read is either crafted or a parser bug — and treating it
            // as "pinned OK" would turn the pin from a hard gate into advisory
            // exactly when it matters.
            PinRejection::Unparseable => tracing::error!(
                "cert-pin: could not parse a certificate SPKI on the verified path — refusing connection (fail closed)"
            ),
            PinRejection::Mismatch => tracing::error!(
                "cert-pin: no pinned SPKI on any verified path of the chain — refusing connection (possible MITM or un-pinned CA change)"
            ),
        }
        // Refused either way. The API client tells it from a network failure
        // by this error's type (`PinRejection::in_chain`, MR-2537).
        Err(rejection.into_tls_error())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Build a rustls `ClientConfig` that performs full standard validation PLUS
/// CA-chain SPKI pinning on EVERY host. Fed to reqwest via
/// [`super::key_exchange::with_tls`].
///
/// This is the strict configuration and the right one for the API client.
///
/// It used to say the API client "only ever dials `api.birdo.app`". PR #162 is
/// what made that false: `BirdoApi::get_client_config` dials the `birdo.app`
/// apex for `/api/client-config`. Nothing here needs to change — `AllHosts`
/// pins whatever the client dials, and both hosts chain through pinned CAs —
/// but left standing, that sentence read as a promise about the caller that a
/// future reader could rely on and a future caller could quietly break.
pub fn rustls_config() -> ClientConfig {
    build_config(PinScope::AllHosts)
}

/// Like [`rustls_config`], but the SPKI pin is enforced only on `birdo.app` and
/// its subdomains; other hosts get full WebPKI validation and no pin.
///
/// Used by the auto-updater, and ONLY by the auto-updater. Its two requests do
/// not go to the same place:
///
///  * the manifest check hits `api.birdo.app` (the endpoint is compiled into
///    `tauri.conf.json`, so it is not attacker-steerable) — that request is IN
///    scope and stays fully pinned, which is the request that matters: it is
///    the one a MITM would suppress to keep a client below the version floor.
///  * the installer download goes wherever the manifest's `url` points, which
///    today is a GitHub release asset (the backend builds the manifest from
///    `browser_download_url`, see birdo-web `updates.controller.ts`).
///
/// GitHub does not chain through our CAs, and never promised to. Measured
/// 2026-08-20: `github.com` presents Sectigo Public Server Authentication CA DV
/// E36 / Root E46, and `objects.githubusercontent.com` (where the asset URL
/// redirects) presents Let's Encrypt **YR1** / ISRG **Root YR** — none of which
/// is in [`PINNED_SPKI_SHA256`] (we pin LE R10/R11/E5/E6 and ISRG Root X1).
/// Pinning that leg therefore does not secure the download, it makes it
/// impossible: every install would fail the handshake, on every platform,
/// forever. With a hard version floor in front of it (`api::upgrade_gate`) that
/// is not a safe failure — it is a blocked user with an Update button that can
/// never succeed.
///
/// Adding GitHub's CAs to the pin set would be worse: GitHub can rotate CAs
/// whenever it likes, and every already-installed client would be bricked the
/// day it happened, with no way to ship them the fix.
///
/// The download does not need the pin, because TLS is not what protects it. The
/// bundle is verified with the minisign public key baked into the binary
/// (`tauri.conf.json` → `plugins.updater.pubkey`), which is what actually
/// decides whether the downloaded installer is allowed to run. A MITM on the
/// download leg can deny the update; it cannot substitute one. Denial is
/// already covered by pinning the check.
pub fn rustls_config_pinning_birdo_hosts_only() -> ClientConfig {
    build_config(PinScope::BirdoHostsOnly)
}

fn build_config(scope: PinScope) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    config_trusting(roots, scope)
}

/// Tests (MR-2537, review D468-L1): the API client's config, the real
/// `SpkiPinningVerifier` pinning every host, over `roots` in place of the
/// Mozilla store. A hermetic test can then pass WebPKI with its own CA and
/// meet the pin in a real handshake.
#[cfg(test)]
pub(crate) fn rustls_config_trusting(roots: RootCertStore) -> ClientConfig {
    config_trusting(roots, PinScope::AllHosts)
}

/// The crypto provider of every TLS client this app sets up: ring, with the
/// key-exchange groups in an order that is written here.
///
/// It is chosen EXPLICITLY (for the verifiers, the client configs and, in
/// `main.rs`, as the process default) instead of being left to rustls: a
/// dependency may enable a second provider's feature, and with two enabled
/// rustls refuses to guess.
///
/// The order decides the first message of the handshake: a TLS 1.3 client sends
/// its key share for the first group, and a server without that group asks for
/// another round trip. rustls' own order is not stable across patch releases
/// (0.23.48 moved P-384 to the front), so a dependency update could change what
/// our servers and the network see. This is the order 0.23.46 had, behind
/// X25519MLKEM768, which only a connection with a second try offers
/// ([`super::key_exchange`]).
// 0.23.48 also deprecates this ring constructor, because ring has no
// post-quantum groups. Moving to another provider is a change of its own.
#[allow(deprecated)]
pub(crate) fn tls_provider() -> CryptoProvider {
    use rustls::crypto::ring::{default_provider, kx_group};
    CryptoProvider {
        kx_groups: vec![
            super::key_exchange::FIRST_GROUP,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..default_provider()
    }
}

/// [`build_config`] over a given root store.
fn config_trusting(roots: RootCertStore, scope: PinScope) -> ClientConfig {
    let provider = Arc::new(tls_provider());
    let verifier = pinning_verifier(roots, scope, PINNED_SPKI_SHA256, &provider);

    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("cert-pin: ring provider must support default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth()
}

/// The verifier [`config_trusting`] installs: WebPKI over `roots` with
/// `provider`'s signature algorithms, then `pins` on the hosts in `scope`,
/// over the path WebPKI verified.
/// The tests call it directly, on real and TEST-ONLY chains, with no
/// handshake and at a fixed time.
fn pinning_verifier(
    roots: RootCertStore,
    scope: PinScope,
    pins: &'static [&'static str],
    provider: &Arc<CryptoProvider>,
) -> SpkiPinningVerifier {
    let roots = Arc::new(roots);
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), provider.clone())
        .build()
        .expect("cert-pin: failed to build WebPKI verifier from Mozilla roots");
    SpkiPinningVerifier {
        inner,
        path: VerifiedPathPins::new(roots, provider),
        pins,
        scope,
    }
}

/// Tests: the key-exchange groups the first message of a client with `config`
/// offers, in order, and the handshake a server that has X25519 alone answers
/// it with. That message is all the server sees here, so no certificate is
/// checked and nothing leaves the process.
#[cfg(test)]
pub(crate) fn first_message(
    config: ClientConfig,
) -> (Vec<rustls::NamedGroup>, Option<rustls::HandshakeKind>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let name = ServerName::try_from("example.test").expect("a DNS name");
    let mut client = rustls::ClientConnection::new(Arc::new(config), name).expect("a client");
    let mut hello = Vec::new();
    client.write_tls(&mut hello).expect("the first message");

    let mut acceptor = rustls::server::Acceptor::default();
    acceptor
        .read_tls(&mut hello.as_slice())
        .expect("the message is read");
    let Ok(Some(accepted)) = acceptor.accept() else {
        panic!("the first message is not a whole ClientHello");
    };
    let groups = accepted.client_hello().named_groups();
    let groups = groups.expect("the client names its groups").to_vec();

    let x25519_alone = CryptoProvider {
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        ..tls_provider()
    };
    let leaf: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf.der");
    let key: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf-key.pkcs8.der");
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(x25519_alone))
        .with_safe_default_protocol_versions()
        .expect("the server's TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .expect("the server's certificate");
    let Ok(server) = accepted.into_connection(Arc::new(server)) else {
        panic!("the server refused the first message");
    };
    (groups, server.handshake_kind())
}

/// SPKI SHA-256 pins (base64, same form as [`PINNED_SPKI_SHA256`]) of every
/// trust anchor in the compiled-in webpki-roots store.
///
/// The same hash [`VerifiedPathPins`] takes of a path's trust anchor
/// ([`anchor_spki_sha256_b64`]; proved by ISRG Root X1 matching below).
#[cfg(test)]
pub(crate) fn webpki_root_spki_pins() -> Vec<String> {
    webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .map(anchor_spki_sha256_b64)
        .collect()
}

/// Tests: a request's error when its TLS handshake failed with `tls`, built
/// the way reqwest 0.12 hands one up. Read from the sources this lockfile
/// builds (reqwest 0.12.28, hyper-util 0.1.19, hyper-rustls 0.27.7,
/// tokio-rustls 0.26.4), outermost first:
/// - `reqwest::Error`, "error sending request for url (…)", whose `source()`
///   is
/// - `hyper_util::client::legacy::Error` (kind Connect), whose `source()` is
/// - `io::Error::new(Other, e)` (hyper-rustls `HttpsConnector`), wrapping
/// - `io::Error::new(InvalidData, e)` (tokio-rustls, the handshake), wrapping
/// - the `rustls::Error` the verifier returned.
///
/// The two outer layers cannot be built by hand, so they are stand-ins with
/// the same `source()`. The URL is a heartbeat's: its path carries the
/// session's key id, which nothing told to the user may repeat.
#[cfg(test)]
pub(crate) fn failed_handshake(tls: TlsError) -> Box<dyn StdError + Send + Sync> {
    #[derive(Debug)]
    struct Layer {
        text: &'static str,
        source: Box<dyn StdError + Send + Sync>,
    }
    impl fmt::Display for Layer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.text)
        }
    }
    impl StdError for Layer {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&*self.source)
        }
    }
    let handshake = std::io::Error::new(std::io::ErrorKind::InvalidData, tls);
    Box::new(Layer {
        text: "error sending request for url (https://api.birdo.app/vpn/heartbeat/key-123)",
        source: Box::new(Layer {
            text: "client error (Connect)",
            source: Box::new(std::io::Error::other(handshake)),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first message of the API client and of the updater does not change
    /// with a rustls update: X25519 first, then P-256 and P-384, and a server
    /// that has X25519 answers without a second round trip. X25519MLKEM768 in
    /// front of them is tested in `key_exchange`.
    #[test]
    fn the_first_tls_message_puts_x25519_first() {
        use rustls::{HandshakeKind, NamedGroup};
        for config in [rustls_config(), rustls_config_pinning_birdo_hosts_only()] {
            let (groups, handshake) = first_message(config);
            assert_eq!(
                groups,
                [
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1
                ]
            );
            assert_eq!(handshake, Some(HandshakeKind::Full));
        }
    }

    /// The WebPKI verifier runs BEFORE the pin check, against the
    /// webpki-roots store. A root missing from that store fails every chain
    /// that ends at it, pinned or not. So a webpki-roots bump that drops the
    /// anchor the live api.birdo.app chain ends at (birdo.app <- WE1 <- GTS
    /// Root R4, measured 2026-12-22) would brick every installed client, and
    /// nothing else in CI would notice. 1.0.9 dropped 19 roots, among them
    /// GTS Root R2 and three DigiCert roots, so this is not hypothetical.
    #[test]
    fn the_live_birdo_app_anchors_are_in_the_webpki_root_store() {
        let roots = webpki_root_spki_pins();
        // Self-check of the re-wrapping: the ISRG Root X1 anchor hashes to
        // the pin spki_sha256_b64() extracts from the real certificate.
        assert!(roots.iter().any(|r| r == ISRG_X1_SPKI));
        // GTS Root R4 (the live anchor), GTS Root R1 (the anchor of the chain
        // an RSA-only offer gets) and GlobalSign ECC Root CA - R4 (the pinned
        // cross-sign backup).
        for pin in [
            "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=",
            GTS_ROOT_R1_SPKI,
            "CLOmM1/OXvSPjw5UOYbAf9GKOxImEp9hhku9W90fHMk=",
        ] {
            assert!(PINNED_SPKI_SHA256.contains(&pin));
            assert!(
                roots.iter().any(|r| r == pin),
                "pinned root {pin} is no longer a webpki-roots trust anchor"
            );
        }
        // The Let's Encrypt YE pins need ISRG Root X2 in the store: their
        // paths end there. It is not pinned, and ISRG Root YE is not in it.
        assert!(roots.iter().any(|r| r == ISRG_X2_SPKI));
        assert!(!PINNED_SPKI_SHA256.contains(&ISRG_X2_SPKI));
        assert!(!roots.iter().any(|r| r == ISRG_ROOT_YE_SPKI));
    }

    /// Every OTHER host the app's rustls clients dial (all of them validate
    /// against webpki-roots) must still chain to a root in the store. Chains
    /// measured 2026-10-07 and verified with `openssl s_client -CAfile`
    /// against ONLY the 1.0.9 roots. api.birdo.app / birdo.app and
    /// cloudflare-dns.com (DoH, also over 1.1.1.1, 1.0.0.1, 104.16.248.249,
    /// 104.16.249.249) are asserted above and in vpn/doh.rs. A host passes if
    /// ANY root its chain can end at is present (cross-signed roots give
    /// more than one valid path).
    #[test]
    fn every_other_host_the_app_dials_still_chains_to_a_webpki_root() {
        let roots = webpki_root_spki_pins();
        let hosts: &[(&str, &[(&str, &str)])] = &[
            // Update download: the manifest's github.com URL redirects here.
            // ECDSA: github.com <- Sectigo ... CA DV E36 <- Sectigo ... Root E46
            // (cross-signed by USERTrust ECC); RSA: ... DV R36 <- Root R46
            // (cross-signed by USERTrust RSA).
            (
                "github.com (ECDSA)",
                &[
                    (
                        "sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE=",
                        "Sectigo Public Server Authentication Root E46",
                    ),
                    (
                        "ICGRfpgmOUXIWcQ/HXPLQTkFPEFPoDyjvH7ohhQpjzs=",
                        "USERTrust ECC Certification Authority",
                    ),
                ],
            ),
            (
                "github.com (RSA)",
                &[
                    (
                        "Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q=",
                        "Sectigo Public Server Authentication Root R46",
                    ),
                    (
                        "x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4=",
                        "USERTrust RSA Certification Authority",
                    ),
                ],
            ),
            // release-assets / objects.githubusercontent.com: <- YR1 <- Root YR
            // (cross-signed by ISRG Root X1; Root YR itself is not in the store).
            (
                "release-assets.githubusercontent.com",
                &[(ISRG_X1_SPKI, "ISRG Root X1")],
            ),
        ];
        for (host, anchors) in hosts {
            assert!(
                anchors
                    .iter()
                    .any(|(pin, _)| roots.iter().any(|r| r == pin)),
                "{host}: none of {:?} is a webpki-roots trust anchor any more",
                anchors.iter().map(|(_, name)| *name).collect::<Vec<_>>()
            );
        }
    }

    // ISRG Root X1 (Let's Encrypt) DER — a stable public root cert. Its SPKI
    // SHA-256 is the well-known pin asserted below, proving our extraction
    // matches OkHttp / openssl byte-for-byte.
    const ISRG_X1_DER: &[u8] = include_bytes!("isrg_root_x1.der");
    const ISRG_X1_SPKI: &str = "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=";

    #[test]
    fn spki_extraction_matches_known_pin() {
        let cert = CertificateDer::from(ISRG_X1_DER.to_vec());
        let spki = spki_sha256_b64(&cert).expect("ISRG X1 should parse");
        assert_eq!(
            spki, ISRG_X1_SPKI,
            "SPKI extraction must match the canonical pin"
        );
    }

    #[test]
    fn isrg_pin_is_in_the_pinned_set() {
        assert!(PINNED_SPKI_SHA256.contains(&ISRG_X1_SPKI));
    }

    #[test]
    fn malformed_der_returns_none_and_does_not_panic() {
        let cert = CertificateDer::from(vec![0u8, 1, 2, 3, 4]);
        assert!(spki_sha256_b64(&cert).is_none());
    }

    /// Sectigo Public Server Authentication Root E46, which github.com
    /// chains to: a real SPKI pin, and not one of ours.
    const UNPINNED_SPKI: &str = "sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE=";

    /// MR-2537, the pin on one chain (step 3 asks it of each verified path),
    /// unchanged by the refusal getting a type: accepted when any
    /// certificate in the chain is pinned; refused
    /// when none is; refused (fail closed) when not one could be read.
    #[test]
    fn the_pin_accepts_a_pinned_chain_and_refuses_every_other() {
        assert!(!PINNED_SPKI_SHA256.contains(&UNPINNED_SPKI));
        let pinned = || Some(ISRG_X1_SPKI.to_string());
        let unpinned = || Some(UNPINNED_SPKI.to_string());
        let cases = [
            ("pinned", vec![pinned()], Ok(())),
            ("pinned further up", vec![unpinned(), pinned()], Ok(())),
            (
                "pinned past an unreadable one",
                vec![None, pinned()],
                Ok(()),
            ),
            ("unpinned", vec![unpinned()], Err(PinRejection::Mismatch)),
            (
                "unpinned and unreadable",
                vec![None, unpinned()],
                Err(PinRejection::Mismatch),
            ),
            (
                "unreadable",
                vec![None, None],
                Err(PinRejection::Unparseable),
            ),
            ("empty", vec![], Err(PinRejection::Unparseable)),
        ];
        for (case, chain, verdict) in cases {
            assert_eq!(pin_verdict(PINNED_SPKI_SHA256, chain), verdict, "{case}");
        }
        // Through the real extraction.
        let isrg = CertificateDer::from(ISRG_X1_DER.to_vec());
        let junk = CertificateDer::from(vec![0u8, 1, 2, 3, 4]);
        assert_eq!(
            pin_verdict(PINNED_SPKI_SHA256, [&junk, &isrg].map(spki_sha256_b64)),
            Ok(())
        );
        assert_eq!(
            pin_verdict(PINNED_SPKI_SHA256, [&junk].map(spki_sha256_b64)),
            Err(PinRejection::Unparseable)
        );
    }

    /// MR-2537: the verifier's refusal is an `InvalidCertificate` carrying
    /// its own type, and is recognised by that type, never by its words.
    #[test]
    fn the_pin_refusal_is_recognised_by_its_type() {
        for rejection in [PinRejection::Mismatch, PinRejection::Unparseable] {
            let tls = rejection.into_tls_error();
            assert!(matches!(
                tls,
                TlsError::InvalidCertificate(CertificateError::Other(_))
            ));
            assert_eq!(PinRejection::of(&tls), Some(rejection));
        }
        let others = [
            (
                "the same words, untyped",
                TlsError::General(PinRejection::Mismatch.label().to_string()),
            ),
            (
                "an issuer WebPKI does not trust",
                TlsError::InvalidCertificate(CertificateError::UnknownIssuer),
            ),
            (
                "another verifier's own reason",
                TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                    std::io::Error::other("x"),
                )))),
            ),
        ];
        for (case, other) in others {
            assert_eq!(PinRejection::of(&other), None, "{case}");
        }
    }

    /// MR-2537: the refusal is found where a failed request carries it: two
    /// `io::Error`s down (whose `source()` skips what they wrap) under
    /// reqwest's and hyper-util's layers, or, through a proxy, one down. A
    /// handshake that failed for any other reason is not a pin refusal.
    #[test]
    fn the_pin_refusal_is_found_in_a_failed_requests_chain() {
        for rejection in [PinRejection::Mismatch, PinRejection::Unparseable] {
            let failed = failed_handshake(rejection.into_tls_error());
            assert_eq!(PinRejection::in_chain(&*failed), Some(rejection));
            let proxied =
                std::io::Error::new(std::io::ErrorKind::InvalidData, rejection.into_tls_error());
            assert_eq!(PinRejection::in_chain(&proxied), Some(rejection));
        }
        let others: [(&str, Box<dyn StdError + Send + Sync>); 3] = [
            (
                "the same words, untyped",
                failed_handshake(TlsError::General(
                    PinRejection::Mismatch.label().to_string(),
                )),
            ),
            (
                "an issuer WebPKI does not trust",
                failed_handshake(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                )),
            ),
            (
                "connection refused",
                Box::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            ),
        ];
        for (case, other) in others {
            assert_eq!(PinRejection::in_chain(&*other), None, "{case}");
        }
    }

    /// MR-2548: an issuer WebPKI does not trust (an antivirus's or an office
    /// proxy's own root) is found in a failed request's chain by its type, at
    /// the depth reqwest hands it up and through a proxy; the pin's own
    /// refusal, another WebPKI refusal, the same words untyped and a refused
    /// connection are not it.
    #[test]
    fn an_untrusted_issuer_is_found_in_a_failed_requests_chain() {
        let unknown = || TlsError::InvalidCertificate(CertificateError::UnknownIssuer);
        assert!(untrusted_issuer_in_chain(&*failed_handshake(unknown())));
        assert!(untrusted_issuer_in_chain(&std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            unknown()
        )));
        let others: [(&str, Box<dyn StdError + Send + Sync>); 5] = [
            (
                "the pin's refusal",
                failed_handshake(PinRejection::Mismatch.into_tls_error()),
            ),
            (
                "an expired certificate",
                failed_handshake(TlsError::InvalidCertificate(CertificateError::Expired)),
            ),
            (
                "a name mismatch",
                failed_handshake(TlsError::InvalidCertificate(
                    CertificateError::NotValidForName,
                )),
            ),
            (
                "the same words, untyped",
                failed_handshake(TlsError::General(
                    "invalid peer certificate: UnknownIssuer".into(),
                )),
            ),
            (
                "connection refused",
                Box::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            ),
        ];
        for (case, other) in others {
            assert!(!untrusted_issuer_in_chain(&*other), "{case}");
        }
    }

    /// MR-2537, the wiring: the verifier refuses with the typed refusal and
    /// nothing else, so no refusal of the pin's can reach the client as an
    /// error it cannot tell from the network's.
    #[test]
    fn the_verifier_refuses_with_the_typed_refusal() {
        const SOURCE: &str = include_str!("cert_pin.rs");
        let verifier = &SOURCE[SOURCE.find("fn verify_server_cert(").unwrap()..];
        let verifier = &verifier[..verifier.find("\n    }").unwrap()];
        // Step 3 is the verified-path check, and nothing in the verifier
        // hashes the certificates as sent.
        assert!(verifier.contains("self.path.check("));
        assert!(!verifier.contains("spki_sha256_b64"));
        assert!(verifier.contains("Err(rejection.into_tls_error())"));
        assert!(!verifier.contains("General"));
    }

    // TEST-ONLY fixtures for the verified-path tests below, made once with
    // OpenSSL 3.5, P-256, valid 2026-01-01 to 2126-01-01, with every private
    // key discarded: a root; an intermediate it signed (pathlen 0); and a
    // leaf the intermediate signed for api.birdo.app (serverAuth). vpn/doh.rs
    // uses the same root and intermediate with a leaf for cloudflare-dns.com.
    // Nothing in the app trusts or pins any of them.
    const TEST_ROOT: &[u8] = include_bytes!("testdata/TEST-ONLY-path-root.der");
    const TEST_INTERMEDIATE: &[u8] = include_bytes!("testdata/TEST-ONLY-path-intermediate.der");
    const TEST_LEAF_API: &[u8] = include_bytes!("testdata/TEST-ONLY-path-leaf-api.der");
    const TEST_ROOT_SPKI: &str = "cWZLmNdvPUCYIBvkkKouubWG+xXvUhwo6QULURt4BC0=";
    const TEST_INTERMEDIATE_SPKI: &str = "M/0inGfLS1lSrLiby0pX+aNUDwwMdeTelx6QnGV9Nks=";

    // Real, public certificates as their servers sent them on 2026-12-11,
    // leaf first. api.birdo.app: its leaf and WE1 (it also sends GTS Root R4
    // cross-signed by GlobalSign, which no path below needs). dns.google:
    // its leaf and WE2.
    const BIRDO_APP_LEAF: &[u8] = include_bytes!("testdata/real-birdo-app-leaf-20261211.der");
    const GTS_WE1: &[u8] = include_bytes!("testdata/real-gts-we1.der");
    const DNS_GOOGLE_LEAF: &[u8] = include_bytes!("testdata/real-dns-google-leaf-20261211.der");
    const GTS_WE2: &[u8] = include_bytes!("testdata/real-gts-we2.der");
    const WE1_SPKI: &str = "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=";
    const GTS_ROOT_R4_SPKI: &str = "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=";

    // The pins added on 2026-12-22, and the certificates they come from, as
    // each CA publishes them: https://i.pki.goog/{wr1,r1}.crt and
    // https://letsencrypt.org/certs/gen-y/{int-ye1,int-ye2,int-ye3,root-ye}.der.
    // ISRG Root YE also exists as a copy signed by ISRG Root X2
    // (http://ye.i.lencr.org/), which Let's Encrypt's default chain includes.
    const GTS_WR1: &[u8] = include_bytes!("testdata/real-gts-wr1.der");
    const GTS_ROOT_R1: &[u8] = include_bytes!("testdata/real-gts-root-r1.der");
    const LE_YE1: &[u8] = include_bytes!("testdata/real-letsencrypt-ye1.der");
    const LE_YE2: &[u8] = include_bytes!("testdata/real-letsencrypt-ye2.der");
    const LE_YE3: &[u8] = include_bytes!("testdata/real-letsencrypt-ye3.der");
    const ISRG_ROOT_YE: &[u8] = include_bytes!("testdata/real-isrg-root-ye.der");
    const ISRG_ROOT_YE_CROSS_X2: &[u8] = include_bytes!("testdata/real-isrg-root-ye-cross-x2.der");
    const WR1_SPKI: &str = "yDu9og255NN5GEf+Bwa9rTrqFQ0EydZ0r1FCh9TdAW4=";
    const GTS_ROOT_R1_SPKI: &str = "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=";
    const YE1_SPKI: &str = "brzvtCELCIZUo4sD/qPX0ccRtPsd3DY6RfmxpOU9oB4=";
    const YE2_SPKI: &str = "s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=";
    const YE3_SPKI: &str = "ppiiCCS+BOR6GjPE+kiHMb6SAR8jox6QDiyibJwqz84=";
    const ISRG_ROOT_YE_SPKI: &str = "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=";
    const ISRG_X2_SPKI: &str = "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=";

    // Real, public leaves as their servers sent them on 2026-12-22.
    // api.birdo.app under an RSA-only offer (issuer WR1), and two of Let's
    // Encrypt's own test sites: one from YE2, and one from YR2, an RSA
    // intermediate nothing here pins, sent with YR2 and the copy of ISRG
    // Root YR that ISRG Root X1 signed.
    const BIRDO_APP_RSA_LEAF: &[u8] =
        include_bytes!("testdata/real-birdo-app-rsa-leaf-20261222.der");
    const LE_YE2_LEAF: &[u8] =
        include_bytes!("testdata/real-letsencrypt-test-site-ye2-leaf-20261222.der");
    const LE_YE2_LEAF_HOST: &str = "valid.ye.test-certs.letsencrypt.org";
    const LE_YR2_LEAF: &[u8] =
        include_bytes!("testdata/real-letsencrypt-test-site-yr2-leaf-20261222.der");
    const LE_YR2_LEAF_HOST: &str = "valid.x1.test-certs.letsencrypt.org";
    const LE_YR2: &[u8] = include_bytes!("testdata/real-letsencrypt-yr2.der");
    const ISRG_ROOT_YR_CROSS_X1: &[u8] = include_bytes!("testdata/real-isrg-root-yr-cross-x1.der");

    /// The eight pins every build before the 2026-12-22 additions carries.
    const PINS_BEFORE_2026_12_22: &[&str] = &[
        WE1_SPKI,
        GTS_ROOT_R4_SPKI,
        "CLOmM1/OXvSPjw5UOYbAf9GKOxImEp9hhku9W90fHMk=",
        ISRG_X1_SPKI,
        "K7rZOrXHknnsEhUH8nLL4MZkejquUuIvOIr6tCa0rbo=",
        "bdrBhpj38ffhxpubzkINl0rG+UyossdhcBYj+Zx2fcc=",
        "NYbU7PBwV4y9J67c4guWTki8FJ+uudrXL0a4V4aRcrg=",
        "0Bbh/jEZSKymTy3kTOhsmlHKBB32EDu1KojrP3YfV9c=",
    ];

    /// 2026-12-01T00:00:00Z and 2026-12-23T00:00:00Z.
    const DEC_1: u64 = 1_796_083_200;
    const DEC_23: u64 = 1_797_984_000;

    fn der(bytes: &'static [u8]) -> CertificateDer<'static> {
        CertificateDer::from(bytes)
    }

    fn test_only_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        assert!(roots.add(der(TEST_ROOT)).is_ok(), "the TEST-ONLY root");
        roots
    }

    fn mozilla_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        roots
    }

    /// The API verifier, all three steps, pinning `pins` on every host, over
    /// `roots`, for the chain `leaf` then `sent`, at 2026-12-01T00:00:00Z
    /// (every certificate above was valid then, so these tests do not age
    /// out with them). `Err(Some(_))` is the pin's refusal; `Err(None)` is
    /// any other, such as WebPKI's.
    fn verify_api(
        roots: RootCertStore,
        pins: &'static [&'static str],
        host: &str,
        leaf: &'static [u8],
        sent: &[&'static [u8]],
    ) -> Result<(), Option<PinRejection>> {
        verify_api_at(DEC_1, roots, pins, host, leaf, sent)
    }

    /// The same at `now` (seconds since the Unix epoch): the leaves of
    /// 2026-12-22 were not yet valid on 1 December.
    fn verify_api_at(
        now: u64,
        roots: RootCertStore,
        pins: &'static [&'static str],
        host: &str,
        leaf: &'static [u8],
        sent: &[&'static [u8]],
    ) -> Result<(), Option<PinRejection>> {
        let provider = Arc::new(tls_provider());
        let verifier = pinning_verifier(roots, PinScope::AllHosts, pins, &provider);
        let sent: Vec<CertificateDer<'static>> = sent.iter().copied().map(der).collect();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
        verifier
            .verify_server_cert(&der(leaf), &sent, &name(host), &[], now)
            .map(|_| ())
            .map_err(|refusal| PinRejection::of(&refusal))
    }

    /// NEGATIVE. The server chooses what it sends after its leaf, and WebPKI
    /// ignores whatever no path needs. So a chain WebPKI accepts through a CA
    /// nothing pins, with a pinned certificate appended that is on no path
    /// from the leaf (ISRG Root X1: public, and pinned), must be refused by
    /// the pin. Checked over the chain as SENT, it was accepted.
    #[test]
    fn an_appended_pinned_certificate_off_the_verified_path_is_refused() {
        assert!(PINNED_SPKI_SHA256.contains(&ISRG_X1_SPKI));
        let verify = |sent: &[&'static [u8]]| {
            verify_api(
                test_only_roots(),
                PINNED_SPKI_SHA256,
                "api.birdo.app",
                TEST_LEAF_API,
                sent,
            )
        };
        // Without it: refused by the pin (step 3), so WebPKI (step 1) passed.
        assert_eq!(
            verify(&[TEST_INTERMEDIATE]),
            Err(Some(PinRejection::Mismatch))
        );
        assert_eq!(
            verify(&[TEST_INTERMEDIATE, ISRG_X1_DER]),
            Err(Some(PinRejection::Mismatch)),
            "a pinned certificate on no verified path satisfied the pin"
        );
    }

    /// POSITIVE. A chain whose verified path holds a pinned intermediate is
    /// accepted: the TEST-ONLY chain with only its intermediate pinned, and
    /// the live api.birdo.app chain (leaf -> WE1 -> GTS Root R4), whose WE1
    /// is pinned.
    #[test]
    fn a_pinned_intermediate_on_the_verified_path_is_accepted() {
        assert_eq!(
            spki_sha256_b64(&der(TEST_INTERMEDIATE)).as_deref(),
            Some(TEST_INTERMEDIATE_SPKI)
        );
        assert_eq!(
            verify_api(
                test_only_roots(),
                &[TEST_INTERMEDIATE_SPKI],
                "api.birdo.app",
                TEST_LEAF_API,
                &[TEST_INTERMEDIATE],
            ),
            Ok(())
        );
        assert_eq!(spki_sha256_b64(&der(GTS_WE1)).as_deref(), Some(WE1_SPKI));
        assert!(PINNED_SPKI_SHA256.contains(&WE1_SPKI));
        assert_eq!(
            verify_api(
                mozilla_roots(),
                PINNED_SPKI_SHA256,
                "api.birdo.app",
                BIRDO_APP_LEAF,
                &[GTS_WE1],
            ),
            Ok(())
        );
    }

    /// POSITIVE, and what a pin means, made explicit: a chain whose ONLY
    /// pinned SPKI is its trust anchor is accepted, though the server does
    /// not send the anchor. That is what a pin on a root means to Android's
    /// OkHttp, which pins the chain it has cleaned, ending at the root. On
    /// the real pin set it means a pinned ROOT accepts every chain that
    /// verifies to it: dns.google's (leaf -> WE2, neither pinned) verifies to
    /// the pinned GTS Root R4.
    #[test]
    fn a_pinned_trust_anchor_alone_is_accepted() {
        assert_eq!(
            spki_sha256_b64(&der(TEST_ROOT)).as_deref(),
            Some(TEST_ROOT_SPKI)
        );
        assert_eq!(
            verify_api(
                test_only_roots(),
                &[TEST_ROOT_SPKI],
                "api.birdo.app",
                TEST_LEAF_API,
                &[TEST_INTERMEDIATE],
            ),
            Ok(()),
            "a pinned trust anchor did not count"
        );
        for unpinned in [DNS_GOOGLE_LEAF, GTS_WE2] {
            let spki = spki_sha256_b64(&der(unpinned)).expect("a real certificate parses");
            assert!(!PINNED_SPKI_SHA256.contains(&spki.as_str()));
        }
        assert!(PINNED_SPKI_SHA256.contains(&GTS_ROOT_R4_SPKI));
        assert_eq!(
            verify_api(
                mozilla_roots(),
                PINNED_SPKI_SHA256,
                "dns.google",
                DNS_GOOGLE_LEAF,
                &[GTS_WE2],
            ),
            Ok(()),
            "a pinned trust anchor did not count"
        );
    }

    /// The pins added on 2026-12-22 are the keys of the certificates their
    /// CAs publish, each is in the set once, and the older eight are all
    /// still there: a pin is added, never swapped.
    #[test]
    fn the_added_pins_are_their_cas_published_keys() {
        for (name, cert, pin) in [
            ("WR1", GTS_WR1, WR1_SPKI),
            ("GTS Root R1", GTS_ROOT_R1, GTS_ROOT_R1_SPKI),
            ("YE1", LE_YE1, YE1_SPKI),
            ("YE2", LE_YE2, YE2_SPKI),
            ("YE3", LE_YE3, YE3_SPKI),
            ("ISRG Root YE", ISRG_ROOT_YE, ISRG_ROOT_YE_SPKI),
            (
                "ISRG Root YE, signed by X2",
                ISRG_ROOT_YE_CROSS_X2,
                ISRG_ROOT_YE_SPKI,
            ),
        ] {
            assert_eq!(spki_sha256_b64(&der(cert)).as_deref(), Some(pin), "{name}");
            assert_eq!(
                PINNED_SPKI_SHA256.iter().filter(|p| **p == pin).count(),
                1,
                "{name}"
            );
            assert!(!PINS_BEFORE_2026_12_22.contains(&pin), "{name}");
        }
        for pin in PINS_BEFORE_2026_12_22 {
            assert!(PINNED_SPKI_SHA256.contains(pin), "{pin} was removed");
        }
        assert_eq!(PINNED_SPKI_SHA256.len(), 14);
    }

    /// The chain Cloudflare serves for birdo.app to an RSA-only offer: leaf
    /// -> WR1 -> GTS Root R1. Accepted with today's set, on either pin alone,
    /// and refused by the pin with the older eight.
    #[test]
    fn the_rsa_chain_of_birdo_app_is_accepted() {
        let verify = |pins: &'static [&'static str]| {
            verify_api_at(
                DEC_23,
                mozilla_roots(),
                pins,
                "api.birdo.app",
                BIRDO_APP_RSA_LEAF,
                &[GTS_WR1],
            )
        };
        assert_eq!(verify(PINNED_SPKI_SHA256), Ok(()));
        assert_eq!(verify(&[WR1_SPKI]), Ok(()));
        assert_eq!(verify(&[GTS_ROOT_R1_SPKI]), Ok(()));
        assert_eq!(
            verify(PINS_BEFORE_2026_12_22),
            Err(Some(PinRejection::Mismatch))
        );
    }

    /// A Let's Encrypt chain as its servers send it today: leaf -> YE2 ->
    /// ISRG Root YE as ISRG Root X2 signed it. It ends at ISRG Root X2, which
    /// is not pinned, so the YE pins are what accepts it: today's set does,
    /// YE2 or ISRG Root YE alone does, and the older eight are refused.
    #[test]
    fn a_lets_encrypt_ye_chain_is_accepted_only_with_the_added_pins() {
        let verify = |pins: &'static [&'static str]| {
            verify_api_at(
                DEC_23,
                mozilla_roots(),
                pins,
                LE_YE2_LEAF_HOST,
                LE_YE2_LEAF,
                &[LE_YE2, ISRG_ROOT_YE_CROSS_X2],
            )
        };
        assert_eq!(verify(PINNED_SPKI_SHA256), Ok(()));
        assert_eq!(verify(&[YE2_SPKI]), Ok(()));
        assert_eq!(verify(&[ISRG_ROOT_YE_SPKI]), Ok(()));
        assert_eq!(
            verify(PINS_BEFORE_2026_12_22),
            Err(Some(PinRejection::Mismatch))
        );
        assert_eq!(verify(&[ISRG_X1_SPKI]), Err(Some(PinRejection::Mismatch)));
    }

    /// The limit of the YE pins. Without the copy of ISRG Root YE that ISRG
    /// Root X2 signed, WebPKI has no path to a root in the store and refuses
    /// before the pin is asked. With ISRG Root YE itself as a root (a
    /// TEST-ONLY store: webpki-roots does not hold it) the same two
    /// certificates are accepted.
    #[test]
    fn a_ye_chain_without_its_cross_signed_root_needs_root_ye_in_the_store() {
        let verify = |roots: RootCertStore| {
            verify_api_at(
                DEC_23,
                roots,
                PINNED_SPKI_SHA256,
                LE_YE2_LEAF_HOST,
                LE_YE2_LEAF,
                &[LE_YE2],
            )
        };
        assert_eq!(verify(mozilla_roots()), Err(None));
        let mut roots = RootCertStore::empty();
        assert!(roots.add(der(ISRG_ROOT_YE)).is_ok(), "ISRG Root YE");
        assert_eq!(verify(roots), Ok(()));
    }

    /// CONTROL. The pin on ISRG Root X1 covers Let's Encrypt intermediates
    /// that have no pin of their own, on every path that ends at X1: here
    /// YR2, as Let's Encrypt serves it. E7, E8 and E9 have no pins for the
    /// same reason: their issuer URLs serve copies X1 signed. (No E7 leaf
    /// here: Let's Encrypt no longer issues from E7, and none was found to
    /// use.) It passes with the older eight pins too, and fails without the
    /// X1 pin.
    #[test]
    fn the_isrg_root_x1_pin_covers_an_unpinned_intermediate() {
        for cert in [LE_YR2_LEAF, LE_YR2, ISRG_ROOT_YR_CROSS_X1] {
            let spki = spki_sha256_b64(&der(cert)).expect("a real certificate parses");
            assert!(!PINNED_SPKI_SHA256.contains(&spki.as_str()));
        }
        let verify = |pins: &'static [&'static str]| {
            verify_api_at(
                DEC_23,
                mozilla_roots(),
                pins,
                LE_YR2_LEAF_HOST,
                LE_YR2_LEAF,
                &[LE_YR2, ISRG_ROOT_YR_CROSS_X1],
            )
        };
        assert_eq!(verify(PINNED_SPKI_SHA256), Ok(()));
        assert_eq!(verify(PINS_BEFORE_2026_12_22), Ok(()));
        assert_eq!(
            verify(&[
                WE1_SPKI,
                GTS_ROOT_R4_SPKI,
                YE1_SPKI,
                YE2_SPKI,
                YE3_SPKI,
                ISRG_ROOT_YE_SPKI,
            ]),
            Err(Some(PinRejection::Mismatch))
        );
    }

    /// The anchor's hash is its certificate's: a `TrustAnchor` carries the
    /// SubjectPublicKeyInfo with its outer SEQUENCE stripped, and
    /// `anchor_spki_sha256_b64` wraps it back (a P-256 root, short DER
    /// length; an RSA 4096 root, two length bytes).
    #[test]
    fn a_trust_anchor_hashes_like_its_certificate() {
        for root in [TEST_ROOT, ISRG_X1_DER] {
            let cert = der(root);
            let anchor = webpki::anchor_from_trusted_cert(&cert).expect("a root parses");
            assert_eq!(
                Some(anchor_spki_sha256_b64(&anchor)),
                spki_sha256_b64(&cert)
            );
        }
    }

    /// The shared check, with the pins chosen per case, over the TEST-ONLY
    /// chain leaf -> intermediate -> root, sent with ISRG Root X1 appended:
    /// a certificate ON the verified path matches (the leaf, the
    /// intermediate, the root that was never sent); the appended one does
    /// not. A chain with no verified path is refused whatever is pinned.
    #[test]
    fn the_verified_path_pins_match_on_the_path_and_only_there() {
        let provider = tls_provider();
        let path = VerifiedPathPins::new(Arc::new(test_only_roots()), &provider);
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_796_083_200));
        let leaf = spki_sha256_b64(&der(TEST_LEAF_API)).expect("the TEST-ONLY leaf parses");
        let sent = [der(TEST_INTERMEDIATE), der(ISRG_X1_DER)];
        let cases: [(&str, &[&str], Result<(), PinRejection>); 5] = [
            ("the root, never sent", &[TEST_ROOT_SPKI], Ok(())),
            ("the intermediate", &[TEST_INTERMEDIATE_SPKI], Ok(())),
            ("the leaf", &[leaf.as_str()], Ok(())),
            (
                "appended, on no path",
                &[ISRG_X1_SPKI],
                Err(PinRejection::Mismatch),
            ),
            ("nothing", &[], Err(PinRejection::Mismatch)),
        ];
        for (case, pins, want) in cases {
            assert_eq!(
                path.check(&der(TEST_LEAF_API), &sent, now, pins),
                want,
                "{case}"
            );
        }
        // The intermediate pinned but not sent: no path verifies.
        assert_eq!(
            path.check(&der(TEST_LEAF_API), &[], now, &[TEST_INTERMEDIATE_SPKI]),
            Err(PinRejection::Mismatch)
        );
    }

    #[test]
    fn config_builds_without_panicking() {
        let _ = rustls_config();
    }

    #[test]
    fn scoped_config_builds_without_panicking() {
        let _ = rustls_config_pinning_birdo_hosts_only();
    }

    fn name(host: &str) -> ServerName<'static> {
        ServerName::try_from(host.to_string()).expect("valid server name")
    }

    #[test]
    fn birdo_hosts_are_in_pin_scope() {
        for host in ["birdo.app", "api.birdo.app", "updates.birdo.app"] {
            assert!(is_birdo_host(&name(host)), "{host} must stay pinned");
        }
    }

    #[test]
    fn third_party_download_hosts_are_out_of_pin_scope() {
        // The installer download leg. Pinning these against Birdo's CA set
        // cannot succeed — see `rustls_config_pinning_birdo_hosts_only`.
        for host in ["github.com", "objects.githubusercontent.com"] {
            assert!(!is_birdo_host(&name(host)), "{host} must not be pinned");
        }
    }

    #[test]
    fn lookalike_domains_are_not_treated_as_birdo_hosts() {
        // The suffix match is dot-anchored, so a registerable lookalike must
        // NOT inherit Birdo's scope. (Being in scope would only ever make a
        // connection stricter, but the predicate is security-relevant enough
        // that its boundaries are worth pinning down in a test.)
        for host in [
            "notbirdo.app",
            "birdo.app.example.com",
            "birdo.apple",
            "xbirdo.app",
        ] {
            assert!(!is_birdo_host(&name(host)), "{host} is not a Birdo host");
        }
    }

    #[test]
    fn host_matching_is_case_insensitive() {
        assert!(is_birdo_host(&name("API.BIRDO.APP")));
    }

    #[test]
    fn ip_literals_are_not_birdo_hosts() {
        assert!(!is_birdo_host(&name("203.0.113.7")));
    }
}
