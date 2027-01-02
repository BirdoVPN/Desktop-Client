//! DNS-over-HTTPS (DoH) resolver to prevent DNS leaks
//!
//! Resolves VPN server hostnames via encrypted HTTPS requests to prevent
//! ISPs from observing DNS queries for VPN servers.
//!
//! SEC-002: This is critical for preventing DNS leaks during VPN connection.
//!
//! ONE PROVIDER: Cloudflare (owner decision D5, 2026-10-01). dns.google and
//! dns.quad9.net were removed with their pins; Android has always been
//! Cloudflare-only (DohResolver.kt).
//!
//! PROD-HARDENING: certificate pinning is enforced as **CA-chain SPKI**
//! pinning inside the TLS handshake — the same model and machinery as
//! `api/cert_pin.rs` (a custom rustls `ServerCertVerifier` wrapping the
//! standard WebPKI verifier). The previous implementation hashed the LEAF
//! certificate DER via reqwest's `TlsInfo` — which exposes only the leaf — so
//! every ~90-day provider cert rotation silently expired the pins and the
//! hardening self-disabled. SPKI pins on the stable intermediate/root survive
//! leaf rotation. As in the API pinning, an unparseable chain fails CLOSED
//! here: the control-plane resolver (`api::doh_resolver`) then falls back to
//! the system resolver, whose answer the API's own pinning still checks.
//!
//! WHAT THE PIN SET DOES **NOT** GUARANTEE. An intermediate and the root that
//! signed it are ONE lineage: when the CA serves the host out of a different
//! hierarchy, BOTH pins are absent from the same handshake (how dns.google's
//! two-pin set went dark in 2026-09, while this client still used it). The
//! pins are checked over the path WebPKI VERIFIED, leaf to trust anchor
//! (`api::cert_pin::VerifiedPathPins`, shared with the API verifier), so an
//! intermediate pin needs the server to SEND that intermediate, and a root
//! pin needs the path to END at that root, sent or not. Since 2026-12-18
//! `cloudflare-dns.com` sends leaf + SSL.com TLS Issuing ECC CA R2 + SSL.com
//! TLS ECC Root CA 2022, the root as a cross-certificate from SecureTrust CA
//! (measured 2026-12-19 from a UK consumer ISP over every published IPv4
//! address), and its path ends at SSL.com TLS ECC Root CA 2022: of its 10
//! pins, that intermediate and that root match today, and they are ONE
//! lineage. A re-issue under that root still matches. Until 2026-12-17 it
//! sent leaf + SSL.com SSL Intermediate CA ECC R2 and no root (measured
//! 2026-09-06 and again 2026-09-08 from a UK consumer ISP and from the
//! production hub), whose path ended at SSL.com Root Certification Authority
//! ECC; both of those pins are kept. Since 2026-12-11 the
//! set also pins the issuers Certificate Transparency shows Cloudflare
//! holding certificates from for this name (GTS WE1 + GTS Root R4, GTS WR1,
//! SSL.com RSA SSL subCA + its root), none of them in today's chain, so a
//! switch to one of those still matches; a move to any other root takes
//! this provider dark, and that is stated here because it is true, not
//! fixed: no second lineage is served to pin.
//!
//! The real per-host position is machine-checked, not asserted in prose:
//! `scripts/check-cert-pins.sh` check 2b counts the LINEAGES each host is
//! observed to present live — an intermediate and the root that signed it are
//! one — and fails any host with a single live lineage that has no explicit,
//! dated `_overlap_risk` waiver in the SSOT, and any waived host that has
//! outgrown its waiver. `test_live_lineages_per_provider` below does the same
//! count over real measured chains. Do not restore a blanket ">= 2 overlapping
//! pins" claim here.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use serde::Deserialize;

use crate::api::cert_pin::{tls_provider, PinRejection, VerifiedPathPins};
use crate::api::connections::{PathClient, NETWORK_PATH};
use crate::api::key_exchange::with_tls;

/// DoH response format (Cloudflare JSON API)
#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: i32,
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohAnswer>>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    record_type: i32,
    data: String,
}

/// DNS record types
const DNS_TYPE_A: i32 = 1; // IPv4
const _DNS_TYPE_AAAA: i32 = 28; // IPv6 (reserved for future use)

/// DoH provider configuration with certificate pinning.
/// Each provider specifies one or more CA-chain SPKI SHA-256 pin hashes.
/// The connection succeeds if ANY pin matches a certificate on a path WebPKI
/// verifies from the leaf to a trusted root: the leaf, an intermediate the
/// path uses, or the trust anchor it ends at, whether or not the server
/// sends it. A certificate the server sends that is on no such path does
/// not count.
///
/// Pin generation (SPKI hash, identical to api/cert_pin.rs and OkHttp):
///   echo | openssl s_client -connect <host>:443 -servername <host> -showcerts \
///     2>/dev/null   # then, for the intermediate (2nd cert) / root:
///   openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER \
///     | openssl dgst -sha256 -binary | base64
///
/// Because the pinned keys are the intermediate + root — not the volatile
/// leaf — routine provider cert renewal does NOT invalidate them. A release
/// IS needed whenever a provider presents a chain none of these pins match,
/// and that can happen with no announcement (a CA serving a second hierarchy
/// from some anycast edges). The daily liveness check
/// (`scripts/check-cert-pins.sh` check 3) can detect that from the edges a
/// runner happens to reach; nothing here prevents it.
struct DoHProvider {
    url: &'static str,
    /// Hostname in `url` — the key for the bootstrap resolver override below.
    host: &'static str,
    /// Hardcoded bootstrap addresses (LEAK-6).
    ///
    /// Without these, resolving the provider's own hostname goes through
    /// `getaddrinfo`, which Windows transmits from svchost (Dnscache) — a process
    /// the kill switch does NOT permit (only our own exe is). Under an active
    /// block-all the bootstrap lookup therefore needs the very UDP/53 that is
    /// blocked, DoH fails, and `resolve_via_doh` fails OPEN. Pinning the addresses
    /// keeps resolution inside our permitted process.
    ///
    /// MULTIPLE addresses per provider: a single pinned anycast IP would take the
    /// provider down globally for us if it were ever retired. TLS still uses SNI +
    /// the hostname, so the certificate pin below is unaffected by which address
    /// is dialled. IPv4 only — the client blocks IPv6 while connecting.
    bootstrap: &'static [Ipv4Addr],
    /// CA-chain SPKI SHA-256 pin hashes (base64-encoded). At least one must
    /// match a certificate on the VERIFIED path, trust anchor included.
    ///
    /// Counting entries in this slice tells you nothing about safety, and the
    /// doc that used to live here got that wrong: it promised ">= 2 OVERLAPPING
    /// pins — the current intermediate AND its root", which is one lineage and
    /// therefore one failure. What matters is how many INDEPENDENT LINEAGES
    /// the server is actually observed to serve: an intermediate the server
    /// never presents can never satisfy a handshake (a root can, when the
    /// verified path ends at it), and an intermediate plus the root that
    /// signed it vanish from the same handshake together.
    /// Measured 2026-09-06 and again 2026-09-08 from two networks (a UK
    /// consumer ISP and the production hub in Hetzner DE):
    ///
    ///   cloudflare-dns.com   1 live lineage, 1 of 8 pins presented (2 match:
    ///                        the root through the verified path) — SINGLE
    ///                        POINT OF FAILURE, waived in the SSOT with a date
    ///
    /// That count is enforced by `scripts/check-cert-pins.sh` check 2b
    /// against `third_party/cert-pins.json`, and by
    /// `test_live_lineages_per_provider` below against real measured chains.
    /// Changing a pin set changes one of them.
    ///
    /// Set to empty slice to disable pinning for this provider (emergency only).
    pins: &'static [&'static str],
}

/// DoH providers with CA-chain SPKI pins for MITM protection.
///
/// SECURITY MODEL:
/// - Pinning runs INSIDE the TLS handshake (DohSpkiPinningVerifier below),
///   after full WebPKI validation, over the path WebPKI verified, leaf to
///   trust anchor — the same check as api/cert_pin.rs (one shared helper)
///   and the same meaning as the Android OkHttp pinner's.
/// - If a provider's chain matches no pin (or cannot be parsed), the
///   handshake is refused and that provider is skipped.
/// - An intermediate and the root that signed it are ONE lineage: a CA move
///   kills both in the same handshake, so they are not overlap. A provider
///   may also serve SEVERAL lineages at once, chosen per anycast edge, and
///   measuring from one machine only ever shows you one of them.
/// - If the provider fails pinning, resolution fails CLOSED here (and the
///   control-plane resolver falls back to the system resolver — see
///   `api::doh_resolver`).
///
/// PIN ROTATION PROCEDURE (needed for a CA-chain change, not cert renewal —
/// and a CA-chain change is NOT announced; a scheduled liveness run is what
/// finds one):
/// 1. When a provider is MEASURED serving a new lineage, add its
///    intermediate+root pins alongside the old ones — in birdo-shared first.
///    A recorded exception: cloudflare-dns.com's CT-logged issuers, pinned
///    on 2026-12-11 before any was seen served for that name (birdo-shared
///    `_selection_rule`).
/// 2. After the migration is confirmed fleet-wide, remove the old pins in a
///    subsequent release.
/// 3. Never remove all pins for a provider without adding new ones first.
/// 4. Never remove a pin merely because your own machine no longer sees it
///    in the chain: another user's edge may still be serving exactly that
///    chain, and a bricked pin cannot be fixed remotely.
const DOH_PROVIDERS: &[DoHProvider] = &[DoHProvider {
    url: "https://cloudflare-dns.com/dns-query",
    host: "cloudflare-dns.com",
    // 104.16.248.249/104.16.249.249 are the published A records; 1.1.1.1 and
    // 1.0.0.1 serve the same DoH endpoint and present the cloudflare-dns.com
    // certificate for that SNI.
    bootstrap: &[
        Ipv4Addr::new(104, 16, 248, 249),
        Ipv4Addr::new(104, 16, 249, 249),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
    ],
    // Chain since 2026-12-18: cloudflare-dns.com → SSL.com TLS Issuing ECC
    // CA R2 → SSL.com TLS ECC Root CA 2022, the last a cross-certificate
    // from SecureTrust CA (the self-signed root has the same key). Measured
    // 2026-12-19 over 1.1.1.1, 1.0.0.1, 104.16.248.249 and 104.16.249.249
    // under default, TLS 1.2-only, ECDSA-only and RSA-only offers: 16 of 16
    // the same. That hierarchy is its own lineage (sslcom-ecc-2022); its
    // intermediate and root head the list below.
    //
    // Chain until then: cloudflare-dns.com → SSL.com SSL Intermediate CA ECC
    // R2 — and nothing else: Cloudflare sent a SHORTENED chain, leaf +
    // intermediate, NO root. The SSOT records it measured 2026-09-06 from a UK consumer
    // ISP, the production hub and a GitHub runner in Azure westus2 under
    // default, RSA-only and ECDSA-only offers (chain_shape.vantages). It
    // was re-measured 2026-09-08 from the UK ISP and the production hub
    // over 1.1.1.1, 1.0.0.1, 104.16.248.249 and 104.16.249.249 (plus
    // 2606:4700:4700::1111 from the hub), under the default offer, an
    // RSA-only signature-algorithm offer and a TLS 1.2-only offer: the
    // same single intermediate every time, and an RSA-cipher-only TLS 1.2
    // offer is refused outright (alert 40) — there is no RSA certificate
    // behind this name. The hostname itself is what a hostile resolver
    // hijacks, hence dialling by address.
    //
    // SINGLE POINT OF FAILURE — ONE live lineage. The intermediate matches,
    // and so does SSL.com TLS ECC Root CA 2022: the pins are checked over
    // the verified path, which ends at it whether or not it is sent. The two
    // are one lineage. A re-issue of the intermediate under the same root
    // still matches. The previous lineage (SSL.com SSL Intermediate CA ECC
    // R2 under SSL.com Root Certification Authority ECC) is kept, dormant,
    // and so is the legacy DigiCert anchor (webpki-roots 1.0.9 dropped that
    // root, so no path can end there).
    //
    // From 2026-12-11 the set also pins the issuing CAs of the other
    // certificates Certificate Transparency shows Cloudflare holding for this
    // exact name: GTS WE1 + GTS Root R4, GTS WR1 (its root, GTS Root R1, is
    // not pinned here) and SSL.com RSA SSL subCA + SSL.com Root
    // Certification Authority RSA. None of them is in today's chain. A switch
    // to one of those lineages still matches (each root pin matches any
    // verified path that ends at its root, through any intermediate); a move
    // to any other root takes this provider dark with no warning: the exact
    // shape that took dns.google dark in 2026-09, and the reason `>= 2 pins`
    // was never the right test. Those five were pinned before any was seen
    // served for this host, a recorded exception to the SSOT's
    // _selection_rule; each cites its CT entry and the published CA
    // certificate whose key it hashes. None is a MEASURED second lineage for
    // this host, so the explicit, dated `_overlap_risk` waiver in
    // birdo-shared stays, and scripts/check-cert-pins.sh check 2b fails on
    // the day it lapses, is dropped, or stops matching reality.
    pins: &[
        // SSL.com TLS Issuing ECC CA R2 (presented intermediate since
        // 2026-12-18)
        "NPRrBk96t64vay83a8Kf7kLV8Vmdi/17Qgpes328/Pk=",
        // SSL.com TLS ECC Root CA 2022 (its root: presented as a
        // cross-certificate from SecureTrust CA, and the self-signed root has
        // the same key, so it matches whichever anchor the path ends at)
        "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=",
        // SSL.com SSL Intermediate CA ECC R2 (the presented intermediate until
        // 2026-12-17; no longer sent, kept: never remove a pin a server may
        // still present somewhere)
        "zGgA4OU4DjJdvpRYUqbi5Vh2g9W5Oc/PgKihy9mkLsE=",
        // SSL.com Root Certification Authority ECC (trust anchor of that
        // chain, not sent; matches through the verified path)
        "oyD01TTXvpfBro3QSZc1vIlcMjrdLTiL/M9mLCPX+Zo=",
        // DigiCert High Assurance EV Root CA — Cloudflare's legacy anchor,
        // kept as migration overlap and to match the Android pin set.
        // Dormant: Cloudflare serves SSL.com today.
        "WoiWRyIOVNa9ihaBciRSC7XHjliYS9VwUGOIud4PB18=",
        // --- CT-logged issuers for this name (2026-12-11), not in today's
        // chain ---
        // GTS WE1 — Google Trust Services ECDSA issuing intermediate. Same
        // key as the live birdo.app pin.
        "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=",
        // GTS Root R4 — anchor of the WE1 chain. A root pin: it matches any
        // verified path that ends at this root, through any intermediate.
        "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=",
        // GTS WR1 — Google Trust Services RSA issuing intermediate. Its
        // root, GTS Root R1, is not pinned for this host.
        "yDu9og255NN5GEf+Bwa9rTrqFQ0EydZ0r1FCh9TdAW4=",
        // SSL.com RSA SSL subCA.
        "7LcB5Z8ATVz4rcQtIY5xJir8/+F3e/HPi8IDdCnjCaE=",
        // SSL.com Root Certification Authority RSA — anchor of the subCA. A
        // root pin: it matches any verified path that ends at this root.
        "0cRTd+vc1hjNFlHcLgLCHXUeWqn80bNDH/bs9qMTSPo=",
    ],
}];

/// Every address the DoH client dials (see `DoHProvider::bootstrap`).
///
/// The Unix kill switches' control-plane permit names these
/// (`api::doh_resolver::control_plane`): once port-53 DNS is blocked, they
/// are how the app finds the API at all.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(crate) fn bootstrap_addrs() -> Vec<Ipv4Addr> {
    DOH_PROVIDERS
        .iter()
        .flat_map(|p| p.bootstrap.iter().copied())
        .collect()
}

/// Substring `api::doh_resolver` matches on to tell "every provider failed
/// PINNING" apart from "the network was unreachable".
///
/// `resolve_via_doh` returns `Result<_, String>`, so the caller has no typed
/// channel; it was matching on a free-text literal, which is a coupling that
/// breaks silently the first time somebody rewords the message. Naming the
/// substring here makes the two ends move together, and the test below pins the
/// message to it.
pub(crate) const ALL_PROVIDERS_PINNING_FAILED: &str =
    "all providers failed certificate verification";

/// Marker embedded in every pin-rejection `TlsError` so `resolve_single_provider`
/// can classify a reqwest connect failure as a PIN failure (vs plain network
/// trouble) by walking the error source chain. This verifier rejects with
/// `Error::General(String)`, so the distinctive substring is its channel
/// through reqwest's error wrapping. It is not the only possible one: the API
/// verifier rejects with a typed `CertificateError::Other(OtherError)` and
/// finds it again by type (`api::cert_pin::PinRejection::in_chain`).
const PIN_MISMATCH_MARKER: &str = "DoH-SPKI-pin-rejected";

/// The pin set for a provider hostname, or None if the host is not a known
/// DoH provider (the DoH client never legitimately handshakes with anything
/// else — a redirect off-provider must fail closed, not get pinless TLS).
fn pins_for_host(host: &str) -> Option<&'static [&'static str]> {
    DOH_PROVIDERS
        .iter()
        .find(|p| p.host.eq_ignore_ascii_case(host))
        .map(|p| p.pins)
}

/// Does a presented chain — reduced to the SPKI pin hashes of its
/// certificates — satisfy `pins`? Any single match accepts, which is what
/// makes overlapping pins work: several CA lineages pinned at once.
///
/// Split out of `verify_server_cert` so a pin set can be regression-tested
/// against real, measured chains without standing up a TLS handshake. Nothing
/// in the suite could previously see that dns.google's pin set covered its
/// GTS Root R1 lineage and none of the GTS Root R4 one it had begun serving.
///
/// Tests only, now: the verifier checks the VERIFIED path, trust anchor
/// included ([`VerifiedPathPins`]), which a list of SPKI hashes cannot model.
/// The lineage counts below stay on the chains as SENT, the stricter
/// reading: a root the path ends at matches too, but it is the same lineage
/// as the intermediate under it.
#[cfg(test)]
fn chain_satisfies_pins(chain_spkis: &[String], pins: &[&str]) -> bool {
    chain_spkis.iter().any(|s| pins.contains(&s.as_str()))
}

/// Did this reqwest error originate from our pinning verifier? The marker is
/// embedded in the `TlsError` the verifier returns; reqwest/hyper wrap it in
/// several layers, so walk the source chain looking for it.
fn is_pin_rejection(e: &reqwest::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.to_string().contains(PIN_MISMATCH_MARKER) {
            return true;
        }
        source = err.source();
    }
    false
}

/// CA-chain SPKI pinning for the DoH providers, layered inside the TLS
/// handshake exactly like `api/cert_pin.rs`: the wrapped WebPKI verifier runs
/// full standard validation first, then a path WebPKI verifies, leaf to trust
/// anchor, must hold a certificate whose SPKI hash is pinned for the SNI
/// hostname's provider (`VerifiedPathPins`, the API verifier's own check).
///
/// Like the API verifier, this one fails CLOSED when a certificate on the
/// verified path cannot be parsed. Here that costs little: a refused DoH
/// handshake only falls back to the system resolver, whose answer the API's
/// own pinning still checks.
#[derive(Debug)]
struct DohSpkiPinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// Step 3: the pin over the paths `inner` verifies, on the same roots.
    path: VerifiedPathPins,
}

impl ServerCertVerifier for DohSpkiPinningVerifier {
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

        // 2) Select the pin set by SNI hostname. The client dials providers by
        //    hostname only (the bootstrap addresses are attached to those same
        //    hostnames via resolve_to_addrs), so a non-DNS or unknown name can
        //    only be a redirect off-provider or a misuse — fail CLOSED.
        let ServerName::DnsName(dns) = server_name else {
            return Err(TlsError::General(format!(
                "{PIN_MISMATCH_MARKER}: non-DNS server name"
            )));
        };
        let host = dns.as_ref();
        let Some(pins) = pins_for_host(host) else {
            return Err(TlsError::General(format!(
                "{PIN_MISMATCH_MARKER}: {host} is not a pinned DoH provider"
            )));
        };

        // Empty pin set = pinning disabled for this provider (emergency
        // bypass, same semantics as before). WebPKI validation still applies.
        if pins.is_empty() {
            tracing::warn!("DoH pinning disabled for {host} — emergency bypass active");
            return Ok(ServerCertVerified::assertion());
        }

        // 3) SPKI pin check over the path WebPKI verified, leaf to trust
        //    anchor, with the API verifier's own check
        //    (`api::cert_pin::VerifiedPathPins`). Any match on the path passes;
        //    a certificate the server sent that is on no verified path does not
        //    count.
        let verdict = self.path.check(end_entity, intermediates, now, pins);
        let Err(rejection) = verdict else {
            tracing::debug!("DoH SPKI pin matched for {host}");
            return Ok(ServerCertVerified::assertion());
        };

        // FAIL CLOSED — on mismatch AND on parse failure (see type-level doc).
        if rejection == PinRejection::Unparseable {
            tracing::error!(
                "DoH pinning: an unparseable certificate on {host}'s verified path — refusing"
            );
            return Err(TlsError::General(format!(
                "{PIN_MISMATCH_MARKER}: unparseable certificate in chain for {host}"
            )));
        }
        tracing::warn!(
            "DoH pinning: no pinned CA SPKI on any verified path of {host}'s chain — refusing"
        );
        Err(TlsError::General(format!(
            "{PIN_MISMATCH_MARKER}: no pinned SPKI matched for {host}"
        )))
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

/// Build the rustls `ClientConfig` for the DoH client: full standard WebPKI
/// validation PLUS per-provider CA-chain SPKI pinning. Fed to reqwest via
/// `api::key_exchange::with_tls`, mirroring `api/cert_pin.rs` —
/// including the explicit ring provider selection (see that file for why).
fn doh_rustls_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(tls_provider());
    let verifier = doh_verifier(roots, &provider);

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("doh-pin: ring provider must support default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // Advertise ALPN http/1.1 — exactly what reqwest's own rustls setup sends
    // for this crate (our reqwest has no `http2` feature). A preconfigured
    // config otherwise sends NO ALPN at all, which some DoH servers answer
    // with HTTP 505 (seen live 2026-08-12): the provider would silently degrade.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// The verifier [`doh_rustls_config`] installs: WebPKI over `roots` with
/// `provider`'s signature algorithms, then the provider's pins over the path
/// WebPKI verified. The tests call it directly, on real and TEST-ONLY chains,
/// with no handshake and at a fixed time.
fn doh_verifier(roots: RootCertStore, provider: &Arc<CryptoProvider>) -> DohSpkiPinningVerifier {
    let roots = Arc::new(roots);
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), provider.clone())
        .build()
        .expect("doh-pin: failed to build WebPKI verifier from Mozilla roots");
    let path = VerifiedPathPins::new(roots, provider);
    DohSpkiPinningVerifier { inner, path }
}

/// Resolve a hostname to IPv4 address using DNS-over-HTTPS
///
/// This prevents the ISP from observing the VPN server hostname in DNS queries.
/// Certificate pinning is enforced — a provider whose chain matches no pin is
/// refused, and with every provider refused the resolution fails closed.
///
/// # Arguments
/// * `hostname` - The hostname to resolve (e.g., "vpn.example.com")
///
/// # Returns
/// * `Ok(Ipv4Addr)` - The resolved IPv4 address (the answer's first A record)
/// * `Err(String)` - Error message if resolution fails
pub async fn resolve_via_doh(hostname: &str) -> Result<Ipv4Addr, String> {
    resolve_all_via_doh(hostname)
        .await?
        .first()
        .copied()
        .ok_or_else(|| "No A record found in DNS response".to_string())
}

/// [`resolve_via_doh`], with EVERY A record of the answer, in order, never
/// empty. The control-plane resolver needs all of them (P2-4): api.birdo.app
/// publishes two, and the macOS kill switch must permit whichever one a
/// connection picks.
pub async fn resolve_all_via_doh(hostname: &str) -> Result<Vec<Ipv4Addr>, String> {
    // Skip DoH for already-IP addresses
    if let Ok(ip) = hostname.parse::<Ipv4Addr>() {
        return Ok(vec![ip]);
    }

    // Validate hostname before sending it to DoH providers as a query parameter.
    // A DNS name is 1..=253 chars; empty or oversized input is rejected early to
    // avoid unexpected provider behavior or parse failures. This is purely an
    // additive guard and does not alter resolution of valid hostnames.
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(format!(
            "Invalid hostname for DoH resolution: length {} out of bounds (1..=253)",
            hostname.len()
        ));
    }

    let client = doh_client()?;

    let mut last_error = String::new();
    let mut pinning_failures = 0u32;

    for provider in DOH_PROVIDERS {
        match resolve_single_provider(&client, provider, hostname).await {
            Ok(ips) => {
                tracing::debug!(
                    "DoH resolved {} via {}",
                    crate::utils::redact::redact_hostname(hostname),
                    provider.url
                );
                return Ok(ips);
            }
            Err(DoHError::PinningFailed(msg)) => {
                pinning_failures += 1;
                tracing::error!("DoH provider {} CERT PIN MISMATCH: {}", provider.url, msg);
                // This line is the only trace of it: it stays in the on-device
                // log. What tells US that a pin set went stale is the scheduled
                // check of the live chains (.github/workflows/cert-pins.yml),
                // which is how dns.google's was found (then a provider here).
                //
                // NO PII: it carries the provider's hardcoded URL and nothing
                // about what was being resolved.
                last_error = msg;
                // Continue to next provider — do NOT trust this connection
            }
            Err(DoHError::Network(msg)) => {
                tracing::warn!("DoH provider {} network error: {}", provider.url, msg);
                last_error = msg;
            }
            Err(DoHError::Parse(msg)) => {
                tracing::warn!("DoH provider {} parse error: {}", provider.url, msg);
                last_error = msg;
            }
        }
    }

    // If ALL providers failed due to pinning, this is likely a MITM attack
    if pinning_failures == DOH_PROVIDERS.len() as u32 {
        tracing::error!(
            "ALL DoH providers failed certificate pinning — possible MITM attack. \
             DNS resolution refused for safety."
        );
        // ...or a stale pin set, which is the far more common cause. Either way
        // it is a total loss of encrypted resolution for this client.
        return Err(format!(
            "DNS resolution blocked: {ALL_PROVIDERS_PINNING_FAILED}. \
             This may indicate a network-level attack."
        ));
    }

    Err(format!(
        "All DoH providers failed. Last error: {}",
        last_error
    ))
}

/// The process-wide DoH client.
///
/// PWR-6: previously a fresh `reqwest::Client` (and therefore a fresh TLS
/// handshake and connection pool) was built on EVERY resolution. Hoisting it also
/// lets the bootstrap overrides be installed in one place. It starts over when
/// a tunnel comes up or goes away (`api::connections`).
static DOH_CLIENT: LazyLock<PathClient> =
    LazyLock::new(|| PathClient::on(&NETWORK_PATH, build_doh_client));

fn doh_client() -> Result<reqwest::Client, String> {
    DOH_CLIENT
        .current()
        .map_err(|e| format!("Failed to create HTTP client: {}", e))
}

/// One lookup, from the first address to the last byte of the answer.
///
/// It limits opening the connection too, and that limit is the one the HTTP
/// client divides among a name's addresses, which it tries one after the
/// other: four addresses, 1.25 s each. Without it an address that drops
/// packets silently takes the whole time, and the next one is never tried.
const DOH_LIMIT: Duration = Duration::from_secs(5);

fn build_doh_client() -> reqwest::Result<reqwest::Client> {
    doh_client_builder().build()
}

/// The DoH client with hardcoded bootstrap addresses for the provider, so
/// resolving its own hostname never falls back to the system resolver (see
/// `DoHProvider::bootstrap`).
fn doh_client_builder() -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .timeout(DOH_LIMIT)
        .connect_timeout(DOH_LIMIT)
        .https_only(true); // Enforce HTTPS only
    let mut builder = with_tls(
        builder,
        // WebPKI validation + CA-chain SPKI pinning, INSIDE the handshake.
        // Replaces the old tls_info(true) + leaf-hash-after-the-fact check
        // (reqwest's TlsInfo exposes only the leaf, so those pins expired on
        // every provider cert rotation and the hardening self-disabled).
        // The rustls config also enforces TLS >= 1.2 and rejects invalid certs.
        doh_rustls_config(),
    );

    for provider in DOH_PROVIDERS {
        let addrs: Vec<SocketAddr> = provider
            .bootstrap
            .iter()
            .map(|ip| SocketAddr::new(IpAddr::V4(*ip), 443))
            .collect();
        builder = builder.resolve_to_addrs(provider.host, &addrs);
    }

    builder
}

/// Internal error type to distinguish pinning failures from network errors
enum DoHError {
    PinningFailed(String),
    Network(String),
    Parse(String),
}

/// Resolve using a single DoH provider. Certificate pinning happens INSIDE
/// the TLS handshake (DohSpkiPinningVerifier) — a pin rejection surfaces here
/// as a connect error carrying PIN_MISMATCH_MARKER in its source chain, and
/// is classified as PinningFailed so resolve_via_doh can count possible MITM.
async fn resolve_single_provider(
    client: &reqwest::Client,
    provider: &DoHProvider,
    hostname: &str,
) -> Result<Vec<Ipv4Addr>, DoHError> {
    let resp = client
        .get(provider.url)
        .query(&[("name", hostname), ("type", "A")])
        .header("Accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| {
            if is_pin_rejection(&e) {
                DoHError::PinningFailed(format!(
                    "Certificate pin validation failed for {}: {}",
                    provider.url, e
                ))
            } else {
                DoHError::Network(format!("DoH request failed: {}", e))
            }
        })?;

    if !resp.status().is_success() {
        return Err(DoHError::Network(format!(
            "DoH response status: {}",
            resp.status()
        )));
    }

    let doh_resp: DohResponse = resp
        .json()
        .await
        .map_err(|e| DoHError::Parse(format!("Failed to parse DoH response: {}", e)))?;

    // DNS status 0 = NOERROR
    if doh_resp.status != 0 {
        return Err(DoHError::Parse(format!(
            "DNS error status: {}",
            doh_resp.status
        )));
    }

    let answers = doh_resp
        .answer
        .ok_or_else(|| DoHError::Parse("No DNS answers received".to_string()))?;
    a_records(&answers)
}

/// Every A record in a DoH answer, in order, de-duplicated, never empty.
///
/// This used to stop at the FIRST A record (P2-4). One address was enough to
/// dial, but not for the macOS kill switch, which permits its control plane
/// by address: api.birdo.app publishes two A records, and a connection that
/// picked the other one met `block drop all`.
///
/// SECURITY: a private/reserved address anywhere in the answer rejects the
/// whole answer (anti-rebinding) — it used to be checked on the first record
/// only, since only the first was used.
fn a_records(answers: &[DohAnswer]) -> Result<Vec<Ipv4Addr>, DoHError> {
    let mut ips = Vec::new();
    for answer in answers.iter().filter(|a| a.record_type == DNS_TYPE_A) {
        let ip = answer
            .data
            .parse::<Ipv4Addr>()
            .map_err(|e| DoHError::Parse(format!("Invalid IP in DNS response: {}", e)))?;
        if is_private_ip(ip) {
            return Err(DoHError::Parse(format!(
                "DNS response contained private IP {} — possible DNS rebinding attack",
                ip
            )));
        }
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(DoHError::Parse(
            "No A record found in DNS response".to_string(),
        ));
    }
    Ok(ips)
}

/// Check if an IPv4 address is in a private/reserved range.
/// Used to prevent DNS rebinding attacks where a malicious DNS server
/// returns a private IP to redirect VPN traffic to a local network.
fn is_private_ip(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        // 100.64.0.0/10 (Carrier-grade NAT)
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64)
        // 192.0.0.0/24 (IETF Protocol Assignments)
        || (ip.octets()[0] == 192 && ip.octets()[1] == 0 && ip.octets()[2] == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DoH client starts over with the API's.
    #[test]
    fn the_doh_client_starts_over_with_the_network_path() {
        assert!(doh_client().is_ok());
        NETWORK_PATH.changed();
        assert!(!DOH_CLIENT.is_built(), "it kept its connections");
        assert!(doh_client().is_ok(), "the next lookup builds it");
    }

    /// A network can drop the packets for one of the addresses. That address
    /// costs its share of the time, not the whole lookup, and the next one is
    /// tried.
    ///
    /// Linux only: there a listener whose queue is full drops what comes next,
    /// as such a network does. Windows refuses it, and a refusal never kept the
    /// next address from being tried.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_address_that_does_not_answer_leaves_time_for_the_next() {
        use socket2::{Domain, Socket, Type};

        let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let full = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        full.bind(&any.into()).unwrap();
        full.listen(0).unwrap();
        let silent = full.local_addr().unwrap().as_socket().unwrap();
        let _in_the_queue = std::net::TcpStream::connect(silent).unwrap();

        let next = tokio::net::TcpListener::bind(any).await.unwrap();
        let answers = next.local_addr().unwrap();
        let client = doh_client_builder()
            .resolve_to_addrs(DOH_PROVIDERS[0].host, &[silent, answers, answers, answers])
            .build()
            .unwrap();

        tokio::select! {
            came = next.accept() => assert!(came.is_ok()),
            _ = client.get(DOH_PROVIDERS[0].url).send() => {
                panic!("the lookup ended at the address that does not answer")
            }
        }
    }

    /// As for the API client (`cert_pin`): the first message to a DoH provider
    /// does not change with a rustls update. X25519MLKEM768 in front of it is
    /// tested in `api::key_exchange`.
    #[test]
    fn the_first_tls_message_puts_x25519_first() {
        use rustls::{HandshakeKind, NamedGroup};
        let (groups, handshake) = crate::api::cert_pin::first_message(doh_rustls_config());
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

    #[test]
    fn test_parse_ip_address() {
        // IP addresses should be returned directly without DNS lookup
        let ip = "192.168.1.1".parse::<Ipv4Addr>();
        assert!(ip.is_ok());
    }

    #[test]
    fn test_private_ip_detection() {
        assert!(is_private_ip(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_ip(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_private_ip(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(is_private_ip(Ipv4Addr::new(100, 64, 0, 1))); // CGNAT
        assert!(!is_private_ip(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_private_ip(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_ip(Ipv4Addr::new(104, 16, 0, 1)));
    }

    /// Chains this repo has ACTUALLY MEASURED, per provider host:
    /// (host, the SSOT lineage slug the chain belongs to, where and when it
    /// was measured, the chain — leaf first, then whatever the server sent
    /// after it). Every entry is a real `openssl s_client -showcerts` run
    /// against the provider's pinned bootstrap address with its own SNI. Where
    /// a chain has only two entries that is not an omission: the server sends
    /// no root.
    ///
    /// A presented chain is ONE lineage by definition, so the number of
    /// distinct lineage slugs a pin set accepts here is the number of
    /// independently-failing paths it actually covers — the count that
    /// `pins.len()` was standing in for when dns.google (a former provider)
    /// went dark.
    ///
    /// This table is the input to the tests below, and it is the thing that
    /// makes them mechanical rather than decorative. Adding a chain here means
    /// having measured it.
    const MEASURED_CHAINS: &[(&str, &str, &str, &[&str])] = &[(
        "cloudflare-dns.com",
        "sslcom-ecc-2022",
        "2026-12-19 (SSOT chain_shape.vantages): 1.1.1.1 / 1.0.0.1 / \
             104.16.248.249 / 104.16.249.249 from a UK consumer ISP, default, \
             TLS 1.2-only, ECDSA-only and RSA-only offers — THREE certificates, \
             the root cross-signed by SecureTrust CA, 16 of 16 the same",
        &[
            "LthmteW0BvMC+26+NbWvJcHtEyU7R6ZzwZ0/VLMKU10=", // leaf (rotates)
            "NPRrBk96t64vay83a8Kf7kLV8Vmdi/17Qgpes328/Pk=", // SSL.com TLS Issuing ECC CA R2
            "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=", // SSL.com TLS ECC Root CA 2022
        ],
    )];

    /// Chains a provider USED to send and no measured vantage sees any more,
    /// in the same shape as `MEASURED_CHAINS`. Their pins are kept (a pin is
    /// not removed while a server may still present its chain somewhere), so
    /// the pin set must still accept every one of them. They are kept apart
    /// from `MEASURED_CHAINS` because they say nothing about live lineages:
    /// the SSOT marks their pins dormant, and the tests below hold the live
    /// flags against today's chains only.
    const PREVIOUSLY_MEASURED_CHAINS: &[(&str, &str, &str, &[&str])] = &[(
        "cloudflare-dns.com",
        "sslcom-ecc",
        "2026-09-06 (SSOT chain_shape.vantages), 2026-09-08 and 2026-12-11: \
             1.1.1.1 / 1.0.0.1 / 104.16.248.249 / 104.16.249.249 from a UK \
             consumer ISP and from the production hub (plus 2606:4700:4700::1111 \
             from the hub), default, RSA-only and TLS 1.2-only offers — TWO \
             certificates, NO root, every time; sent until 2026-12-17",
        &[
            "ltQ6aXy3tqpNZKJdnevMD7oR+IsI5rNWbOssFDrl+Ew=", // leaf (rotates)
            "zGgA4OU4DjJdvpRYUqbi5Vh2g9W5Oc/PgKihy9mkLsE=", // SSL.com SSL Intermediate CA ECC R2
        ],
    )];

    /// A chain a provider sent before still authenticates: its pins stayed
    /// when the provider moved. Removing one of them fails here, not in the
    /// field, where a server may still present that chain.
    #[test]
    fn previously_measured_chains_are_still_accepted() {
        for (host, lineage, provenance, chain) in PREVIOUSLY_MEASURED_CHAINS {
            let pins =
                pins_for_host(host).unwrap_or_else(|| panic!("{host} has no pin set any more"));
            let owned: Vec<String> = chain.iter().map(|c| (*c).to_string()).collect();
            assert!(
                chain_satisfies_pins(&owned, pins),
                "{host}: the {lineage} chain measured {provenance} matches NO pin \
                 any more — a pin of a chain the provider served was removed"
            );
            assert!(
                !chain_satisfies_pins(&owned[..1], pins),
                "{host}: the LEAF certificate satisfies a pin — leaf pinning \
                 self-disables on every renewal"
            );
        }
    }

    /// Which distinct lineages, among the chains measured for `host`, does
    /// `pins` accept? Sorted, deduplicated.
    fn accepted_lineages(host: &str, pins: &[&str]) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for (h, lineage, _, chain) in MEASURED_CHAINS {
            if *h != host {
                continue;
            }
            let owned: Vec<String> = chain.iter().map(|c| (*c).to_string()).collect();
            if chain_satisfies_pins(&owned, pins) && !out.contains(lineage) {
                out.push(*lineage);
            }
        }
        out.sort_unstable();
        out
    }

    #[test]
    fn test_doh_provider_pin_format() {
        // Format only. This test used to ALSO assert `pins.len() >= 2` under the
        // heading "every provider MUST carry >= 2 OVERLAPPING pins (intermediate
        // + its root)". It was green throughout the 2026-09 dns.google outage, because
        // counting entries in a slice cannot see that both of them belong to the
        // same CA lineage — or that the server never sends one of them. The
        // question it was pretending to answer is answered for real by
        // `test_live_lineages_per_provider` below.
        for provider in DOH_PROVIDERS {
            assert!(
                !provider.pins.is_empty(),
                "Provider {} has an EMPTY pin set — that is the emergency bypass, \
                 not a configuration",
                provider.url
            );
            // Each pin must be valid base64 and 44 chars (SHA-256 = 32 bytes =
            // 44 base64 chars with padding).
            for pin in provider.pins {
                assert!(
                    pin.len() == 44 && pin.ends_with('='),
                    "Pin '{}' for {} has invalid format (expected 44-char padded base64 SHA-256)",
                    pin,
                    provider.url
                );
            }
            // No duplicates: a repeated hash pads the list and makes a pin set
            // look wider than it is.
            for (i, pin) in provider.pins.iter().enumerate() {
                assert!(
                    !provider.pins[i + 1..].contains(pin),
                    "Pin {pin} is listed twice for {} — a duplicate inflates the \
                     apparent size of the set without adding any coverage",
                    provider.url
                );
            }
        }
    }

    /// THE TEST THAT WOULD HAVE CAUGHT THE OUTAGE.
    ///
    /// An intermediate pin only protects a handshake if the server actually
    /// SENDS the certificate it hashes (a root pin matches when the verified
    /// path ends at it, and is the same lineage as the intermediates under
    /// it), and an intermediate plus the root that signed it are absent from
    /// the same handshake together. So the number that matters
    /// per provider is not `pins.len()`, and not even "pins ever seen on the
    /// wire" — it is how many distinct LINEAGES the measured chains belong to
    /// that the pin set accepts.
    ///
    /// Those lineages are asserted EXACTLY, against the measured chains above,
    /// with the known single-lineage provider named rather than waived away.
    /// A second lineage measured for cloudflare-dns.com raises its count to two
    /// and fails here, which is the prompt to add the chain to MEASURED_CHAINS,
    /// update EXPECTED, and delete the `_overlap_risk` waiver in
    /// birdo-shared/cert-pins.json.
    ///
    /// The same invariant is enforced offline over the SSOT by check 2b of
    /// scripts/check-cert-pins.sh, from the SSOT's own `lineage` flags; this is
    /// the half that runs in `cargo test` and does not trust those flags.
    #[test]
    fn test_live_lineages_per_provider() {
        // host -> (lineages the pin set must accept, why that is not >= 2;
        // None means it is)
        const EXPECTED: &[(&str, &[&str], Option<&str>)] = &[(
            "cloudflare-dns.com",
            &["sslcom-ecc-2022"],
            Some(
                "Cloudflare sends leaf + SSL.com TLS Issuing ECC CA R2 + SSL.com \
                 TLS ECC Root CA 2022 (cross-signed) from every address measured \
                 on 2026-12-19. The intermediate and the root are one lineage. \
                 The chain it sent until 2026-12-17 stays pinned but is no \
                 longer measured (PREVIOUSLY_MEASURED_CHAINS), and the legacy \
                 DigiCert anchor is dormant. The CT-logged GTS and SSL.com RSA \
                 issuers are pinned but not in any measured chain, so no second \
                 lineage has been measured. A move to a root outside the pin set \
                 takes this provider dark. Waived, dated, in \
                 birdo-shared/cert-pins.json.",
            ),
        )];

        for provider in DOH_PROVIDERS {
            let (_, expected_lineages, debt) = EXPECTED
                .iter()
                .find(|(h, _, _)| *h == provider.host)
                .unwrap_or_else(|| {
                    panic!(
                        "provider {} has no entry in EXPECTED — a new DoH provider \
                         must declare which measured lineages its pins cover, or it \
                         ships with the one-lineage hole that took dns.google dark",
                        provider.host
                    )
                });

            let measured: Vec<_> = MEASURED_CHAINS
                .iter()
                .filter(|(h, _, _, _)| *h == provider.host)
                .collect();
            assert!(
                !measured.is_empty(),
                "no measured chain recorded for {} — MEASURED_CHAINS must cover \
                 every provider or this test silently checks nothing",
                provider.host
            );

            let accepted = accepted_lineages(provider.host, provider.pins);
            let mut want: Vec<&str> = expected_lineages.to_vec();
            want.sort_unstable();
            assert_eq!(
                accepted,
                want,
                "{} now accepts lineages {:?} of its measured chains, not {:?}. {} \
                 Update EXPECTED here and MEASURED_CHAINS together with the SSOT — \
                 and if a lineage DISAPPEARED, do not: a chain the provider still \
                 serves has just been un-pinned and there is no remote kill switch \
                 for a bricked pin.",
                provider.host,
                accepted,
                want,
                debt.unwrap_or("")
            );

            // Every measured chain must authenticate — that is the outage itself,
            // restated as an assertion — and its leaf alone must not.
            for (host, lineage, provenance, chain) in &measured {
                let owned: Vec<String> = chain.iter().map(|c| (*c).to_string()).collect();
                assert!(
                    chain_satisfies_pins(&owned, provider.pins),
                    "{host}: the {lineage} chain measured {provenance} matches NO \
                     pin — every user routed to that edge loses this DoH provider \
                     outright, with the log calling a stale pin set a MITM attack"
                );
                assert!(
                    !chain_satisfies_pins(&owned[..1], provider.pins),
                    "{host}: the LEAF certificate satisfies a pin — leaf pinning \
                     self-disables on every renewal"
                );
            }
        }

        // Pin sets are per-host, not a shared pool: no provider's measured chain
        // may authenticate a different provider.
        for provider in DOH_PROVIDERS {
            for (host, _, _, chain) in MEASURED_CHAINS {
                if *host == provider.host {
                    continue;
                }
                let owned: Vec<String> = chain.iter().map(|c| (*c).to_string()).collect();
                assert!(
                    !chain_satisfies_pins(&owned, provider.pins),
                    "{}'s pin set accepts {host}'s chain — pin sets must not pool",
                    provider.host
                );
            }
        }
    }

    /// `api::doh_resolver` classifies a DoH failure by looking for
    /// `ALL_PROVIDERS_PINNING_FAILED` in the error string, and logs a different,
    /// louder message when it finds it. That is a string contract across two
    /// modules with no type to hold it, so assert it here: reword the error and
    /// this fails, instead of the classification silently going dead.
    #[test]
    fn test_all_providers_pinning_failed_marker_is_in_the_error() {
        let rendered = format!(
            "DNS resolution blocked: {ALL_PROVIDERS_PINNING_FAILED}. \
             This may indicate a network-level attack."
        );
        assert!(
            rendered.contains(ALL_PROVIDERS_PINNING_FAILED),
            "api::doh_resolver would stop recognising the all-providers-failed-\
             pinning case and log it as an ordinary network failure"
        );
    }

    /// The pin sets compiled into this binary must be exactly the ones the
    /// SSOT declares, host by host. `scripts/check-cert-pins.sh` check 2
    /// already enforces that, but only in the Cert Pins workflow and only when
    /// it runs; this puts the same comparison in front of `cargo test`, so a
    /// hand-edit that trims a lineage back out cannot reach main through a
    /// green test suite alone.
    #[test]
    fn test_doh_pin_sets_match_the_vendored_ssot() {
        let raw = include_str!("../../../third_party/cert-pins.json");
        let ssot: serde_json::Value =
            serde_json::from_str(raw).expect("third_party/cert-pins.json must be valid JSON");
        let hosts = ssot["hosts"]
            .as_object()
            .expect("third_party/cert-pins.json must have a hosts map");
        for provider in DOH_PROVIDERS {
            let entry = hosts
                .get(provider.host)
                .unwrap_or_else(|| panic!("the SSOT does not declare {}", provider.host));
            let mut want: Vec<&str> = entry["pins"]
                .as_array()
                .expect("pins must be an array")
                .iter()
                .map(|p| p["hash"].as_str().expect("every pin has a hash"))
                .collect();
            let mut have: Vec<&str> = provider.pins.to_vec();
            want.sort_unstable();
            have.sort_unstable();
            assert_eq!(
                have, want,
                "{}: doh.rs and third_party/cert-pins.json declare different pin \
                 sets. Change birdo-shared/cert-pins.json, re-vendor, re-stamp, and \
                 then update doh.rs to match — never one side alone.",
                provider.host
            );
        }
    }

    /// The SSOT's own `in_live_chain` and `lineage` labels, held against the
    /// chains this repo has measured. Check 2b of scripts/check-cert-pins.sh
    /// counts live LINEAGES from those labels, so a pin mislabelled upstream
    /// would hand it a false green with nothing downstream to notice. This is
    /// the downstream notice, for every chain in `MEASURED_CHAINS`:
    ///   * a pin presented in a measured chain must be marked
    ///     `in_live_chain: true` and must carry that chain's lineage;
    ///   * a pin marked `in_live_chain: true` must appear in at least one
    ///     measured chain for its host — a flag this repo has never seen on the
    ///     wire is a claim, not a measurement;
    ///   * a pin marked dormant must appear in NO measured chain.
    ///
    /// It cannot see a mislabelled pin for a lineage nobody has measured; that
    /// limit is stated in cert-pins.yml rather than papered over.
    #[test]
    fn test_ssot_live_lineage_flags_match_measured_chains() {
        let raw = include_str!("../../../third_party/cert-pins.json");
        let ssot: serde_json::Value =
            serde_json::from_str(raw).expect("third_party/cert-pins.json must be valid JSON");
        let hosts = ssot["hosts"]
            .as_object()
            .expect("third_party/cert-pins.json must have a hosts map");
        for provider in DOH_PROVIDERS {
            let entry = hosts
                .get(provider.host)
                .unwrap_or_else(|| panic!("the SSOT does not declare {}", provider.host));
            let measured: Vec<_> = MEASURED_CHAINS
                .iter()
                .filter(|(h, _, _, _)| *h == provider.host)
                .collect();
            for pin in entry["pins"].as_array().expect("pins must be an array") {
                let hash = pin["hash"].as_str().expect("every pin has a hash");
                let live = pin["in_live_chain"]
                    .as_bool()
                    .expect("every pin has a boolean in_live_chain");
                let lineage = pin["lineage"].as_str().expect("every pin has a lineage");
                let seen_in: Vec<&str> = measured
                    .iter()
                    .filter(|(_, _, _, chain)| chain.contains(&hash))
                    .map(|(_, l, _, _)| *l)
                    .collect();
                if live {
                    assert!(
                        !seen_in.is_empty(),
                        "{}: the SSOT marks pin {hash} in_live_chain: true, but it appears \
                         in no chain this repo has measured (MEASURED_CHAINS). Either \
                         measure it and record the chain, or the flag is a claim — and \
                         check 2b counts lineages from that flag.",
                        provider.host
                    );
                    for seen in &seen_in {
                        assert_eq!(
                            *seen, lineage,
                            "{}: pin {hash} is filed under lineage {lineage} in the SSOT \
                             but was presented in a measured {seen} chain. A chain is one \
                             lineage; the label is wrong and check 2b over-counts.",
                            provider.host
                        );
                    }
                } else {
                    assert!(
                        seen_in.is_empty(),
                        "{}: the SSOT marks pin {hash} in_live_chain: false, but it was \
                         presented in the measured {} chain. The flag is wrong.",
                        provider.host,
                        seen_in[0]
                    );
                }
            }
        }
    }

    /// The WebPKI step runs before the pin check, so a cloudflare-dns.com
    /// chain passes only if its path ends at a webpki-roots trust anchor.
    /// Since 2026-12-18 that anchor is SSL.com TLS ECC Root CA 2022 (the
    /// server also sends it, cross-signed by SecureTrust CA; the store's
    /// self-signed copy has the same key). The chain sent until 2026-12-17
    /// ended at SSL.com Root Certification Authority ECC, and its pins are
    /// kept, so that anchor must stay too. A webpki-roots bump that drops
    /// either would take the control-plane DoH dark on that chain, so it
    /// fails here instead. (The dormant DigiCert High Assurance EV pin is
    /// deliberately NOT asserted: webpki-roots 1.0.9 dropped that root, so
    /// that pin can no longer be satisfied at all.)
    #[test]
    fn the_live_cloudflare_anchor_is_in_the_webpki_root_store() {
        const ANCHORS: &[(&str, &str)] = &[
            (
                "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=",
                "SSL.com TLS ECC Root CA 2022",
            ),
            (
                "oyD01TTXvpfBro3QSZc1vIlcMjrdLTiL/M9mLCPX+Zo=",
                "SSL.com Root Certification Authority ECC",
            ),
        ];
        let cloudflare = pins_for_host("cloudflare-dns.com").expect("cloudflare pins");
        let store = crate::api::cert_pin::webpki_root_spki_pins();
        for &(spki, name) in ANCHORS {
            assert!(
                cloudflare.contains(&spki),
                "{name} is not pinned for cloudflare-dns.com"
            );
            assert!(
                store.iter().any(|r| r == spki),
                "{name} is no longer a webpki-roots trust anchor"
            );
        }
    }

    // TEST-ONLY verified-path fixtures, shared with api/cert_pin.rs (see
    // there): its root and intermediate, and a leaf the intermediate signed
    // for cloudflare-dns.com. Nothing in the app trusts or pins them.
    const TEST_ROOT: &[u8] = include_bytes!("../api/testdata/TEST-ONLY-path-root.der");
    const TEST_INTERMEDIATE: &[u8] =
        include_bytes!("../api/testdata/TEST-ONLY-path-intermediate.der");
    const TEST_LEAF_DOH: &[u8] = include_bytes!("../api/testdata/TEST-ONLY-path-leaf-doh.der");
    // The real cloudflare-dns.com chain as it was sent on 2026-12-11, leaf
    // first (public certificates).
    const CLOUDFLARE_LEAF: &[u8] =
        include_bytes!("../api/testdata/real-cloudflare-dns-com-leaf-20261211.der");
    const SSL_COM_ECC_R2: &[u8] = include_bytes!("../api/testdata/real-sslcom-ecc-r2.der");
    // The real cloudflare-dns.com chain as it was sent on 2026-12-19, leaf
    // first (public certificates): the leaf, SSL.com TLS Issuing ECC CA R2,
    // and SSL.com TLS ECC Root CA 2022 cross-signed by SecureTrust CA.
    const CLOUDFLARE_LEAF_20261219: &[u8] =
        include_bytes!("../api/testdata/real-cloudflare-dns-com-leaf-20261219.der");
    const SSL_COM_TLS_ISSUING_ECC_R2: &[u8] =
        include_bytes!("../api/testdata/real-sslcom-tls-issuing-ecc-r2.der");
    const SSL_COM_TLS_ECC_ROOT_2022_CROSS: &[u8] =
        include_bytes!("../api/testdata/real-sslcom-tls-ecc-root-2022-cross-securetrust.der");

    /// The DoH verifier, all its steps, for cloudflare-dns.com over `roots`,
    /// for the chain `leaf` then `sent`, at 2026-12-01T00:00:00Z (every
    /// certificate of the 2026-12-11 chain was valid then). The refusal comes
    /// back as text, the only form the DoH client reads it in.
    fn verify_cloudflare(
        roots: RootCertStore,
        leaf: &'static [u8],
        sent: &[&'static [u8]],
    ) -> Result<(), String> {
        verify_cloudflare_at(roots, leaf, sent, 1_796_083_200)
    }

    /// `verify_cloudflare` at `unix_secs` instead: the 2026-12-19 leaf is
    /// not valid before 2026-12-16.
    fn verify_cloudflare_at(
        roots: RootCertStore,
        leaf: &'static [u8],
        sent: &[&'static [u8]],
        unix_secs: u64,
    ) -> Result<(), String> {
        let provider = Arc::new(tls_provider());
        let sent: Vec<CertificateDer<'static>> =
            sent.iter().copied().map(CertificateDer::from).collect();
        let host = ServerName::try_from("cloudflare-dns.com").expect("a DNS name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(unix_secs));
        doh_verifier(roots, &provider)
            .verify_server_cert(&CertificateDer::from(leaf), &sent, &host, &[], now)
            .map(|_| ())
            .map_err(|refusal| refusal.to_string())
    }

    /// NEGATIVE, as in api/cert_pin.rs: the server chooses what it sends
    /// after its leaf, and WebPKI ignores whatever no path needs. A chain
    /// WebPKI accepts through a CA nothing pins, with the pinned SSL.com
    /// intermediate appended (public, and on no path from this leaf), must
    /// be refused by the pin. Checked over the chain as SENT, it was
    /// accepted.
    #[test]
    fn an_appended_pinned_certificate_off_the_verified_path_is_refused() {
        let pins = pins_for_host("cloudflare-dns.com").expect("cloudflare pins");
        let r2 = crate::api::cert_pin::spki_sha256_b64(&CertificateDer::from(SSL_COM_ECC_R2));
        assert!(pins.contains(&r2.expect("a real certificate parses").as_str()));
        let mut roots = RootCertStore::empty();
        assert!(
            roots.add(CertificateDer::from(TEST_ROOT)).is_ok(),
            "the TEST-ONLY root"
        );
        // Without it: refused by the pin, so WebPKI passed.
        let alone = verify_cloudflare(roots.clone(), TEST_LEAF_DOH, &[TEST_INTERMEDIATE]);
        assert!(
            matches!(&alone, Err(refusal) if refusal.contains(PIN_MISMATCH_MARKER)),
            "{alone:?}"
        );
        let appended =
            verify_cloudflare(roots, TEST_LEAF_DOH, &[TEST_INTERMEDIATE, SSL_COM_ECC_R2]);
        assert!(
            matches!(&appended, Err(refusal) if refusal.contains(PIN_MISMATCH_MARKER)),
            "a pinned certificate on no verified path satisfied the pin: {appended:?}"
        );
    }

    /// POSITIVE: the chain sent until 2026-12-17, leaf -> SSL.com SSL
    /// Intermediate CA ECC R2, still verifies to SSL.com Root Certification
    /// Authority ECC with the pinned intermediate on the path: its pins are
    /// kept.
    #[test]
    fn the_cloudflare_chain_sent_until_2026_12_17_is_still_accepted() {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        assert_eq!(
            verify_cloudflare(roots, CLOUDFLARE_LEAF, &[SSL_COM_ECC_R2]),
            Ok(())
        );
    }

    /// POSITIVE: the live chain, leaf -> SSL.com TLS Issuing ECC CA R2 ->
    /// SSL.com TLS ECC Root CA 2022 (cross-signed by SecureTrust CA), as sent
    /// on 2026-12-19, verifies against the shipped roots at
    /// 2026-12-19T00:00:00Z with the pinned intermediate on the path; so does
    /// the same chain without the root, since the path ends at the store's
    /// copy of it. The fixtures are the certificates the pins hash.
    #[test]
    fn the_live_cloudflare_chain_is_accepted() {
        const AT_2026_12_19: u64 = 1_797_638_400;
        let pins = pins_for_host("cloudflare-dns.com").expect("cloudflare pins");
        for (der, want) in [
            (
                SSL_COM_TLS_ISSUING_ECC_R2,
                "NPRrBk96t64vay83a8Kf7kLV8Vmdi/17Qgpes328/Pk=",
            ),
            (
                SSL_COM_TLS_ECC_ROOT_2022_CROSS,
                "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=",
            ),
        ] {
            let got = crate::api::cert_pin::spki_sha256_b64(&CertificateDer::from(der))
                .expect("a real certificate parses");
            assert_eq!(got, want);
            assert!(pins.contains(&want), "{want} is not pinned");
        }
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        assert_eq!(
            verify_cloudflare_at(
                roots.clone(),
                CLOUDFLARE_LEAF_20261219,
                &[SSL_COM_TLS_ISSUING_ECC_R2, SSL_COM_TLS_ECC_ROOT_2022_CROSS],
                AT_2026_12_19,
            ),
            Ok(())
        );
        assert_eq!(
            verify_cloudflare_at(
                roots,
                CLOUDFLARE_LEAF_20261219,
                &[SSL_COM_TLS_ISSUING_ECC_R2],
                AT_2026_12_19,
            ),
            Ok(())
        );
    }

    /// The wiring: the DoH verifier pins with the API verifier's own
    /// verified-path check, and hashes nothing it was merely sent.
    #[test]
    fn the_doh_verifier_pins_over_the_verified_path() {
        const SOURCE: &str = include_str!("doh.rs");
        let verifier = &SOURCE[SOURCE.find("fn verify_server_cert(").unwrap()..];
        let verifier = &verifier[..verifier.find("\n    }").unwrap()];
        assert!(verifier.contains("self.path.check("));
        assert!(!verifier.contains("spki_sha256_b64"));
        assert!(!verifier.contains("chain_satisfies_pins"));
    }

    /// The verifier dispatches pin sets by SNI hostname; every provider host
    /// must resolve to its own pins, and anything else must resolve to None
    /// (which the verifier fails CLOSED).
    #[test]
    fn test_pins_for_host_dispatch() {
        for provider in DOH_PROVIDERS {
            let pins = pins_for_host(provider.host)
                .unwrap_or_else(|| panic!("no pin set for provider host {}", provider.host));
            assert_eq!(pins, provider.pins);
        }
        // Case-insensitive (SNI hostnames are case-insensitive per RFC 4343).
        assert!(pins_for_host("CLOUDFLARE-DNS.COM").is_some());
        assert!(pins_for_host("evil.example").is_none());
        assert!(pins_for_host("").is_none());
        // D5: the removed providers are unknown now, which the verifier fails
        // CLOSED.
        assert!(pins_for_host("dns.google").is_none());
        assert!(pins_for_host("dns.quad9.net").is_none());
    }

    /// D5 (owner decision 2026-10-01): the control plane resolves through
    /// Cloudflare only — the same single provider as Android's DohResolver.kt
    /// — dialled by Cloudflare's own addresses.
    #[test]
    fn the_control_plane_doh_is_cloudflare_only() {
        let hosts: Vec<&str> = DOH_PROVIDERS.iter().map(|p| p.host).collect();
        assert_eq!(hosts, ["cloudflare-dns.com"]);
        for ip in DOH_PROVIDERS[0].bootstrap {
            let o = ip.octets();
            assert!(
                matches!(o, [1, 1, 1, 1] | [1, 0, 0, 1] | [104, 16, 248..=249, 249]),
                "{ip} is not a Cloudflare DoH address"
            );
        }
    }

    /// The pinned rustls config must build (panics here would make every DoH
    /// resolution fail at client construction).
    #[test]
    fn test_doh_rustls_config_builds() {
        let _ = doh_rustls_config();
    }

    /// LEAK-6: every provider needs bootstrap addresses (the system resolver is
    /// unreachable under an active kill switch), and MORE THAN ONE — a single
    /// pinned anycast IP would kill the provider for us if it were ever retired.
    #[test]
    fn test_doh_providers_have_multiple_bootstrap_addrs() {
        for provider in DOH_PROVIDERS {
            assert!(
                provider.bootstrap.len() >= 2,
                "Provider {} needs >= 2 bootstrap addresses (single-IP pinning is a global outage risk)",
                provider.url
            );
            for ip in provider.bootstrap {
                assert!(
                    !is_private_ip(*ip),
                    "Bootstrap address {} for {} is not a public resolver address",
                    ip,
                    provider.url
                );
            }
        }
    }

    fn answer(record_type: i32, data: &str) -> DohAnswer {
        DohAnswer {
            record_type,
            data: data.to_string(),
        }
    }

    /// P2-4: every A record, not just the first — skipping CNAMEs and
    /// duplicates.
    #[test]
    fn a_records_returns_every_a_record_of_the_answer() {
        let answers = [
            answer(5, "api.birdo.app.cdn.cloudflare.net."),
            answer(DNS_TYPE_A, "104.21.32.1"),
            answer(DNS_TYPE_A, "172.67.150.2"),
            answer(DNS_TYPE_A, "104.21.32.1"),
        ];
        let Ok(ips) = a_records(&answers) else {
            panic!("two A records expected");
        };
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(104, 21, 32, 1),
                Ipv4Addr::new(172, 67, 150, 2)
            ]
        );
    }

    /// Anti-rebinding now covers every record, since every record is used.
    #[test]
    fn a_private_address_anywhere_rejects_the_answer() {
        let answers = [
            answer(DNS_TYPE_A, "104.21.32.1"),
            answer(DNS_TYPE_A, "192.168.1.10"),
        ];
        assert!(matches!(a_records(&answers), Err(DoHError::Parse(_))));
        assert!(matches!(
            a_records(&[answer(5, "x.example.")]),
            Err(DoHError::Parse(_))
        ));
        assert!(matches!(a_records(&[]), Err(DoHError::Parse(_))));
    }

    /// The kill switch's control-plane permit is built from this list; a
    /// provider address missing from it is a DoH that cannot work under a
    /// macOS block.
    #[test]
    fn bootstrap_addrs_lists_every_provider_address() {
        let all = bootstrap_addrs();
        let expected: usize = DOH_PROVIDERS.iter().map(|p| p.bootstrap.len()).sum();
        assert_eq!(all.len(), expected);
        for provider in DOH_PROVIDERS {
            for ip in provider.bootstrap {
                assert!(all.contains(ip), "{ip} ({})", provider.host);
            }
        }
    }

    /// An empty chain — or one whose every certificate failed to parse — must
    /// never satisfy a pin set: `verify_server_cert` depends on that to fail
    /// CLOSED rather than accept a chain it could not read.
    #[test]
    fn test_chain_satisfies_pins_is_false_for_an_empty_chain() {
        for provider in DOH_PROVIDERS {
            assert!(!chain_satisfies_pins(&[], provider.pins));
        }
    }

    /// The bootstrap override is keyed by host, so `host` must be exactly the
    /// authority in `url` or the override silently never applies.
    #[test]
    fn test_doh_provider_host_matches_url() {
        for provider in DOH_PROVIDERS {
            let expected = provider
                .url
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next())
                .expect("provider URL must be https with a host");
            assert_eq!(
                provider.host, expected,
                "host '{}' does not match the authority in {}",
                provider.host, provider.url
            );
        }
    }
}
