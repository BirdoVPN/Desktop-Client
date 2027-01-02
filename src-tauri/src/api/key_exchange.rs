//! The key exchange of the app's TLS connections (MR-3151): X25519MLKEM768
//! first, and one more try with X25519 alone when that gets no answer.
//!
//! X25519MLKEM768 makes the first message of the handshake about 1,200 bytes
//! longer, so it takes two packets. A server without that group chooses
//! another one from the same message. But some networks drop or cut a first
//! message of that size, and there the app would lose its connections to our
//! servers. So a connection that ends, or stays silent, before the server's
//! first answer is made once more: a new connection, whose first message is
//! the one the app sent before it had X25519MLKEM768. An answer is a whole TLS
//! message. That a part of one came, neither reqwest nor rustls would say.
//!
//! Nothing else gets a second try: no TCP failure, no TLS alert, no refused
//! certificate and no refused pin. The second try checks the certificate and
//! the pin exactly as the first ([`super::cert_pin`]).
//!
//! What the network did is remembered in memory only, by the client it happened
//! to ([`Alone`]). The app's clients start over when a tunnel comes up or goes
//! away ([`super::connections`]), and with that they forget it.

use std::error::Error as StdError;
use std::fmt;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{ClientConfig, NamedGroup, ProtocolVersion};
use tower_layer::Layer;
use tower_service::Service;

type BoxError = Box<dyn StdError + Send + Sync>;

/// How long the server has for its first answer to the longer message. Its
/// answer took 65 to 86 ms when this was measured. The DoH client gives a
/// whole request 5 s, so this has to leave time for the second try.
const FIRST_ANSWER: Duration = Duration::from_secs(2);

/// The network of one client needs X25519 alone. Set when the longer message
/// got no answer. Cleared when a handshake with X25519 alone does not get as
/// far as the key exchange either: then it was not the length.
type Alone = Arc<AtomicBool>;

/// One connection: what it offers, and what became of its first message.
#[derive(Debug)]
struct Attempt {
    x25519_alone: bool,
    first_message: Mutex<FirstMessage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstMessage {
    /// There is no TCP connection yet, or the first message is not made yet.
    NotSent,
    /// Sent, and no whole TLS message of the server has been read.
    Waiting,
    /// Its key exchange was dropped unused: the handshake ended, or it goes on
    /// without that key exchange because the server chose something else.
    Dropped,
    /// The server has answered.
    Answered,
}

impl Attempt {
    fn new(x25519_alone: bool) -> Arc<Self> {
        Arc::new(Self {
            x25519_alone,
            first_message: Mutex::new(FirstMessage::NotSent),
        })
    }

    /// The handshake goes on: whether it still waits for the first answer.
    fn still_waits(&self) -> bool {
        let mut message = self.first_message.lock();
        if *message == FirstMessage::Dropped {
            *message = FirstMessage::Answered;
        }
        *message == FirstMessage::Waiting
    }

    /// The handshake ended: whether that was before the first answer.
    fn got_no_answer(&self) -> bool {
        matches!(
            *self.first_message.lock(),
            FirstMessage::Waiting | FirstMessage::Dropped
        )
    }
}

tokio::task_local! {
    /// The connection that is being made: [`Watch`] sets it around the
    /// connector, [`FirstGroup`] reads it inside the handshake.
    static ATTEMPT: Arc<Attempt>;
}

/// The first key-exchange group of `cert_pin::tls_provider`: X25519MLKEM768 on
/// a connection that [`Watch`] follows, X25519 when this network needs that.
/// On any other connection it is not there at all, so a client without the
/// second try never sends the longer message.
#[derive(Debug)]
struct FirstGroup;

pub(super) static FIRST_GROUP: &dyn SupportedKxGroup = &FirstGroup;

impl SupportedKxGroup for FirstGroup {
    /// rustls starts the first group of the provider without asking
    /// `usable_for_version`, so the choice is made here as well.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let Ok(attempt) = ATTEMPT.try_with(Arc::clone) else {
            return X25519.start();
        };
        let exchange = if attempt.x25519_alone {
            X25519.start()?
        } else {
            X25519MLKEM768.start()?
        };
        *attempt.first_message.lock() = FirstMessage::Waiting;
        Ok(Box::new(Watched {
            exchange,
            message: Sent(attempt),
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
            && ATTEMPT
                .try_with(|attempt| !attempt.x25519_alone)
                .unwrap_or(false)
    }
}

/// The key exchange of a first message that was sent.
struct Watched {
    exchange: Box<dyn ActiveKeyExchange>,
    message: Sent,
}

struct Sent(Arc<Attempt>);

impl Drop for Sent {
    fn drop(&mut self) {
        let mut message = self.0.first_message.lock();
        if *message == FirstMessage::Waiting {
            *message = FirstMessage::Dropped;
        }
    }
}

impl Watched {
    /// The server has answered with its half of the key exchange.
    fn answered(self) -> Box<dyn ActiveKeyExchange> {
        *self.message.0.first_message.lock() = FirstMessage::Answered;
        self.exchange
    }
}

impl ActiveKeyExchange for Watched {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        self.answered().complete(peer_pub_key)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.exchange.hybrid_component()
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        self.answered().complete_hybrid_component(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        self.exchange.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.exchange.group()
    }
}

/// What a connection fails with when its longer first message got no answer.
/// It is the only error that gets a second try.
#[derive(Debug)]
struct NoAnswer(BoxError);

impl fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no answer to the first TLS message")
    }
}

impl StdError for NoAnswer {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&*self.0)
    }
}

/// Whether `is` holds for `error` or an error under it, `depth` errors deep at
/// most. `io::Error::source()` skips the error an `io::Error` wraps, so that
/// one is looked at as well.
fn in_chain(
    error: &(dyn StdError + 'static),
    depth: u8,
    is: &dyn Fn(&(dyn StdError + 'static)) -> bool,
) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    let wrapped = error
        .downcast_ref::<io::Error>()
        .and_then(io::Error::get_ref);
    is(error)
        || wrapped.is_some_and(|wrapped| in_chain(wrapped, depth, is))
        || error
            .source()
            .is_some_and(|source| in_chain(source, depth, is))
}

/// As deep as `cert_pin` looks.
const CHAIN_DEPTH: u8 = 16;

/// Whether the connection was cut. What rustls refuses in an answer that
/// arrived (an alert, a certificate) comes up as `InvalidData` instead.
fn was_cut(error: &(dyn StdError + 'static)) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    in_chain(error, CHAIN_DEPTH, &|error| {
        error.downcast_ref::<io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                BrokenPipe | ConnectionAborted | ConnectionReset | TimedOut | UnexpectedEof
            )
        })
    })
}

/// Makes one connection and watches the server's first answer.
async fn connect<T>(
    x25519_alone: Alone,
    connecting: impl Future<Output = Result<T, BoxError>>,
) -> Result<T, BoxError> {
    let attempt = Attempt::new(x25519_alone.load(Ordering::Relaxed));
    let mut connecting = pin!(ATTEMPT.scope(Arc::clone(&attempt), connecting));
    if attempt.x25519_alone {
        // Also when a timeout further out drops this connection.
        let _forget = ForgetWithoutAnswer(attempt, x25519_alone);
        return connecting.await;
    }

    let mut limit = None;
    let ended = poll_fn(|cx| {
        if let Poll::Ready(ended) = connecting.as_mut().poll(cx) {
            return Poll::Ready(Some(ended));
        }
        if !attempt.still_waits() {
            return Poll::Pending;
        }
        limit
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(FIRST_ANSWER)))
            .as_mut()
            .poll(cx)
            .map(|()| None)
    })
    .await;
    let cause: BoxError = match ended {
        None => io::Error::from(io::ErrorKind::TimedOut).into(),
        Some(Err(error)) if attempt.got_no_answer() && was_cut(&*error) => error,
        Some(ended) => return ended,
    };
    x25519_alone.store(true, Ordering::Relaxed);
    tracing::info!(
        "No answer to a first TLS message with X25519MLKEM768; using X25519 alone on this network"
    );
    Err(Box::new(NoAnswer(cause)))
}

struct ForgetWithoutAnswer(Arc<Attempt>, Alone);

impl Drop for ForgetWithoutAnswer {
    fn drop(&mut self) {
        if self.0.got_no_answer() {
            self.1.store(false, Ordering::Relaxed);
        }
    }
}

/// Puts [`connect`] around every connection of a client.
#[derive(Clone)]
struct Watch(Alone);

impl<S> Layer<S> for Watch {
    type Service = WatchedConnector<S>;

    fn layer(&self, connector: S) -> Self::Service {
        WatchedConnector {
            connector,
            x25519_alone: Arc::clone(&self.0),
        }
    }
}

#[derive(Clone)]
struct WatchedConnector<S> {
    connector: S,
    x25519_alone: Alone,
}

impl<S, R> Service<R> for WatchedConnector<S>
where
    S: Service<R, Error = BoxError>,
    S::Response: 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.connector.poll_ready(cx)
    }

    fn call(&mut self, request: R) -> Self::Future {
        let x25519_alone = Arc::clone(&self.x25519_alone);
        Box::pin(connect(x25519_alone, self.connector.call(request)))
    }
}

/// Every host of a client: reqwest scopes its retries by host.
struct AnyHost;

impl PartialEq<&str> for AnyHost {
    fn eq(&self, _host: &&str) -> bool {
        true
    }
}

/// `builder` with `config` as its TLS setup and with the second try. The
/// request that failed never left: there was no connection to send it on.
macro_rules! with_tls {
    ($name:ident, $remembering:ident, $reqwest:ident) => {
        pub(crate) fn $name(
            builder: $reqwest::ClientBuilder,
            config: ClientConfig,
        ) -> $reqwest::ClientBuilder {
            $remembering(builder, config, Alone::default())
        }

        fn $remembering(
            builder: $reqwest::ClientBuilder,
            config: ClientConfig,
            x25519_alone: Alone,
        ) -> $reqwest::ClientBuilder {
            let second_try = $reqwest::retry::for_host(AnyHost)
                .no_budget()
                .max_retries_per_request(1)
                .classify_fn(|sent| {
                    let no_answer = sent.error().is_some_and(|error| {
                        in_chain(error, CHAIN_DEPTH, &|error| error.is::<NoAnswer>())
                    });
                    if no_answer {
                        sent.retryable()
                    } else {
                        sent.success()
                    }
                });
            builder
                .use_preconfigured_tls(config)
                .connector_layer(Watch(x25519_alone))
                .retry(second_try)
        }
    };
}

with_tls!(with_tls, with_tls_remembering, reqwest);
// The updater plugin has a reqwest of its own.
with_tls!(
    updater_with_tls,
    updater_with_tls_remembering,
    reqwest_updater
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::cert_pin::{
        first_message, rustls_config, rustls_config_trusting, PinRejection,
    };
    use crate::api::connections::{NetworkPath, PathClient};
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{HandshakeKind, RootCertStore, ServerConfig, ServerConnection};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc::{channel, Receiver};

    // The TEST-ONLY chain of the pin tests in `client.rs`: the leaf is for
    // 127.0.0.1, and nothing in the app trusts or pins any of it.
    const TEST_CA: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-ca.der");
    const TEST_LEAF: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf.der");
    const TEST_LEAF_KEY: &[u8] = include_bytes!("testdata/TEST-ONLY-pin-leaf-key.pkcs8.der");

    const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
    const TODAY: [NamedGroup; 3] = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];

    /// The groups a first message names, and whether it takes two packets.
    type Message = (Vec<NamedGroup>, bool);

    /// What the test server does with a connection, once it has read the whole
    /// first message.
    #[derive(Debug, Clone, Copy)]
    enum Server {
        /// The handshake and one HTTP answer, with this one group.
        Answers(&'static dyn SupportedKxGroup),
        /// Nothing, and the connection stays open.
        Silent,
        /// A TCP reset.
        Resets,
        /// The connection is closed.
        Closes,
        /// The first byte of an answer, then the connection is closed.
        ByteThenCloses,
        /// The server hello, then the connection is closed.
        HelloThenCloses,
        /// A TLS alert (handshake_failure), then the connection is closed.
        Alerts,
        /// Asks for P-256 instead (a HelloRetryRequest), then nothing.
        AsksThenSilent,
        /// The same, then a TCP reset.
        AsksThenResets,
    }
    use Server::*;

    fn server_config(group: &'static dyn SupportedKxGroup) -> Arc<ServerConfig> {
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![group],
            ..crate::api::cert_pin::tls_provider()
        };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY));
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("the server's TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(TEST_LEAF)], key)
            .expect("the server's certificate");
        Arc::new(config)
    }

    /// A server on 127.0.0.1 that treats its connections as `plan` says, one
    /// after the other, and passes on what it saw of each first message.
    fn serve(plan: Vec<Server>) -> (SocketAddr, Receiver<Message>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, messages) = channel();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            for server in plan {
                let (mut socket, _) = listener.accept().unwrap();
                let limit = Some(Duration::from_secs(20));
                socket.set_read_timeout(limit).unwrap();
                let mut acceptor = rustls::server::Acceptor::default();
                let mut length = 0;
                let accepted = loop {
                    length += acceptor.read_tls(&mut socket).unwrap();
                    match acceptor.accept() {
                        Ok(Some(accepted)) => break accepted,
                        Ok(None) => {}
                        Err(_) => panic!("not a ClientHello"),
                    }
                };
                let named = accepted.client_hello().named_groups().unwrap().to_vec();
                seen.send((named, length > 1_400)).unwrap();
                match server {
                    Answers(group) => {
                        if let Ok(tls) = accepted.into_connection(server_config(group)) {
                            answer(tls, &mut socket);
                        }
                    }
                    Silent => open.push(socket),
                    Resets => reset(socket),
                    Closes => drop(socket),
                    ByteThenCloses => socket.write_all(&[22]).unwrap(),
                    HelloThenCloses => {
                        let hybrid = server_config(X25519MLKEM768);
                        let Ok(mut tls) = accepted.into_connection(hybrid) else {
                            panic!("the server refused the first message");
                        };
                        let mut answer = Vec::new();
                        tls.write_tls(&mut answer).unwrap();
                        // Its first record is the server hello.
                        let length = u16::from_be_bytes([answer[3], answer[4]]);
                        let hello = &answer[..5 + usize::from(length)];
                        socket.write_all(hello).unwrap();
                    }
                    Alerts => socket.write_all(&[21, 3, 3, 0, 2, 2, 40]).unwrap(),
                    AsksThenSilent | AsksThenResets => {
                        let p256 = server_config(rustls::crypto::ring::kx_group::SECP256R1);
                        let Ok(mut tls) = accepted.into_connection(p256) else {
                            panic!("the server refused the first message");
                        };
                        tls.write_tls(&mut socket).unwrap();
                        // The client has read that once it says more.
                        assert!(socket.read(&mut [0; 4096]).unwrap() > 0);
                        if matches!(server, AsksThenResets) {
                            // As from afar: a client that reads both in one step
                            // takes the reset for no answer at all.
                            std::thread::sleep(Duration::from_millis(200));
                            reset(socket);
                        } else {
                            open.push(socket);
                        }
                    }
                }
            }
            // A connection too many is seen, and gets nothing.
            if let Ok((socket, _)) = listener.accept() {
                let _ = seen.send((Vec::new(), false));
                open.push(socket);
            }
            std::thread::sleep(Duration::from_secs(20));
        });
        (address, messages)
    }

    fn reset(socket: TcpStream) {
        let now = Some(Duration::ZERO);
        socket2::SockRef::from(&socket).set_linger(now).unwrap();
    }

    /// The client may refuse the certificate, so every step may fail.
    fn answer(mut tls: ServerConnection, socket: &mut TcpStream) {
        let mut stream = rustls::Stream::new(&mut tls, socket);
        let mut request = Vec::new();
        let mut byte = [0];
        let whole = |request: &[u8]| {
            request.ends_with(b"\r\n\r\na body")
                || (request.starts_with(b"GET") && request.ends_with(b"\r\n\r\n"))
        };
        while !whole(&request) {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => return,
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        let _ = stream.flush();
    }

    fn test_roots() -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(TEST_CA)).unwrap();
        roots
    }

    /// The app's TLS setup, with WebPKI over the test CA in place of the pins
    /// (no test certificate is pinned).
    fn trusting_the_test_server() -> ClientConfig {
        let provider = Arc::new(crate::api::cert_pin::tls_provider());
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(test_roots()), provider)
                .build()
                .expect("the test verifier");
        let mut config = rustls_config_trusting(test_roots());
        config.dangerous().set_certificate_verifier(verifier);
        config
    }

    async fn get(
        address: SocketAddr,
        network: &Alone,
        config: ClientConfig,
    ) -> Result<String, reqwest::Error> {
        let builder = reqwest::Client::builder().timeout(Duration::from_secs(5));
        let client = with_tls_remembering(builder, config, Arc::clone(network))
            .build()
            .expect("the client");
        post(&client, address).await
    }

    async fn post(client: &reqwest::Client, address: SocketAddr) -> Result<String, reqwest::Error> {
        let url = format!("https://{address}/");
        client.post(url).body("a body").send().await?.text().await
    }

    fn hybrid_first() -> Message {
        ([&[HYBRID][..], &TODAY].concat(), true)
    }

    fn x25519_alone() -> Message {
        (TODAY.into(), false)
    }

    /// Every connection the server has seen since the last call. The wait is
    /// for one too many.
    fn connections(messages: &Receiver<Message>) -> Vec<Message> {
        std::thread::sleep(Duration::from_millis(300));
        messages.try_iter().collect()
    }

    #[test]
    fn a_watched_connection_offers_x25519mlkem768_first() {
        let first =
            |alone| ATTEMPT.sync_scope(Attempt::new(alone), || first_message(rustls_config()));
        // A server that has X25519 alone needs no second round trip for it.
        let (groups, handshake) = first(false);
        assert_eq!(groups, hybrid_first().0);
        assert_eq!(handshake, Some(HandshakeKind::Full));
        let (groups, handshake) = first(true);
        assert_eq!(groups, TODAY);
        assert_eq!(handshake, Some(HandshakeKind::Full));
    }

    /// The whole handshake with each choice of the server, over the real
    /// reqwest stack, in one connection.
    #[tokio::test]
    async fn the_server_chooses_and_one_connection_is_enough() {
        for group in [X25519MLKEM768, X25519] {
            let (address, messages) = serve(vec![Answers(group)]);
            let network = Alone::default();
            let body = get(address, &network, trusting_the_test_server()).await;
            assert_eq!(body.unwrap(), "ok", "{group:?}");
            assert_eq!(connections(&messages), [hybrid_first()], "{group:?}");
            assert!(!network.load(Ordering::Relaxed), "{group:?}");
        }
    }

    /// No answer to the longer message: one new connection with the message of
    /// before, and the next request starts with that one. One byte is not an
    /// answer yet.
    #[tokio::test]
    async fn no_answer_gets_one_more_try_with_x25519_alone() {
        for no_answer in [Silent, Resets, Closes, ByteThenCloses] {
            let (address, messages) = serve(vec![no_answer, Answers(X25519), Answers(X25519)]);
            let network = Alone::default();
            for _request in 0..2 {
                let body = get(address, &network, trusting_the_test_server()).await;
                assert_eq!(body.unwrap(), "ok", "{no_answer:?}");
            }
            let seen = connections(&messages);
            assert_eq!(seen, [hybrid_first(), x25519_alone(), x25519_alone()]);
            assert!(network.load(Ordering::Relaxed), "{no_answer:?}");
        }
    }

    /// A tunnel that comes up or goes away is another network: the client
    /// starts over, and the longer message with it. What rustls kept about the
    /// server goes too: with that it would send a key for X25519 alone.
    #[tokio::test]
    async fn a_client_that_starts_over_tries_the_longer_message_again() {
        fn build() -> reqwest::Result<reqwest::Client> {
            // Every request on a connection of its own.
            let builder = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .pool_max_idle_per_host(0);
            with_tls(builder, trusting_the_test_server()).build()
        }
        let known = [Resets, Answers(X25519), Answers(X25519)];
        let plan = [&known[..], &[Answers(X25519MLKEM768)]].concat();
        let (address, messages) = serve(plan);
        let path = NetworkPath::new();
        let client = PathClient::on(&path, build);
        for _request in 0..2 {
            let body = post(&client.current().unwrap(), address).await;
            assert_eq!(body.unwrap(), "ok");
        }
        let seen = connections(&messages);
        assert_eq!(seen, [hybrid_first(), x25519_alone(), x25519_alone()]);
        path.changed();
        let body = post(&client.current().unwrap(), address).await;
        assert_eq!(body.unwrap(), "ok");
        assert_eq!(connections(&messages), [hybrid_first()]);
    }

    /// The updater plugin's reqwest gets the same second try.
    #[tokio::test]
    async fn the_updaters_client_gets_the_second_try_too() {
        let (address, messages) = serve(vec![Resets, Answers(X25519)]);
        let client = updater_with_tls_remembering(
            reqwest_updater::Client::builder(),
            trusting_the_test_server(),
            Alone::default(),
        )
        .build()
        .expect("the updater's client");
        let answer = client.get(format!("https://{address}/")).send().await;
        assert_eq!(answer.unwrap().status().as_u16(), 200);
        assert_eq!(connections(&messages), [hybrid_first(), x25519_alone()]);
    }

    /// A server that answers neither message has nothing to do with its
    /// length: one second try, no third, and the longer one comes back.
    #[tokio::test]
    async fn a_server_that_never_answers_is_not_remembered() {
        for no_answer in [Resets, Closes, ByteThenCloses] {
            let (address, messages) = serve(vec![no_answer, no_answer, Answers(X25519MLKEM768)]);
            let network = Alone::default();
            let failed = get(address, &network, trusting_the_test_server()).await;
            assert!(crate::api::client::never_left(&failed.unwrap_err()));
            let seen = connections(&messages);
            assert_eq!(seen, [hybrid_first(), x25519_alone()], "{no_answer:?}");
            assert!(!network.load(Ordering::Relaxed), "{no_answer:?}");
            let body = get(address, &network, trusting_the_test_server()).await;
            assert_eq!(body.unwrap(), "ok", "{no_answer:?}");
            assert_eq!(connections(&messages), [hybrid_first()], "{no_answer:?}");
        }
    }

    /// Whatever the server answered, and a TCP connection that failed, get no
    /// second try and change nothing for the next connection.
    #[tokio::test]
    async fn an_answer_or_a_tcp_failure_gets_no_second_try() {
        let trusted = trusting_the_test_server;
        let pinned = || rustls_config_trusting(test_roots());
        let cases: [(&str, Server, ClientConfig); 6] = [
            ("a TLS alert", Alerts, trusted()),
            ("a server hello, a close", HelloThenCloses, trusted()),
            ("another group, silence", AsksThenSilent, trusted()),
            ("another group, a reset", AsksThenResets, trusted()),
            ("WebPKI refuses", Answers(X25519), rustls_config()),
            ("the pin refuses", Answers(X25519), pinned()),
        ];
        for (case, server, config) in cases {
            let (address, messages) = serve(vec![server]);
            let network = Alone::default();
            assert!(get(address, &network, config).await.is_err(), "{case}");
            assert_eq!(connections(&messages), [hybrid_first()], "{case}");
            assert!(!network.load(Ordering::Relaxed), "{case}");
        }

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        let network = Alone::default();
        let failed = get(address, &network, trusted()).await.unwrap_err();
        assert!(!in_chain(&failed, CHAIN_DEPTH, &|e| e.is::<NoAnswer>()));
        assert!(!network.load(Ordering::Relaxed));
    }

    /// The pin holds on the first and on the second try. WebPKI trusts the
    /// test server here, so only the pin is left to refuse it.
    #[tokio::test]
    async fn a_wrong_pin_fails_on_the_first_and_on_the_second_try() {
        for (plan, tries) in [
            (vec![Answers(X25519MLKEM768)], 1),
            (vec![Resets, Answers(X25519)], 2),
        ] {
            let (address, messages) = serve(plan);
            let pinned = rustls_config_trusting(test_roots());
            let failed = get(address, &Alone::default(), pinned).await.unwrap_err();
            let refusal = PinRejection::in_chain(&failed);
            assert_eq!(refusal, Some(PinRejection::Mismatch), "{tries}");
            assert_eq!(connections(&messages).len(), tries);
        }
    }

    /// A client whose TLS setup does not come through this module would offer
    /// X25519 alone for ever, and nothing would say so.
    #[test]
    fn every_client_gets_its_tls_setup_here() {
        fn scan(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, found);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    // Split, or this line would be a match.
                    let calls = source
                        .matches(concat!(".use_preconfigured", "_tls("))
                        .count();
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    found.extend(std::iter::repeat_n(name, calls));
                }
            }
        }
        let mut found = Vec::new();
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        scan(source.as_ref(), &mut found);
        found.sort();
        // `client.rs`: its test swaps the roots of a client that came from here.
        assert_eq!(found, ["client.rs", "key_exchange.rs"]);
    }
}
