//! A connect that asks through the tunnel it is about to replace, against a
//! stand-in for the server. The stand-in keeps this device's keys as the real
//! one does, and an answer through a tunnel whose key is gone does not arrive.
//! Local sockets only: nothing here reaches beyond 127.0.0.1.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::api::client::scripted::{api_at, Server, EXPIRED};
use crate::api::client::{build_connect_request, build_multi_hop_request};
use crate::api::connections::{counting::plain, NetworkPath, PathClient};
use crate::commands::vpn::FALLBACK_HANDSHAKE_TIMEOUT;

/// How long the test's app waits for an answer that never comes.
const PATIENCE: Duration = Duration::from_millis(600);

const OLD: &str = "key-old";

/// A key of this device: the server it is on, and the exit of a Multi-Hop.
#[derive(Clone, Debug, PartialEq)]
struct Key {
    id: String,
    public_key: String,
    server: String,
    exit: Option<String>,
}

/// The server's side: what it has on record, and what it was asked.
#[derive(Default)]
struct Book {
    keys: Mutex<Vec<Key>>,
    /// The key of the tunnel that a new connection comes in through. `None`:
    /// it comes in beside every tunnel.
    tunnel: Mutex<Option<String>>,
    asked: Mutex<Vec<Value>>,
    /// Refuse every rebuild with this reason.
    refuse: Mutex<Option<&'static str>>,
    given_back: Mutex<Vec<String>>,
}

impl Book {
    fn has(&self, id: &str) -> bool {
        self.keys.lock().unwrap().iter().any(|key| key.id == id)
    }

    fn ids(&self) -> Vec<String> {
        let keys = self.keys.lock().unwrap();
        keys.iter().map(|key| key.id.clone()).collect()
    }

    fn asked(&self) -> Vec<Value> {
        self.asked.lock().unwrap().clone()
    }

    /// The keys that the app gave back, one entry for each request. Sorted:
    /// two of them go out side by side.
    fn given_back(&self) -> Vec<String> {
        let mut ids = self.given_back.lock().unwrap().clone();
        ids.sort();
        ids
    }

    /// `DELETE /vpn/connections/<id>`: that key goes, and no other. One that is
    /// not there is no error.
    fn take_back(&self, id: &str) -> Value {
        self.given_back.lock().unwrap().push(id.to_string());
        let mut keys = self.keys.lock().unwrap();
        let before = keys.len();
        keys.retain(|key| key.id != id);
        json!({ "success": keys.len() < before })
    }

    /// One connect request. Without `rebuild` every key of the device goes
    /// before a new one is made; with it, all but the one it names.
    fn connect(&self, body: Value) -> Value {
        let refused =
            |reason: &str| json!({ "success": false, "message": "No.", "rebuildRefused": reason });
        let text = |name: &str| body[name].as_str().map(str::to_string);
        let exit = text("exitNodeId");
        let new = Key {
            id: format!("key-{}", self.asked.lock().unwrap().len() + 1),
            public_key: text("clientPublicKey").expect("the app makes its own key"),
            server: text("serverNodeId")
                .or_else(|| text("entryNodeId"))
                .expect("a server"),
            exit: exit.clone(),
        };
        assert!(
            body["deviceId"].is_string(),
            "the server finds its keys by it"
        );
        self.asked.lock().unwrap().push(body.clone());

        let mut keys = self.keys.lock().unwrap();
        let mut kept = None;
        if body["rebuild"] == json!(true) {
            if let Some(reason) = *self.refuse.lock().unwrap() {
                return refused(reason);
            }
            let current = text("currentKeyId").unwrap_or_default();
            let Some(old) = keys.iter().find(|key| key.id == current) else {
                return refused("unknown-current-key");
            };
            if old.server == new.server && old.public_key == new.public_key {
                return refused("key-reuse");
            }
            if old.server == new.server && old.exit.is_some() && old.exit != new.exit {
                return refused("same-entry-exit-change");
            }
            kept = Some(old.clone());
        }
        let deferred = kept.as_ref().map(|old| old.id.clone());
        *keys = kept.into_iter().chain([new.clone()]).collect();
        let node = |id: &str| json!({ "id": id, "name": id, "country": "DE", "region": "eu" });
        json!({
            "success": true,
            "keyId": new.id,
            "deferredKeyId": deferred,
            "multiHop": exit.map(|exit| json!({
                "entryNode": node(&new.server),
                "exitNode": node(&exit),
                "route": "entry to exit",
            })),
        })
    }
}

struct StandIn {
    url: String,
    book: Arc<Book>,
}

impl StandIn {
    /// A server with this device's old key on record, on `srv-fra`, and every
    /// new connection coming in through that key's tunnel.
    async fn with_a_live_tunnel() -> Self {
        let stand_in = Self::empty().await;
        stand_in.book.keys.lock().unwrap().push(Key {
            id: OLD.into(),
            public_key: "the old public key".into(),
            server: "srv-fra".into(),
            exit: None,
        });
        *stand_in.book.tunnel.lock().unwrap() = Some(OLD.into());
        stand_in
    }

    /// A server that knows no key of this device.
    async fn empty() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let book = Arc::new(Book::default());
        let stand_in = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            book: Arc::clone(&book),
        };
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let through = book.tunnel.lock().unwrap().clone();
                tokio::spawn(serve(socket, Arc::clone(&book), through));
            }
        });
        stand_in
    }
}

/// One connection, which came in through the tunnel of the key `through`.
async fn serve(mut socket: TcpStream, book: Arc<Book>, through: Option<String>) {
    while let Some((line, body)) = read_request(&mut socket).await {
        let answer = match line.strip_prefix("DELETE /vpn/connections/") {
            Some(id) => book.take_back(id).to_string(),
            None => book.connect(body).to_string(),
        };
        if through.as_deref().is_some_and(|key| !book.has(key)) {
            // The way back is gone with the key. The app waits.
            std::future::pending::<()>().await;
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        if socket
            .write_all(format!("{head}{answer}").as_bytes())
            .await
            .is_err()
        {
            return;
        }
    }
}

/// `METHOD /path` of the next request and its JSON body, `null` without one.
/// `None` when the app has closed.
async fn read_request(socket: &mut TcpStream) -> Option<(String, Value)> {
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = socket
            .read(&mut chunk)
            .await
            .ok()
            .filter(|read| *read > 0)?;
        got.extend_from_slice(&chunk[..read]);
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&got[..end]).into_owned();
        let length: usize = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |length| length.trim().parse().expect("a length"));
        if let Some(body) = got.get(end + 4..end + 4 + length) {
            let line = head.lines().next()?.trim_end_matches(" HTTP/1.1");
            let body = match body {
                [] => Value::Null,
                body => serde_json::from_slice(body).expect("JSON"),
            };
            return Some((line.to_string(), body));
        }
    }
}

/// The app's side: the bodies the app sends, over an HTTP client of the
/// test's own.
struct Device<'a> {
    stand_in: &'a StandIn,
    client: reqwest::Client,
    server: &'a str,
    exit: Option<&'a str>,
    waited: Vec<Duration>,
}

impl<'a> Device<'a> {
    fn going_to(stand_in: &'a StandIn, server: &'a str, exit: Option<&'a str>) -> Self {
        Self {
            stand_in,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            server,
            exit,
            waited: Vec::new(),
        }
    }

    async fn post(&self, body: String) -> Result<String, IpcError> {
        let sent = self
            .client
            .post(format!("{}/vpn/connect", self.stand_in.url))
            .timeout(PATIENCE)
            .body(body)
            .send();
        let lost = |e: reqwest::Error| IpcError::from(ApiError::Network(e.to_string()));
        sent.await.map_err(lost)?.text().await.map_err(lost)
    }
}

impl AskSteps for Device<'_> {
    async fn ask(&mut self, riding: Option<&str>) -> Result<Answer, IpcError> {
        let (private_key, public_key) = generate_wireguard_keypair();
        let (response, multi_hop) = match self.exit {
            None => {
                let request = build_connect_request(
                    self.server,
                    "test",
                    Some(public_key),
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                )
                .riding(riding);
                let body = serde_json::to_string(&request).unwrap();
                let answer = self.post(body).await?;
                (serde_json::from_str(&answer).unwrap(), None)
            }
            Some(exit) => {
                let request = build_multi_hop_request(
                    self.server,
                    exit,
                    "test",
                    &public_key,
                    false,
                    None,
                    false,
                    None,
                    false,
                    None,
                )
                .riding(riding);
                let body = serde_json::to_string(&request).unwrap();
                let answer = self.post(body).await?;
                multi_hop_answer(serde_json::from_str(&answer).unwrap(), self.server, exit)?
            }
        };
        Ok(Answer {
            response,
            multi_hop,
            private_key,
            rode: None,
        })
    }

    async fn wait(&mut self, wait: Duration) -> Result<(), IpcError> {
        self.waited.push(wait);
        Ok(())
    }
}

/// The new server of a switch: another one, a Multi-Hop, and the same one
/// again (a settings change).
const SWITCHES: [(&str, Option<&str>); 3] = [
    ("srv-ams", None),
    ("srv-ams", Some("srv-nyc")),
    ("srv-fra", None),
];

/// The app stays where it is after a switch that failed at its request.
fn stays() -> FailureOutcome {
    failure_outcome(false, true, false, true)
}

#[tokio::test]
async fn a_switch_that_names_its_tunnel_gets_the_answer_through_it() {
    for (server, exit) in SWITCHES {
        let stand_in = StandIn::with_a_live_tunnel().await;
        let mut device = Device::going_to(&stand_in, server, exit);
        let answer = ask_server(&mut device, Some(OLD.into()))
            .await
            .unwrap_or_else(|e| panic!("{server} {exit:?}: {e}"));
        assert!(answer.response.success);
        assert_eq!(answer.response.key_id.as_deref(), Some("key-1"));
        assert_eq!(answer.rode.as_deref(), Some(OLD));
        assert_eq!(answer.multi_hop.is_some(), exit.is_some());

        // Both keys are in place until the new tunnel is up. If it never is,
        // the old one still works.
        assert_eq!(stand_in.book.ids(), [OLD, "key-1"]);
        let asked = stand_in.book.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0]["currentKeyId"], json!(OLD));
    }
}

/// What the test above protects from: a request that does not name the tunnel
/// it goes out through loses its answer, and the old tunnel with it.
#[tokio::test]
async fn a_switch_that_does_not_name_its_tunnel_loses_both() {
    for (server, exit) in SWITCHES {
        let stand_in = StandIn::with_a_live_tunnel().await;
        let mut device = Device::going_to(&stand_in, server, exit);
        assert!(ask_server(&mut device, None).await.is_err());
        assert_eq!(stand_in.book.asked().len(), 1);
        assert!(!stand_in.book.has(OLD));
    }
}

/// Connect, then switch at once. The app starts over with new connections
/// once the tunnel is up (`api::connections`), and the switch names the tunnel
/// it goes out through.
#[tokio::test]
async fn a_switch_right_after_the_connect_gets_its_answer_too() {
    for (server, exit) in SWITCHES {
        for named in [true, false] {
            let path = NetworkPath::new();
            let client = PathClient::on(&path, plain);
            let stand_in = StandIn::empty().await;

            let mut device = Device::going_to(&stand_in, "srv-fra", None);
            device.client = client.current().unwrap();
            let first = ask_server(&mut device, None).await.unwrap();
            let old = first.response.key_id.expect("a key");
            *stand_in.book.tunnel.lock().unwrap() = Some(old.clone());
            path.changed();

            let mut device = Device::going_to(&stand_in, server, exit);
            device.client = client.current().unwrap();
            let switched = ask_server(&mut device, named.then(|| old.clone())).await;
            assert_eq!(switched.is_ok(), named, "{server} {exit:?}");
            assert_eq!(stand_in.book.has(&old), named, "{server} {exit:?}");
            assert_eq!(stand_in.book.asked().len(), 2);
        }
    }
}

/// The server no longer has the old key, so there is nothing to keep: the
/// request goes out once more in the ordinary way, with a key pair of its own.
#[tokio::test]
async fn a_key_the_server_does_not_have_is_asked_for_once_more_without_it() {
    for exit in [None, Some("srv-nyc")] {
        let stand_in = StandIn::empty().await;
        let mut device = Device::going_to(&stand_in, "srv-ams", exit);
        let answer = ask_server(&mut device, Some(OLD.into())).await.unwrap();
        assert!(answer.response.success);
        assert_eq!(answer.rode, None, "no old key to give back or to outlive");
        assert_eq!(stand_in.book.ids(), ["key-2"]);

        let asked = stand_in.book.asked();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[0]["currentKeyId"], json!(OLD));
        assert!(asked[1].get("rebuild").is_none() && asked[1].get("currentKeyId").is_none());
        assert_ne!(asked[0]["clientPublicKey"], asked[1]["clientPublicKey"]);
        assert!(device.waited.is_empty());
    }
}

/// Every other reason is final. The server has changed nothing, so the switch
/// ends with an error and the old connection, which really works on.
#[tokio::test]
async fn any_other_refusal_ends_the_switch_and_leaves_the_old_tunnel() {
    for reason in [
        "device-identity",
        "lookup-failed",
        "key-reuse",
        "same-entry-exit-change",
        "a reason newer than this app",
    ] {
        for exit in [None, Some("srv-nyc")] {
            let stand_in = StandIn::with_a_live_tunnel().await;
            *stand_in.book.refuse.lock().unwrap() = Some(reason);
            let mut device = Device::going_to(&stand_in, "srv-ams", exit);
            let answer = ask_server(&mut device, Some(OLD.into())).await.unwrap();
            assert!(!answer.response.success, "{reason}");
            assert_eq!(stand_in.book.asked().len(), 1, "{reason}");
            assert_eq!(stand_in.book.ids(), [OLD], "{reason}");
            assert_eq!(stays(), FailureOutcome::KeepOldSession);
        }
    }
}

/// A Multi-Hop that keeps its entry and changes its exit is one of them: two
/// exits cannot share the entry while the old tunnel is up.
#[tokio::test]
async fn a_new_exit_behind_the_same_entry_leaves_the_old_tunnel() {
    let stand_in = StandIn::with_a_live_tunnel().await;
    stand_in.book.keys.lock().unwrap()[0].exit = Some("srv-nyc".into());
    let mut device = Device::going_to(&stand_in, "srv-fra", Some("srv-ams"));
    let answer = ask_server(&mut device, Some(OLD.into())).await.unwrap();
    assert_eq!(
        answer.response.rebuild_refused.as_deref(),
        Some("same-entry-exit-change")
    );
    assert_eq!(stand_in.book.ids(), [OLD]);
}

/// The app's own request ([`AppAsk`]) as it arrives. A retry over the stealth
/// transport says why, for one server and for a Multi-Hop route (MR-3520): the
/// server grants that transport for the reason, whatever the plan. An ordinary
/// connect names none.
#[tokio::test]
async fn a_stealth_retry_tells_the_server_why() {
    let one_server = ConnectTarget::SingleHop {
        server_id: "srv-fra".into(),
        origin: SelectionOrigin::User,
    };
    let route = ConnectTarget::MultiHop {
        entry_id: "srv-fra".into(),
        exit_id: "srv-nyc".into(),
    };
    for target in [&one_server, &route] {
        for fallback_reason in [None, Some(FALLBACK_HANDSHAKE_TIMEOUT)] {
            let stand_in = StandIn::empty().await;
            let api = api_at(stand_in.url.clone());
            api.set_tokens("access".into(), "refresh".into()).await;
            let vm = VpnManager::new();
            let mut asking = AppAsk {
                api: &api,
                vm: &vm,
                epoch: vm.begin_attempt(),
                target,
                device_name: "test",
                stealth_mode: false,
                fallback_reason,
                quantum_protection: false,
                pq_public_key: None,
                dns_filtering: false,
            };
            let answer = ask_server(&mut asking, None).await.unwrap();
            assert!(answer.response.success, "{target:?}");

            let asked = stand_in.book.asked();
            assert_eq!(asked.len(), 1);
            assert_eq!(
                asked[0].get("fallbackReason"),
                fallback_reason.map(Value::from).as_ref(),
                "{target:?}"
            );
        }
    }
}

/// Answers from a list, for what the stand-in never says.
struct Script {
    answers: VecDeque<Result<Value, ApiError>>,
    rode: Vec<Option<String>>,
    waited: Vec<Duration>,
}

impl Script {
    fn of(answers: impl IntoIterator<Item = Result<Value, ApiError>>) -> Self {
        Self {
            answers: answers.into_iter().collect(),
            rode: Vec::new(),
            waited: Vec::new(),
        }
    }
}

impl AskSteps for Script {
    async fn ask(&mut self, riding: Option<&str>) -> Result<Answer, IpcError> {
        self.rode.push(riding.map(str::to_string));
        let answer = self.answers.pop_front().expect("asked too often")?;
        Ok(Answer {
            response: serde_json::from_value(answer).unwrap(),
            multi_hop: None,
            private_key: generate_wireguard_keypair().0,
            rode: None,
        })
    }

    async fn wait(&mut self, wait: Duration) -> Result<(), IpcError> {
        self.waited.push(wait);
        Ok(())
    }
}

fn unknown_key() -> Result<Value, ApiError> {
    Ok(json!({ "success": false, "rebuildRefused": "unknown-current-key" }))
}

fn busy() -> Result<Value, ApiError> {
    Err(ApiError::PskDeliveryUnavailable {
        retry_after_secs: Some(3),
    })
}

/// The same refusal to the ordinary request is the end of it.
#[tokio::test]
async fn an_unknown_key_is_never_asked_about_twice() {
    let mut steps = Script::of([unknown_key(), unknown_key()]);
    let answer = ask_server(&mut steps, Some(OLD.into())).await.unwrap();
    assert!(!answer.response.success);
    assert_eq!(steps.rode, [Some(OLD.to_string()), None]);

    // Nor is a request that named none asked again.
    let mut steps = Script::of([unknown_key()]);
    let answer = ask_server(&mut steps, None).await.unwrap();
    assert!(!answer.response.success);
    assert_eq!(steps.rode, [None]);
}

/// The server's "ask again in 3 seconds" is asked again once, and still names
/// the tunnel. With an unknown key on top it is three requests, never more.
#[tokio::test]
async fn a_wait_is_kept_once_and_the_request_stays_the_same() {
    let yes = || Ok(json!({ "success": true, "keyId": "new" }));
    let old = || Some(OLD.to_string());

    let mut steps = Script::of([busy(), yes()]);
    let answer = ask_server(&mut steps, old()).await.unwrap();
    assert_eq!(answer.rode, old());
    assert_eq!(steps.rode, [old(), old()]);
    assert_eq!(steps.waited, [Duration::from_secs(3)]);

    let mut steps = Script::of([busy(), busy()]);
    assert!(ask_server(&mut steps, old()).await.is_err());
    assert_eq!(steps.waited.len(), 1);

    let mut steps = Script::of([busy(), unknown_key(), busy()]);
    assert!(ask_server(&mut steps, old()).await.is_err());
    assert_eq!(steps.rode, [old(), old(), None]);
}

/// Somebody signs in while a connect of the session before is still asking.
/// The app does not ask again in the new session. The connect ends in an error
/// like any other that failed: not `cancelled`, on which the window would wait
/// for another connect, and not `session_expired`, which would sign the new
/// session out.
#[tokio::test]
async fn a_connect_that_loses_its_session_ends_in_an_error() {
    for target in [
        ConnectTarget::SingleHop {
            server_id: "srv-fra".into(),
            origin: SelectionOrigin::User,
        },
        ConnectTarget::MultiHop {
            entry_id: "srv-fra".into(),
            exit_id: "srv-nyc".into(),
        },
    ] {
        let server = Server::start(&[EXPIRED]).await;
        let vm = VpnManager::new();
        let mut asking = AppAsk {
            api: &server.api,
            vm: &vm,
            epoch: vm.begin_attempt(),
            target: &target,
            device_name: "test",
            stealth_mode: false,
            fallback_reason: None,
            quantum_protection: false,
            pq_public_key: None,
            dns_filtering: false,
        };
        let asked = ask_server(&mut asking, None);
        let failed = server.while_next_signs_in(asked).await.err();
        let code = failed.expect("an answer of another session").code;
        assert_eq!(code, IpcErrorCode::Unknown, "{target:?}");
        assert_eq!(server.sent().len(), 1, "{target:?}");
    }
}

/// The server gives the old key and the new one 30 seconds side by side. A
/// start of the stealth transport that takes too long ends the switch before
/// the old tunnel is touched; one in time leaves the change of tunnels its
/// share. A connect that replaces nothing has no deadline.
#[tokio::test(start_paused = true)]
async fn a_slow_start_ends_the_switch_before_the_old_tunnel_is_touched() {
    assert!(UP_WITHIN < Duration::from_secs(30));
    // Three handshakes of 5 s, with pauses of 0.5 s and 1 s.
    assert!(SWAP_SHARE >= Duration::from_millis(16_500));

    let answered = Instant::now();
    let start_by = answered + UP_WITHIN - SWAP_SHARE;
    let start = |takes: u64| tokio::time::sleep(Duration::from_secs(takes));
    assert_eq!(in_time(Some(start_by), start(2)).await, Some(()));
    assert_eq!(in_time(Some(start_by), start(60)).await, None);
    assert!(answered.elapsed() < UP_WITHIN - SWAP_SHARE + Duration::from_millis(100));
    assert_eq!(stealth_too_slow().code, IpcErrorCode::StealthFailed);
    assert_eq!(stays(), FailureOutcome::KeepOldSession);

    assert_eq!(in_time(None, start(60)).await, Some(()));
}

/// The app, signed in, on connections of its own: those from before a change
/// of tunnels are not used again (`api::connections`).
async fn app_at(stand_in: &StandIn) -> BirdoApi {
    let api = api_at(stand_in.url.clone());
    api.set_tokens("access".into(), "refresh".into()).await;
    api
}

/// How an attempt ends once the server has granted it.
enum End {
    /// The old tunnel is still up.
    BeforeTheChange,
    /// The old tunnel is down, and the new one does not come up.
    Late(IpcError),
    /// The user disconnects while the new one is built.
    Disconnected,
}

/// The new server does not answer the handshake.
fn silent() -> IpcError {
    IpcError::from_tunnel_failure(&format!(
        "Failed to start tunnel: Handshake failed after 3 attempts: {}",
        crate::vpn::ERR_HANDSHAKE_NO_RESPONSE
    ))
}

/// A failure that no other attempt follows.
fn broken() -> IpcError {
    IpcError::unknown("The tunnel did not start.")
}

/// A connect that fails, with the app's own [`dial`] and requests, and with
/// what `attempt` and `fail_connect` do about the keys. Only the tunnels are
/// not there: how each attempt ends comes from a list.
struct Failing<'a> {
    stand_in: &'a StandIn,
    vm: VpnManager,
    ctx: AttemptContext,
    /// The key of the tunnel that is held.
    held: Option<String>,
    /// `None`: the request of that attempt does not get through.
    ends: VecDeque<Option<End>>,
    /// How many keys had been given back when each attempt began.
    given_back_before: Vec<usize>,
}

impl<'a> Failing<'a> {
    /// A connect over the live session of the key `held`, if there is one.
    fn over(
        stand_in: &'a StandIn,
        held: Option<&str>,
        ends: impl IntoIterator<Item = Option<End>>,
    ) -> Self {
        let vm = VpnManager::new();
        let ctx = AttemptContext {
            epoch: vm.begin_attempt(),
            was_live: held.is_some(),
            live_at_start: held.is_some(),
            block_engaged: false,
            old_stealth_mark: None,
            intent_seen: 0,
            stealth_mode: false,
            direct_for_the_plan: false,
            on_record: KeysOnRecord::default(),
        };
        Self {
            stand_in,
            vm,
            ctx,
            held: held.map(str::to_string),
            ends: ends.into_iter().collect(),
            given_back_before: Vec::new(),
        }
    }

    fn tunnel_is_gone(&mut self) {
        self.held = None;
        *self.stand_in.book.tunnel.lock().unwrap() = None;
    }

    /// All its attempts.
    async fn dials(&mut self, (server, exit): (&str, Option<&str>)) -> IpcError {
        let target = match exit {
            None => ConnectTarget::SingleHop {
                server_id: server.into(),
                origin: SelectionOrigin::User,
            },
            Some(exit) => ConnectTarget::MultiHop {
                entry_id: server.into(),
                exit_id: exit.into(),
            },
        };
        let result = dial(self, &target, ConnectPurpose::User).await;
        result.expect_err("it fails")
    }

    /// Its end, once the attempts are over with `error`.
    async fn ends_with(&mut self, error: IpcError) {
        let outcome = failure_outcome(
            error.code == IpcErrorCode::Cancelled || !self.vm.is_current(self.ctx.epoch),
            self.ctx.was_live,
            self.ctx.old_session_gone(&XrayManager::new()),
            self.held.is_some(),
        );
        if !matches!(outcome, FailureOutcome::Error { .. }) {
            return;
        }
        self.tunnel_is_gone();
        if keys_go_back(ConnectPurpose::User, false, self.held.is_some()) {
            let api = app_at(self.stand_in).await;
            return_keys(&api, self.ctx.on_record.clone()).await;
        }
    }
}

impl DialSteps for Failing<'_> {
    async fn attempt_once(
        &mut self,
        target: &ConnectTarget,
        transport: Option<&'static str>,
    ) -> Result<(), IpcError> {
        let given_back = self.stand_in.book.given_back().len();
        self.given_back_before.push(given_back);
        let Some(end) = self.ends.pop_front().expect("one attempt too many") else {
            return Err(ApiError::Network("no network".into()).into());
        };
        let api = app_at(self.stand_in).await;
        let mut asking = AppAsk {
            api: &api,
            vm: &self.vm,
            epoch: self.ctx.epoch,
            target,
            device_name: "test",
            stealth_mode: false,
            fallback_reason: transport,
            quantum_protection: false,
            pq_public_key: None,
            dns_filtering: false,
        };
        let sign_ins = api.sign_ins();
        let Answer { response, rode, .. } = ask_server(&mut asking, self.held.clone()).await?;
        if !response.success {
            return Err(refused(target, &response));
        }
        self.ctx.on_record = KeysOnRecord::after(rode.as_ref(), &response, sign_ins);
        match end {
            End::BeforeTheChange => Err(stealth_too_slow()),
            End::Late(error) => {
                self.tunnel_is_gone();
                Err(error)
            }
            End::Disconnected => {
                self.tunnel_is_gone();
                self.vm.cancel_in_flight();
                Err(IpcError::cancelled())
            }
        }
    }

    fn attempted_stealth(&self) -> bool {
        self.ctx.stealth_mode
    }

    fn direct_for_the_plan(&self) -> bool {
        self.ctx.direct_for_the_plan
    }

    async fn cover_the_gap(&mut self) {}

    fn announce_stealth(&self, _reason: &'static str) {}

    fn still_current(&self) -> bool {
        self.vm.is_current(self.ctx.epoch)
    }

    async fn fresh_servers(&mut self) -> Option<Vec<VpnServer>> {
        None
    }

    fn announce_relay_retry(&self, _origin: SelectionOrigin, _reach: relay_retry::Reach) {}

    fn log(&self, _line: &str) {}
}

/// The new tunnel does not come up, and the old one is gone. The server has
/// both keys on record by then, and nothing uses either. Each goes back once,
/// when the connect is over.
#[tokio::test]
async fn a_change_that_fails_late_gives_both_keys_back() {
    for to in SWITCHES {
        let stand_in = StandIn::with_a_live_tunnel().await;
        let mut change = Failing::over(&stand_in, Some(OLD), [Some(End::Late(broken()))]);
        let error = change.dials(to).await;
        assert_eq!(stand_in.book.ids(), [OLD, "key-1"], "{to:?}");
        assert!(stand_in.book.given_back().is_empty(), "{to:?}");

        change.ends_with(error).await;
        assert_eq!(stand_in.book.given_back(), ["key-1", OLD], "{to:?}");
        assert!(stand_in.book.ids().is_empty(), "{to:?}");
    }
}

/// A connect that had no tunnel to replace has only its own key to give back.
/// A Multi-Hop has one key for its two servers.
#[tokio::test]
async fn a_first_connect_that_fails_gives_its_own_key_back() {
    for exit in [None, Some("srv-nyc")] {
        let stand_in = StandIn::empty().await;
        let mut connect = Failing::over(&stand_in, None, [Some(End::Late(broken()))]);
        let error = connect.dials(("srv-ams", exit)).await;
        connect.ends_with(error).await;
        assert_eq!(stand_in.book.given_back(), ["key-1"], "{exit:?}");
        assert!(stand_in.book.ids().is_empty(), "{exit:?}");
    }
}

/// The old tunnel goes on, so its key stays; the server sees that it is in use
/// and takes the new one back. A Disconnect gives the old key back itself
/// (`release_key`). The new one, which no tunnel came up with, then waits for
/// the server's sweep.
#[tokio::test]
async fn a_session_that_is_kept_or_ended_by_the_user_gives_nothing_back_here() {
    for end in [End::BeforeTheChange, End::Disconnected] {
        let stand_in = StandIn::with_a_live_tunnel().await;
        let mut change = Failing::over(&stand_in, Some(OLD), [Some(end)]);
        let error = change.dials(("srv-ams", None)).await;
        change.ends_with(error).await;
        assert!(stand_in.book.given_back().is_empty());
        assert_eq!(stand_in.book.ids(), [OLD, "key-1"]);
    }
}

/// The request does not get through, or the server says no. It has given no
/// key, so none goes back, even where the old tunnel was dead already and goes
/// with the connect.
#[tokio::test]
async fn a_connect_that_got_no_key_gives_none_back() {
    for (end, refuse) in [
        (None, None),
        (Some(End::BeforeTheChange), Some("lookup-failed")),
    ] {
        let stand_in = StandIn::with_a_live_tunnel().await;
        *stand_in.book.refuse.lock().unwrap() = refuse;
        let mut connect = Failing::over(&stand_in, Some(OLD), [end]);
        connect.ctx.was_live = false;
        connect.ctx.live_at_start = false;
        let error = connect.dials(("srv-ams", None)).await;
        connect.ends_with(error).await;
        assert_eq!(connect.held, None, "{refuse:?}");
        assert!(stand_in.book.given_back().is_empty(), "{refuse:?}");
        assert_eq!(stand_in.book.ids(), [OLD], "{refuse:?}");
    }
}

/// Between the first attempt and the one over the stealth transport nothing
/// goes back: the connect goes on. The server frees the first two keys before
/// it grants the second request, so the key of that one is all that is left at
/// the end. If the second request does not get through, the first two are.
#[tokio::test]
async fn nothing_goes_back_before_the_try_over_stealth() {
    for (second, asked, left) in [
        (Some(End::Late(silent())), 2, vec!["key-2"]),
        (None, 1, vec!["key-1", OLD]),
    ] {
        let stand_in = StandIn::with_a_live_tunnel().await;
        let ends = [Some(End::Late(silent())), second];
        let mut change = Failing::over(&stand_in, Some(OLD), ends);
        let error = change.dials(("srv-ams", None)).await;
        assert_eq!(change.given_back_before, [0, 0]);
        assert!(stand_in.book.given_back().is_empty());
        let requests = stand_in.book.asked();
        assert_eq!(requests.len(), asked);
        if let Some(again) = requests.get(1) {
            assert_eq!(again["fallbackReason"], json!(FALLBACK_HANDSHAKE_TIMEOUT));
        }

        change.ends_with(error).await;
        assert_eq!(stand_in.book.given_back(), left);
        assert!(stand_in.book.ids().is_empty());
    }
}

/// While something dials again by itself, or a tunnel is held, no key goes
/// back.
#[test]
fn keys_go_back_only_where_nothing_goes_on() {
    let fallback_reason = None;
    let reapply = ConnectPurpose::SettingsReapply { fallback_reason };
    let owed = ConnectPurpose::OwedSettings { fallback_reason };
    for (purpose, follow_up, go_back) in [
        (ConnectPurpose::User, false, true),
        (owed, false, true),
        // The dial with the settings from before is still to come.
        (reapply, false, false),
        // This was it.
        (reapply, true, true),
    ] {
        let case = format!("{purpose:?}, follow-up: {follow_up}");
        assert_eq!(keys_go_back(purpose, follow_up, false), go_back, "{case}");
        assert!(!keys_go_back(purpose, follow_up, true), "{case}");
    }
}

/// The user connects again at once, to the same server. The requests for the
/// two keys of the connect that failed arrive only once the server has granted
/// that, and both twice. Each names its key, so the new connection stays.
#[tokio::test]
async fn a_late_request_leaves_a_newer_connection_alone() {
    let stand_in = StandIn::with_a_live_tunnel().await;
    let mut change = Failing::over(&stand_in, Some(OLD), [Some(End::Late(broken()))]);
    change.dials(("srv-ams", None)).await;

    let mut again = Device::going_to(&stand_in, "srv-ams", None);
    ask_server(&mut again, None).await.unwrap();
    assert_eq!(stand_in.book.ids(), ["key-2"]);

    let api = app_at(&stand_in).await;
    for _ in 0..2 {
        return_keys(&api, change.ctx.on_record.clone()).await;
    }
    assert_eq!(stand_in.book.given_back(), ["key-1", "key-1", OLD, OLD]);
    assert_eq!(stand_in.book.ids(), ["key-2"]);
}

/// Somebody else has signed in since the server gave the key: it is not
/// theirs to give back.
#[tokio::test]
async fn the_next_sign_in_does_not_give_the_last_ones_keys_back() {
    for next_signs_in in [false, true] {
        let server = Server::start(&[(200, "{}"), (200, "{}")]).await;
        server.is_signed_in_to("first").await;
        let keys = KeysOnRecord {
            old: Some(OLD.into()),
            new: Some("key-1".into()),
            sign_ins: server.api.sign_ins(),
        };
        if next_signs_in {
            server.is_signed_in_to("next").await;
        }
        return_keys(&server.api, keys).await;
        let sent = if next_signs_in { 0 } else { 2 };
        assert_eq!(server.sent().len(), sent, "{:?}", server.sent());
    }
}

/// An answer that never comes. The request here goes out through the tunnel of
/// the very key it gives back, so the way back is gone. It is given up after
/// ten seconds, and not tried again.
#[tokio::test]
async fn giving_a_key_back_ends_by_itself() {
    let stand_in = StandIn::with_a_live_tunnel().await;
    let api = app_at(&stand_in).await;
    let keys = KeysOnRecord {
        old: Some(OLD.into()),
        new: None,
        sign_ins: api.sign_ins(),
    };
    // A paused clock jumps ahead as soon as the test only waits, also for a
    // request that is still on its way. So it stops once this one is there.
    let arrived = async {
        while stand_in.book.given_back().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::pause();
        Instant::now()
    };
    let both = async { tokio::join!(return_keys(&api, keys), arrived) };
    let ended = timeout(Duration::from_secs(60), both).await;
    let ((), arrived) = ended.expect("still waiting for the server");
    assert!(arrived.elapsed() < Duration::from_secs(11));
    assert_eq!(stand_in.book.given_back(), [OLD], "asked again");
}
