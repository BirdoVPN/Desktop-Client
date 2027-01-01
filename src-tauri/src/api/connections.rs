//! New connections for the app's own requests whenever a tunnel came up or
//! went away.
//!
//! An HTTP client keeps a connection open after a request and hands it to the
//! next one. A tunnel that comes up or goes away changes the network under it:
//! a request written into a connection that a teardown has just orphaned fails
//! at once (WIN3-001). So the app's clients start over there.
//! [`NetworkPath::changed`] drops them, and the next request gets a client that
//! holds no connection yet ([`PathClient::current`]).

use reqwest::Client;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// A client in use, or `None` until the next request builds one.
type Held = Mutex<Option<Client>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The network the app's requests leave by, and the clients that start over
/// with it.
pub(crate) struct NetworkPath {
    clients: Mutex<Vec<Weak<Held>>>,
}

/// The app's one path, told of every change by `vpn::manager::VpnManager`.
pub(crate) static NETWORK_PATH: NetworkPath = NetworkPath::new();

impl NetworkPath {
    pub(crate) const fn new() -> Self {
        Self {
            clients: Mutex::new(Vec::new()),
        }
    }

    /// A tunnel came up, or the one there was is gone. Idle connections are
    /// closed now. A request under way ends on the connection it has, which
    /// no other request is given and which closes behind it.
    pub(crate) fn changed(&self) {
        lock(&self.clients).retain(|held| match held.upgrade() {
            Some(held) => {
                *lock(&held) = None;
                true
            }
            None => false,
        });
    }
}

/// An HTTP client that starts over with its [`NetworkPath`]. A clone is the
/// same client: both start over together.
#[derive(Clone)]
pub(crate) struct PathClient {
    build: fn() -> reqwest::Result<Client>,
    held: Arc<Held>,
}

impl PathClient {
    pub(crate) fn on(path: &NetworkPath, build: fn() -> reqwest::Result<Client>) -> Self {
        let held = Arc::new(Held::default());
        lock(&path.clients).push(Arc::downgrade(&held));
        Self { build, held }
    }

    /// The client for one request, sent now. Ask again for the next one: a
    /// copy that is kept keeps its connections.
    pub(crate) fn current(&self) -> reqwest::Result<Client> {
        let mut held = lock(&self.held);
        if let Some(client) = held.as_ref() {
            return Ok(client.clone());
        }
        let client = (self.build)()?;
        *held = Some(client.clone());
        Ok(client)
    }

    /// Whether a request has built the client since the last change.
    #[cfg(test)]
    pub(crate) fn is_built(&self) -> bool {
        lock(&self.held).is_some()
    }
}

/// A web server that counts its connections. Local sockets only: nothing here
/// reaches beyond 127.0.0.1.
#[cfg(test)]
pub(crate) mod counting {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    /// Keeps every connection open until the client closes it, and answers
    /// `/slow` only when told to.
    #[derive(Clone)]
    pub(crate) struct Server {
        pub(crate) url: String,
        seen: Arc<Seen>,
    }

    struct Seen {
        opened: AtomicUsize,
        closed: AtomicUsize,
        /// Requests to `/slow` that arrived.
        slow: AtomicUsize,
        /// One permit answers one `/slow`.
        answer: Semaphore,
    }

    pub(crate) fn plain() -> reqwest::Result<Client> {
        Client::builder().no_proxy().build()
    }

    impl Server {
        pub(crate) async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = Self {
                url: format!("http://{}", listener.local_addr().unwrap()),
                seen: Arc::new(Seen {
                    opened: AtomicUsize::new(0),
                    closed: AtomicUsize::new(0),
                    slow: AtomicUsize::new(0),
                    answer: Semaphore::new(0),
                }),
            };
            let seen = Arc::clone(&server.seen);
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    seen.opened.fetch_add(1, Ordering::SeqCst);
                    let seen = Arc::clone(&seen);
                    tokio::spawn(async move {
                        serve(socket, &seen).await;
                        seen.closed.fetch_add(1, Ordering::SeqCst);
                    });
                }
            });
            server
        }

        /// One GET through `client`, answered, and its connection back in the
        /// client's pool: a task of the client's own puts it there.
        pub(crate) async fn get(&self, client: &PathClient, path: &str) {
            let client = client.current().expect("built");
            let url = format!("{}{path}", self.url);
            let answer = client.get(url).send().await.expect("answered");
            assert_eq!(answer.text().await.expect("read"), "ok");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        pub(crate) fn opened(&self) -> usize {
            self.seen.opened.load(Ordering::SeqCst)
        }

        pub(crate) fn closed(&self) -> usize {
            self.seen.closed.load(Ordering::SeqCst)
        }

        /// Waits until `wanted` connections are closed.
        pub(crate) async fn closes(&self, wanted: usize) {
            reaches(&self.seen.closed, wanted).await;
        }

        /// Waits until `wanted` requests to `/slow` have arrived.
        pub(crate) async fn is_asked(&self, wanted: usize) {
            reaches(&self.seen.slow, wanted).await;
        }

        pub(crate) fn answer_one(&self) {
            self.seen.answer.add_permits(1);
        }
    }

    async fn serve(mut socket: TcpStream, seen: &Seen) {
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while let Ok(read @ 1..) = socket.read(&mut chunk).await {
            request.extend_from_slice(&chunk[..read]);
            if !request.ends_with(b"\r\n\r\n") {
                continue;
            }
            if request.starts_with(b"GET /slow ") {
                seen.slow.fetch_add(1, Ordering::SeqCst);
                seen.answer.acquire().await.unwrap().forget();
            }
            request.clear();
            let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            if socket.write_all(ok).await.is_err() {
                break;
            }
        }
    }

    async fn reaches(count: &AtomicUsize, wanted: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while count.load(Ordering::SeqCst) < wanted {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} of {wanted}", count.load(Ordering::SeqCst)));
    }
}

#[cfg(test)]
mod tests {
    use super::counting::{plain, Server};
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn a_connection_is_reused_until_the_path_changes_and_never_after() {
        let path = NetworkPath::new();
        let server = Server::start().await;
        let client = PathClient::on(&path, plain);
        let copy = client.clone();

        server.get(&client, "/").await;
        server.get(&copy, "/").await;
        assert_eq!(server.opened(), 1, "one path, one connection");

        path.changed();
        server.get(&copy, "/").await;
        server.get(&client, "/").await;
        assert_eq!(server.opened(), 2, "one new connection, shared again");
        server.closes(1).await;
        assert_eq!(server.closed(), 1);

        path.changed();
        server.closes(2).await;
        server.get(&client, "/").await;
        assert_eq!(server.opened(), 3, "every change counts");
    }

    /// The app has two clients. The change reaches the one that sends nothing
    /// more as well.
    #[tokio::test]
    async fn a_client_nobody_uses_closes_its_connection_too() {
        let path = NetworkPath::new();
        let server = Server::start().await;
        let one = PathClient::on(&path, plain);
        let other = PathClient::on(&path, plain);
        server.get(&one, "/").await;
        server.get(&other, "/").await;
        assert_eq!(server.opened(), 2);
        path.changed();
        server.closes(2).await;
    }

    #[tokio::test]
    async fn a_request_under_way_ends_on_its_connection_and_no_other_gets_it() {
        let path = NetworkPath::new();
        let server = Server::start().await;
        let client = PathClient::on(&path, plain);

        let under_way = tokio::spawn({
            let (server, client) = (server.clone(), client.clone());
            async move { server.get(&client, "/slow").await }
        });
        server.is_asked(1).await;

        path.changed();
        server.get(&client, "/").await;
        assert_eq!((server.opened(), server.closed()), (2, 0));

        server.answer_one();
        under_way.await.expect("the request under way was cut");
        server.closes(1).await;
        server.get(&client, "/").await;
        assert_eq!((server.opened(), server.closed()), (2, 1));
    }

    #[test]
    fn a_client_that_cannot_be_built_is_an_error_and_is_tried_again() {
        static BROKEN: AtomicBool = AtomicBool::new(false);
        fn build() -> reqwest::Result<Client> {
            if BROKEN.load(Ordering::SeqCst) {
                return Client::builder().user_agent("\n").build();
            }
            plain()
        }
        let path = NetworkPath::new();
        let client = PathClient::on(&path, build);
        assert!(client.current().is_ok());
        BROKEN.store(true, Ordering::SeqCst);
        path.changed();
        assert!(client.current().is_err());
        BROKEN.store(false, Ordering::SeqCst);
        assert!(client.current().is_ok());
    }
}
