//! Linux: which accessibility bus the app's window joins (MR-3696).
//!
//! WHY THIS EXISTS. GTK and WebKitGTK take the bus's address from
//! `AT_SPI_BUS_ADDRESS`, else from a property of the X screen, else from the
//! session bus. BirdoVPN runs as root (`sudo`), and root has no session bus
//! there: GTK starts one, and an accessibility bus with it, and that bus
//! writes its own address over the user's on the screen. It stays there until
//! the next login. A copy the user then starts reads it, may not connect to
//! root's bus, and WebKitGTK ends the app before its window opens.
//!
//! HOW. The app names the bus of the user at the screen before GTK starts: for
//! a copy started with `sudo`, the user who typed it. Root's copy then starts
//! no bus and writes nothing on the screen, and a copy of the user does not
//! read what an older version left there. Where that user has no such bus,
//! nothing is changed.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;

const ADDRESS: &str = "AT_SPI_BUS_ADDRESS";

/// Name the bus, unless the start did. For the first line of `main()`: no
/// other thread may run while the environment changes.
pub fn use_the_users_bus() {
    if std::env::var_os(ADDRESS).is_some_and(|address| !address.is_empty()) {
        return;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let sudo_uid = std::env::var("SUDO_UID").ok();
    let display = std::env::var("DISPLAY").ok();
    let bus = user_at_the_screen(euid, sudo_uid.as_deref())
        .and_then(|uid| bus_of(Path::new("/run/user"), uid, display.as_deref()));
    if let Some(address) = bus {
        std::env::set_var(ADDRESS, address);
    }
}

/// `None`: root, and not through `sudo`.
fn user_at_the_screen(euid: u32, sudo_uid: Option<&str>) -> Option<u32> {
    match euid {
        0 => sudo_uid?.parse().ok().filter(|uid| *uid != 0),
        uid => Some(uid),
    }
}

/// The names the socket can have for `display`. One display can be written with
/// the number of its screen and without, and the launcher and the app can have
/// been given either.
fn names_of_the_socket(display: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(display) = display {
        let number = display.rfind(':').map_or(0, |colon| colon + 1);
        let server = display[number..]
            .find('.')
            .map_or(display, |dot| &display[..number + dot]);
        names.extend([
            display.to_string(),
            server.to_string(),
            format!("{server}.0"),
        ]);
    }
    names.push(String::new());
    names
        .into_iter()
        .map(|display| format!("bus{}", display.replacen(':', "_", 1)))
        // The rest would have to be escaped in an address.
        .filter(|name| {
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        .collect()
}

/// The address of `uid`'s accessibility bus. Its launcher (at-spi2-core) puts
/// the socket into `at-spi` in the user's runtime folder and names it for the
/// display it was started with: `bus_0` for `:0`, `bus_0.0` for `:0.0`, `bus`
/// without one.
fn bus_of(run_user: &Path, uid: u32, display: Option<&str>) -> Option<String> {
    let folder = run_user.join(uid.to_string()).join("at-spi");
    names_of_the_socket(display)
        .into_iter()
        .map(|name| folder.join(name))
        // The user's own: root's bus, left in this folder by an older version,
        // is the one they may not connect to.
        .find(|socket| {
            std::fs::symlink_metadata(socket)
                .is_ok_and(|found| found.file_type().is_socket() && found.uid() == uid)
                // The file of a bus that was killed stays: without an address
                // a new bus is started, with a dead one the window is lost.
                && UnixStream::connect(socket).is_ok()
        })
        .map(|socket| format!("unix:path={}", socket.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn root_joins_the_bus_of_the_user_who_typed_sudo() {
        assert_eq!(user_at_the_screen(0, Some("1000")), Some(1000));
        assert_eq!(user_at_the_screen(0, None), None);
        assert_eq!(user_at_the_screen(0, Some("0")), None);
        assert_eq!(user_at_the_screen(0, Some("tester")), None);
        // A user is themselves, whatever the variable says.
        assert_eq!(user_at_the_screen(1000, Some("1001")), Some(1000));
        assert_eq!(user_at_the_screen(1000, None), Some(1000));
    }

    /// A folder for the test, and a short way to it: a socket's path has room
    /// for 107 bytes.
    fn short_folder() -> (tempfile::TempDir, std::fs::File, std::path::PathBuf) {
        use std::os::fd::AsRawFd;
        let folder = tempfile::tempdir().unwrap();
        let held = std::fs::File::open(folder.path()).unwrap();
        let short = format!("/proc/self/fd/{}", held.as_raw_fd()).into();
        (folder, held, short)
    }

    fn own_uid() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn the_users_own_bus_of_this_display_is_found() {
        let uid = own_uid();
        let (_folder, _held, run_user) = short_folder();
        let folder = run_user.join(uid.to_string()).join("at-spi");
        std::fs::create_dir_all(&folder).unwrap();
        let find = |display| bus_of(&run_user, uid, display);
        let listen = |name: &str| UnixListener::bind(folder.join(name)).unwrap();
        let address = |name: &str| Some(format!("unix:path={}", folder.join(name).display()));
        assert_eq!(find(Some(":0")), None);

        let bus_0 = listen("bus_0");
        assert_eq!(find(Some(":0")), address("bus_0"));
        // The same display, written with its screen.
        assert_eq!(find(Some(":0.0")), address("bus_0"));
        // Another display's is not taken.
        assert_eq!(find(Some(":1")), None);
        assert_eq!(find(None), None);

        // A launcher that had no display.
        let _bus = listen("bus");
        assert_eq!(find(Some(":0")), address("bus_0"));
        assert_eq!(find(Some(":1")), address("bus"));
        assert_eq!(find(None), address("bus"));
        // A launcher that was given the screen.
        let _bus_2 = listen("bus_2.0");
        assert_eq!(find(Some(":2")), address("bus_2.0"));
        assert_eq!(find(Some(":2.0")), address("bus_2.0"));
        // A display that would lead out of the folder.
        assert_eq!(find(Some("/../bus:0")), address("bus"));

        // A bus that has ended leaves its file: it is not named.
        drop(bus_0);
        assert!(folder.join("bus_0").exists());
        assert_eq!(find(Some(":0")), address("bus"));
    }

    #[test]
    fn what_is_not_the_users_own_socket_is_not_named() {
        let uid = own_uid();
        let (_folder, _held, run_user) = short_folder();
        let folder = |uid: u32| run_user.join(uid.to_string()).join("at-spi");

        // Somebody else's socket in this user's folder.
        std::fs::create_dir_all(folder(uid + 1)).unwrap();
        let _ours = UnixListener::bind(folder(uid + 1).join("bus_0")).unwrap();
        assert_eq!(bus_of(&run_user, uid + 1, Some(":0")), None);

        // A plain file, and a link to a socket.
        std::fs::create_dir_all(folder(uid)).unwrap();
        let bus_0 = folder(uid).join("bus_0");
        std::fs::write(&bus_0, "").unwrap();
        assert_eq!(bus_of(&run_user, uid, Some(":0")), None);
        std::fs::remove_file(&bus_0).unwrap();
        let elsewhere = run_user.join("elsewhere");
        let _elsewhere = UnixListener::bind(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &bus_0).unwrap();
        assert_eq!(bus_of(&run_user, uid, Some(":0")), None);
    }
}
