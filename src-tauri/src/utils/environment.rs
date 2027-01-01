//! What the app takes over from the environment it was started with, and what
//! it hands on to the Stealth helper.
//!
//! What the app loads (WebView2 for its window) and the programs it starts
//! read settings of their own from the environment. BirdoVPN needs only a few
//! of them and is tested with no others, so on Windows the first thing
//! `main()` does is to drop every variable that is not listed below
//! ([`keep_only_known`]). Those that describe the machine (`Path`,
//! `SystemRoot`, `ProgramFiles`, ...) get the values Windows gives to every
//! program on it.
//!
//! The Stealth helper has its whole configuration on stdin and gets no
//! environment, on any system ([`without_environment`]).

#[cfg(any(windows, test))]
use std::ffi::{OsStr, OsString};
#[cfg(windows)]
use std::path::PathBuf;
use std::process::Command;

/// Variables that describe the machine. Their values come from Windows.
#[cfg(any(windows, test))]
const OF_THE_MACHINE: [&str; 23] = [
    "ALLUSERSPROFILE",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMSPEC",
    "DRIVERDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PSMODULEPATH",
    "PUBLIC",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "WINDIR",
];

/// Variables of the user's session, and behind them the ones the app reads
/// itself: the proxies of its network client and the two for its log.
#[cfg(any(windows, test))]
const OF_THE_SESSION: [&str; 20] = [
    "APPDATA",
    "COMPUTERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "SESSIONNAME",
    "TEMP",
    "TMP",
    "USERDNSDOMAIN",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME",
    "USERPROFILE",
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "RUST_BACKTRACE",
    "RUST_LOG",
];

#[cfg(any(windows, test))]
type Variable = (OsString, OsString);

/// Names are the same without regard to case, as Windows has it.
#[cfg(any(windows, test))]
fn key(name: &OsStr) -> String {
    name.to_string_lossy().to_ascii_uppercase()
}

/// What has to change so that `now` holds only the variables listed above,
/// those of the machine with the values in `machine`: each name with its new
/// value, `None` to drop it. The drops come first.
///
/// `machine` is `None` when Windows did not say. Its variables stay as they
/// are then; without them hardly a program starts.
#[cfg(any(windows, test))]
fn changes(now: &[Variable], machine: Option<&[Variable]>) -> Vec<(OsString, Option<OsString>)> {
    let of_the_machine = |name: &OsStr| OF_THE_MACHINE.contains(&key(name).as_str());
    let among = |(name, value): &Variable, list: &[Variable]| {
        list.iter().any(|(n, v)| key(n) == key(name) && v == value)
    };
    let mut changes = Vec::new();
    for variable in now {
        let name = &variable.0;
        let stays = OF_THE_SESSION.contains(&key(name).as_str())
            // `=C:` and the like: Windows' note of the current folder of a drive.
            || key(name).starts_with('=')
            || of_the_machine(name) && machine.is_none_or(|machine| among(variable, machine));
        if !stays {
            changes.push((name.clone(), None));
        }
    }
    for variable in machine.unwrap_or_default() {
        if of_the_machine(&variable.0) && !among(variable, now) {
            changes.push((variable.0.clone(), Some(variable.1.clone())));
        }
    }
    changes
}

/// The variables in a block of them: `NAME=value`, each ended by a NUL, the
/// block by one more. The first unit belongs to the name whatever it is.
#[cfg(any(windows, test))]
fn variables_in(block: &[u16]) -> Vec<(Vec<u16>, Vec<u16>)> {
    block
        .split(|unit| *unit == 0)
        .take_while(|text| !text.is_empty())
        .filter_map(|text| {
            let sign = 1 + text[1..].iter().position(|unit| *unit == u16::from(b'='))?;
            Some((text[..sign].to_vec(), text[sign + 1..].to_vec()))
        })
        .collect()
}

/// The variables Windows gives to every program on this machine, no user's
/// own among them. `None` if it does not answer.
///
/// Sets this process's own `SystemDrive` and `SystemRoot` first: Windows takes
/// the two from there and writes them into others (`Path`, `ComSpec`,
/// `ProgramData`, ...).
#[cfg(windows)]
fn machines_variables() -> Option<Vec<Variable>> {
    use std::os::windows::ffi::OsStringExt;

    let windows = super::win_api::windows_dir()?;
    let drive = windows.components().next()?.as_os_str().to_os_string();
    std::env::set_var("SystemDrive", &drive);
    std::env::set_var("SystemRoot", &windows);

    let block = super::win_api::machine_environment()?;
    let mut variables: Vec<Variable> = variables_in(&block)
        .iter()
        .map(|(name, value)| (OsString::from_wide(name), OsString::from_wide(value)))
        .filter(|(name, _)| !["SYSTEMDRIVE", "SYSTEMROOT", "WINDIR"].contains(&key(name).as_str()))
        .collect();
    if !variables.iter().any(|(name, _)| key(name) == "PATH") {
        return None;
    }
    variables.push(("SystemDrive".into(), drive));
    variables.push(("SystemRoot".into(), windows.clone().into()));
    variables.push(("windir".into(), windows.into()));
    Some(variables)
}

/// The `Path` the app was started with.
#[cfg(windows)]
static FIRST_PATH: std::sync::OnceLock<OsString> = std::sync::OnceLock::new();

/// Keep only the variables listed above. For the first line of `main()`: what
/// was loaded or started before it had read the environment already.
#[cfg(windows)]
pub fn keep_only_known() {
    let now: Vec<Variable> = std::env::vars_os().collect();
    if let Some((_, path)) = now.iter().find(|(name, _)| key(name) == "PATH") {
        let _ = FIRST_PATH.set(path.clone());
    }
    for (name, value) in changes(&now, machines_variables().as_deref()) {
        match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }
}

/// The `Path` the app was started with, with the folders the user added. Only
/// for looking a program up by its name on the user's behalf, never for
/// starting one.
#[cfg(windows)]
pub fn first_path() -> Option<&'static OsStr> {
    FIRST_PATH.get().map(OsString::as_os_str)
}

/// The program `below` the folder of Windows' own programs, by its full path.
#[cfg(windows)]
pub fn windows_program(below: &str) -> PathBuf {
    super::win_api::system_dir()
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"))
        .join(below)
}

/// PowerShell, as every Windows has it.
#[cfg(windows)]
pub fn powershell() -> PathBuf {
    windows_program(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// Let `cmd` start with no environment. On Windows with `SystemRoot` alone:
/// its network functions are found through it.
pub fn without_environment(cmd: &mut Command) {
    cmd.env_clear();
    #[cfg(windows)]
    if let Some(windows) = super::win_api::windows_dir() {
        cmd.env("SystemRoot", windows);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variables(list: &[(&str, &str)]) -> Vec<Variable> {
        list.iter().map(|(n, v)| (n.into(), v.into())).collect()
    }

    /// `now` with its changes made, sorted, each as `NAME=value`.
    fn after(now: &[(&str, &str)], machine: Option<&[(&str, &str)]>) -> Vec<String> {
        let machine = machine.map(variables);
        let mut left = variables(now);
        for (name, value) in changes(&variables(now), machine.as_deref()) {
            left.retain(|(n, _)| key(n) != key(&name));
            left.extend(value.map(|value| (name, value)));
        }
        let mut left: Vec<String> = left
            .iter()
            .map(|(n, v)| format!("{}={}", n.to_string_lossy(), v.to_string_lossy()))
            .collect();
        left.sort();
        left
    }

    /// A variable that is not listed goes, whoever set it; a listed one stays,
    /// however it is written.
    #[test]
    fn only_listed_variables_are_taken_over() {
        let now = [
            ("Path", r"C:\Windows\system32"),
            ("ANOTHER_PROGRAMS_SETTING", "1"),
            ("PATH_OF_ANOTHER_PROGRAM", r"C:\another"),
            ("UserProfile", r"C:\Users\ada"),
            ("https_proxy", "http://127.0.0.1:3128"),
            ("RUST_LOG", "debug"),
            ("=C:", r"C:\Users\ada"),
        ];
        let stays = [
            r"=C:=C:\Users\ada",
            r"Path=C:\Windows\system32",
            "RUST_LOG=debug",
            r"UserProfile=C:\Users\ada",
            "https_proxy=http://127.0.0.1:3128",
        ];
        let machine = [("PATH", r"C:\Windows\system32")];
        assert_eq!(after(&now, Some(&machine)), stays);
        // Windows did not say: its variables stay, the others go all the same.
        assert_eq!(after(&now, None), stays);
    }

    /// The machine's variables have Windows' own values, and only they come
    /// from it: the session's stay the user's.
    #[test]
    fn the_machines_variables_have_the_values_of_windows() {
        let now = [
            ("Path", r"C:\Windows\system32;C:\Users\ada\bin"),
            ("SystemRoot", r"C:\elsewhere"),
            ("DriverData", r"C:\elsewhere"),
            ("TEMP", r"C:\Users\ada\Temp"),
        ];
        let machine = [
            ("Path", r"C:\Windows\system32"),
            ("SystemRoot", r"C:\Windows"),
            ("ProgramFiles", r"C:\Program Files"),
            ("TEMP", r"C:\Windows\TEMP"),
            ("USERNAME", "SYSTEM"),
            ("SETTING_OF_A_SERVICE", "1"),
        ];
        assert_eq!(
            after(&now, Some(&machine)),
            [
                r"Path=C:\Windows\system32",
                r"ProgramFiles=C:\Program Files",
                r"SystemRoot=C:\Windows",
                r"TEMP=C:\Users\ada\Temp",
            ]
        );
        // Nothing is left to do once it is so.
        let right = [("Path", r"C:\Windows\system32"), ("TEMP", "x")];
        assert!(changes(&variables(&right), Some(&variables(&right[..1]))).is_empty());
    }

    /// Written in capitals, as [`key`] gives them, and none in both lists.
    #[test]
    fn the_lists_can_be_compared_with() {
        for name in OF_THE_MACHINE.iter().chain(&OF_THE_SESSION) {
            assert_eq!(key(OsStr::new(name)), *name);
        }
        assert!(!OF_THE_MACHINE.iter().any(|n| OF_THE_SESSION.contains(n)));
    }

    #[test]
    fn a_block_of_variables_is_read_to_its_end_and_no_further() {
        let block: Vec<u16> = "=C:=C:\\x\0A=1\0EMPTY=\0NO SIGN\0B=x=y\0\0REST=1\0"
            .encode_utf16()
            .collect();
        let read: Vec<String> = variables_in(&block)
            .iter()
            .map(|(n, v)| {
                format!(
                    "{} is {}",
                    String::from_utf16_lossy(n),
                    String::from_utf16_lossy(v)
                )
            })
            .collect();
        assert_eq!(read, [r"=C: is C:\x", "A is 1", "EMPTY is ", "B is x=y"]);
        assert!(variables_in(&[]).is_empty());
        assert!(variables_in(&[0, 0]).is_empty());
    }

    /// Nothing may be loaded or started before it. `main.rs` is read here
    /// because no test runs its `main()`.
    #[test]
    fn it_is_the_first_thing_the_app_does() {
        let main = include_str!("../main.rs").replace('\r', "");
        let main = &main[main.find("\nfn main() {\n").expect("main()") + 1..];
        let first: Vec<&str> = main
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .take(5)
            .collect();
        assert_eq!(
            first,
            [
                "#[cfg(windows)]",
                "crate::utils::environment::keep_only_known();",
                "#[cfg(target_os = \"linux\")]",
                "crate::utils::accessibility_bus::use_the_users_bus();",
                "setup_panic_hook();"
            ]
        );
    }

    /// PowerShell stands in no folder that every search looks at first, so it
    /// is started by its full path.
    #[test]
    fn powershell_is_started_by_its_full_path() {
        let source = include_str!("../commands/biometric.rs");
        let full = "Command::new(crate::utils::environment::powershell())";
        assert_eq!(source.matches(full).count(), 2);
        assert_eq!(source.to_lowercase().matches("\"powershell").count(), 0);
    }

    /// The app's start as far as the environment goes, in a process of its own.
    #[cfg(windows)]
    #[test]
    #[ignore = "a child process of the test below"]
    fn the_start_with_variables_of_others() {
        keep_only_known();
        // The names, and the values of the machine's only: a red run prints them.
        for (name, value) in std::env::vars_os() {
            let name = key(&name);
            let value = OF_THE_MACHINE.contains(&name.as_str()).then_some(value);
            println!("now {name}={}", value.unwrap_or_default().to_string_lossy());
        }
        println!("first path {}", first_path().unwrap().to_string_lossy());
    }

    #[cfg(windows)]
    #[test]
    fn a_start_takes_over_only_what_is_listed() {
        let windows = super::super::win_api::windows_dir().unwrap();
        let path = std::env::var("Path").unwrap() + r";C:\elsewhere";
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("utils::environment::tests::the_start_with_variables_of_others")
            .env("BIRDO_TEST_ANOTHER_SETTING", "1")
            .env("ProgramFiles", r"C:\elsewhere")
            .env("SystemDrive", r"C:\elsewhere")
            .env("SystemRoot", r"C:\elsewhere")
            .env("windir", r"C:\elsewhere")
            .env("Path", &path)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).replace('\r', "");
        assert!(out.status.success(), "{said}");
        let now: Vec<&str> = said
            .lines()
            .filter_map(|l| l.split("now ").nth(1))
            .collect();
        assert!(
            !now.iter().any(|v| v.contains("BIRDO_TEST_ANOTHER_SETTING")),
            "{now:?}"
        );
        assert!(!now.iter().any(|v| v.contains(r"C:\elsewhere")), "{now:?}");
        for name in ["SYSTEMROOT", "WINDIR"] {
            let want = format!("{name}={}", windows.display());
            assert!(now.contains(&want.as_str()), "{want}: {now:?}");
        }
        for name in [
            "PATH=",
            "PROGRAMDATA=",
            "PROGRAMFILES=",
            "COMSPEC=",
            "USERPROFILE=",
        ] {
            assert!(now.iter().any(|v| v.starts_with(name)), "{name} {now:?}");
        }
        assert!(said.contains(&format!("first path {path}")), "{said}");
    }

    #[cfg(windows)]
    #[test]
    fn the_programs_of_windows_are_where_they_are_looked_for() {
        assert!(powershell().is_file(), "{:?}", powershell());
        assert!(windows_program("where.exe").is_file());
    }
}
