//! The Win32 calls the elevated client's trust-boundary code needs (MR-1721,
//! MR-1722, MR-1945) that the `windows` features this crate enables do not
//! cover: `CreateDirectoryW`, `GetFinalPathNameByHandleW` and
//! `SetFileInformationByHandle` (`Win32_Storage_FileSystem`),
//! `ConvertStringSecurityDescriptorToSecurityDescriptorW`
//! (`Win32_Security_Authorization`), `SHGetKnownFolderPath`
//! (`Win32_UI_Shell`), the list of processes
//! (`Win32_System_Diagnostics_ToolHelp`) and `CreateEnvironmentBlock`
//! (`Win32_System_Environment`).
//!
//! Declared by hand against kernel32, advapi32, shell32 and userenv, whose
//! import libraries every MSVC toolchain links, rather than turning on five
//! more `windows` features: no dependency, and no feature, changes. Everything
//! the enabled features do cover (`Win32_Security`, `Win32_Foundation`, ...) is
//! used from the `windows` crate as usual.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows::core::GUID;
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};

#[link(name = "kernel32")]
extern "system" {
    fn CreateDirectoryW(path: *const u16, security: *const SECURITY_ATTRIBUTES) -> i32;
    fn GetFinalPathNameByHandleW(file: *mut c_void, path: *mut u16, len: u32, flags: u32) -> u32;
    fn SetFileInformationByHandle(
        file: *mut c_void,
        class: i32,
        info: *const c_void,
        size: u32,
    ) -> i32;
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, len: u32) -> u32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry) -> i32;
}

#[link(name = "userenv")]
extern "system" {
    fn CreateEnvironmentBlock(block: *mut *mut c_void, token: *mut c_void, inherit: i32) -> i32;
    fn DestroyEnvironmentBlock(block: *mut c_void) -> i32;
}

/// The environment Windows gives to a program of the machine itself, with no
/// user's variables in it: `NAME=value`, each ended by a NUL. `None` if
/// Windows does not answer. `SystemDrive` and `SystemRoot` in it, and what is
/// made of them, are those of this process, right or wrong.
pub fn machine_environment() -> Option<Vec<u16>> {
    let mut block: *mut c_void = std::ptr::null_mut();
    // SAFETY: `block` is writable; no token asks for the system's variables.
    let made = unsafe { CreateEnvironmentBlock(&mut block, std::ptr::null_mut(), 0) };
    if made == 0 || block.is_null() {
        return None;
    }
    let units: *const u16 = block.cast();
    let mut len = 0;
    // SAFETY: the block ends with two NULs in a row, and nothing behind the
    // second of them is read.
    while unsafe { *units.add(len) != 0 || *units.add(len + 1) != 0 } {
        len += 1;
    }
    // SAFETY: the loop above read these units and the NUL behind them.
    let found = unsafe { std::slice::from_raw_parts(units, len + 1) }.to_vec();
    // SAFETY: `block` comes from CreateEnvironmentBlock; it is freed once.
    unsafe { DestroyEnvironmentBlock(block) };
    Some(found)
}

/// The folder Windows stands in, as Windows has it: not what `%SystemRoot%`
/// says.
pub fn windows_dir() -> Option<PathBuf> {
    folder(GetSystemWindowsDirectoryW)
}

/// The folder of Windows' own programs, found the same way.
pub fn system_dir() -> Option<PathBuf> {
    folder(GetSystemDirectoryW)
}

fn folder(ask: unsafe fn(Option<&mut [u16]>) -> u32) -> Option<PathBuf> {
    let mut path = [0u16; 261];
    // SAFETY: the buffer goes in with its length.
    let len = unsafe { ask(Some(&mut path)) } as usize;
    // 0 is a failure, more than fits is the length it would need.
    (len > 0 && len < path.len()).then(|| OsString::from_wide(&path[..len]).into())
}

/// Expand `%VAR%` references in `s` (e.g. a REG_EXPAND_SZ `ProfileImagePath`),
/// which `winreg` returns unexpanded. Returns `s` unchanged if the expansion
/// fails or does not fit a generous buffer.
pub fn expand_env(s: &str) -> OsString {
    let src = wide(OsStr::new(s));
    // Length probe (chars incl. NUL).
    // SAFETY: `src` is NUL-terminated; a null/zero dst is the documented probe.
    let needed = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed as usize > 1 << 15 {
        return OsString::from(s);
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `src` is NUL-terminated; `buf` holds `needed` units.
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), needed) };
    if n == 0 || n > needed {
        return OsString::from(s);
    }
    // `n` includes the terminator.
    OsString::from_wide(&buf[..n as usize - 1])
}

/// The fields of `BY_HANDLE_FILE_INFORMATION` this crate reads, in layout
/// order; the tail it does not (`nFileIndex*`) is padded so the struct is the
/// size the API writes.
#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    attributes: u32,
    creation: [u32; 2],
    last_access: [u32; 2],
    last_write: [u32; 2],
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

/// How many hard links name the file `file` is open on. 1 for an ordinary
/// file; more means another name shares the data, so a write through this
/// handle would reach it (MR-1945 L3).
pub fn hard_link_count(file: &File) -> io::Result<u32> {
    let mut info = ByHandleFileInformation::default();
    // SAFETY: `file` is open for as long as the borrow lives; `info` is a
    // writable BY_HANDLE_FILE_INFORMATION.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.number_of_links)
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetKnownFolderPath(
        id: *const GUID,
        flags: u32,
        token: *mut c_void,
        path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    // Unlike the Win32 `SetFileInformationByHandle(FileRenameInfo)` wrapper,
    // which does not honour `RootDirectory`, the native call renames relative
    // to the directory handle, so the destination path is never re-walked.
    fn NtSetInformationFile(
        file: *mut c_void,
        io_status: *mut IoStatusBlock,
        info: *const c_void,
        length: u32,
        class: i32,
    ) -> i32;
    // The Win32 error an NTSTATUS stands for (ERROR_MR_MID_NOT_FOUND when
    // there is none), so a failed native call reads like any other I/O error.
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

/// `FILE_RENAME_INFORMATION` (ntifs.h), declared only so the compiler checks
/// the byte offsets [`rename_by_handle`] writes (MR-1945 R6):
/// `{ union { BOOLEAN ReplaceIfExists; ULONG Flags; }; HANDLE RootDirectory;
/// ULONG FileNameLength; WCHAR FileName[1]; }`.
#[repr(C)]
#[allow(dead_code)] // never built: a layout to check offsets against
struct FileRenameInformation {
    flags: u32,
    root_directory: *mut c_void,
    file_name_length: u32,
    file_name: [u16; 1],
}

// The offsets `rename_by_handle` writes are the 64-bit layout (the HANDLE is
// 8-aligned, so 4 bytes of padding follow the flags). Any other layout fails
// the build here rather than handing the kernel a misread buffer.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("rename_by_handle writes the 64-bit FILE_RENAME_INFORMATION layout");
const RENAME_ROOT_AT: usize = 8;
const RENAME_LENGTH_AT: usize = 16;
const RENAME_NAME_AT: usize = 20;
const _: () = {
    assert!(std::mem::offset_of!(FileRenameInformation, root_directory) == RENAME_ROOT_AT);
    assert!(std::mem::offset_of!(FileRenameInformation, file_name_length) == RENAME_LENGTH_AT);
    assert!(std::mem::offset_of!(FileRenameInformation, file_name) == RENAME_NAME_AT);
    assert!(std::mem::size_of::<*mut c_void>() == 8);
};

/// ERROR_MR_MID_NOT_FOUND: what `RtlNtStatusToDosError` answers for an
/// NTSTATUS with no Win32 equivalent.
const ERROR_MR_MID_NOT_FOUND: u32 = 317;

/// The `io::Error` a failed native call's NTSTATUS stands for: the Win32 error
/// it maps to, so `kind()` is `NotFound`, `PermissionDenied`, `AlreadyExists`
/// and so on like every other I/O error here (MR-1945 R6). A status with no
/// Win32 equivalent keeps its NTSTATUS in the message.
pub fn nt_status_error(status: i32) -> io::Error {
    // SAFETY: a pure table lookup; no pointers, no preconditions.
    let code = unsafe { RtlNtStatusToDosError(status) };
    if code == 0 || code == ERROR_MR_MID_NOT_FOUND {
        return io::Error::other(format!("NTSTATUS {status:#010x}"));
    }
    io::Error::from_raw_os_error(code as i32)
}

// winnt.h / winbase.h values, for `std::os::windows::fs::OpenOptionsExt`.
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// `ERROR_ALREADY_EXISTS`, what `CreateDirectoryW` answers for a name in use.
pub const ERROR_ALREADY_EXISTS: i32 = 183;

/// `path` as the NUL-terminated UTF-16 the W functions take.
pub fn wide(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain(std::iter::once(0)).collect()
}

/// A security descriptor built from SDDL, freed with `LocalFree`.
pub struct SecurityDescriptor(*mut c_void);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; on success
        // the API allocates the descriptor with LocalAlloc and hands ownership
        // to us (freed in Drop). Revision 1 is SDDL_REVISION_1.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // with LocalAlloc, freed exactly once.
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(Some(
                windows::Win32::Foundation::HLOCAL(self.0),
            ));
        }
    }
}

/// Create the directory `path` with `descriptor` as its security, in the one
/// call: there is no moment at which it exists with an inherited ACL.
pub fn create_directory(path: &Path, descriptor: &SecurityDescriptor) -> io::Result<()> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: false.into(),
    };
    let path = wide(path.as_os_str());
    // SAFETY: `path` is NUL-terminated; `attributes` and the descriptor it
    // points at outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The path the OS resolved `file`'s handle to (`\\?\C:\...`): where the
/// object really is, after every junction, symlink and redirection on the way.
pub fn final_path(file: &File) -> io::Result<PathBuf> {
    let handle = file.as_raw_handle();
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is open for as long as `file` lives; `buf` is
        // writable for `buf.len()` units. Flags 0: FILE_NAME_NORMALIZED and
        // VOLUME_NAME_DOS.
        let n = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) }
            as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        // Too small: `n` is the size needed, terminator included.
        buf.resize(n + 1, 0);
    }
}

/// Whether two final paths name the same file: equal up to ASCII case, which
/// NTFS folds too. Anything outside ASCII must match exactly, so a mismatch
/// can only ever cause a refusal, never a false match.
pub fn same_path(a: &Path, b: &Path) -> bool {
    let fold = |u: u16| match u {
        0x41..=0x5A => u + 0x20,
        _ => u,
    };
    a.as_os_str()
        .encode_wide()
        .map(fold)
        .eq(b.as_os_str().encode_wide().map(fold))
}

/// Delete the file `file` is open on — that object, whatever its path names
/// by now. `file` must be open with DELETE access.
///
/// POSIX semantics (FileDispositionInfoEx, Windows 10 1607+ on NTFS) take the
/// name away at once; where they are not available (FAT, some network shares)
/// the classic disposition deletes it when the last handle closes. The same
/// pair `std::fs::remove_dir_all` uses.
pub fn delete_on_handle(file: &File) -> io::Result<()> {
    const FILE_DISPOSITION_INFO: i32 = 4;
    const FILE_DISPOSITION_INFO_EX: i32 = 21;
    const FLAG_DELETE: u32 = 0x1;
    const FLAG_POSIX_SEMANTICS: u32 = 0x2;
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    let handle = file.as_raw_handle();
    let flags: u32 = FLAG_DELETE | FLAG_POSIX_SEMANTICS;
    // SAFETY: `handle` is open (owned by `file`); the buffer is a
    // FILE_DISPOSITION_INFO_EX (one ULONG) that outlives the call.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FILE_DISPOSITION_INFO_EX,
            (&flags as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) => {
            let delete: u8 = 1;
            // SAFETY: as above; the buffer is a FILE_DISPOSITION_INFO (one
            // BOOLEAN).
            let ok = unsafe {
                SetFileInformationByHandle(
                    handle,
                    FILE_DISPOSITION_INFO,
                    (&delete as *const u8).cast(),
                    1,
                )
            };
            if ok != 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        _ => Err(err),
    }
}

/// Rename the open file `file` to `new_name` **relative to the directory handle
/// `dir`** (`FileRenameInfo` with `RootDirectory`), replacing an existing
/// target (MR-1945 MEDIUM 1).
///
/// The kernel resolves `new_name` against the directory object `dir` names, not
/// by re-walking a path, so a junction swapped onto the path between a check and
/// this call cannot redirect the rename. `file` must be open with `DELETE`
/// access and `new_name` must be a single relative component (NUL-terminated
/// UTF-16, no separators).
pub fn rename_by_handle(file: &File, dir: &File, new_name: &[u16]) -> io::Result<()> {
    // FileRenameInformation (NtSetInformationFile class 10): the native call
    // honours RootDirectory, so the target is resolved against `dir` itself,
    // never by re-walking a path a junction could redirect.
    const FILE_RENAME_INFORMATION: i32 = 10;
    // The trailing WCHAR[] is NOT NUL-terminated for this API; its length is
    // given in bytes. Strip a trailing NUL if present.
    let name: &[u16] = match new_name.split_last() {
        Some((0, head)) => head,
        _ => new_name,
    };
    // FILE_RENAME_INFORMATION on x64 (offsets checked at compile time against
    // `FileRenameInformation`, above):
    //   [0..4]   ReplaceIfExists (union, as a DWORD)
    //   [4..8]   padding (HANDLE is 8-aligned)
    //   [8..16]  RootDirectory (HANDLE)
    //   [16..20] FileNameLength (bytes)
    //   [20..]   FileName (WCHARs, no terminator)
    const HEADER: usize = RENAME_NAME_AT;
    let name_bytes = name.len() * 2;
    // Allocate as u64 so the struct is 8-byte aligned for the HANDLE field.
    let mut buf = vec![0u64; (HEADER + name_bytes).div_ceil(8).max(1)];
    let bytes: &mut [u8] = bytemuck_cast(&mut buf);
    bytes[0..4].copy_from_slice(&1u32.to_le_bytes()); // ReplaceIfExists = TRUE
    let root = dir.as_raw_handle() as usize as u64;
    bytes[RENAME_ROOT_AT..RENAME_ROOT_AT + 8].copy_from_slice(&root.to_le_bytes());
    bytes[RENAME_LENGTH_AT..RENAME_LENGTH_AT + 4]
        .copy_from_slice(&(name_bytes as u32).to_le_bytes());
    for (i, unit) in name.iter().enumerate() {
        let at = HEADER + i * 2;
        bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let mut io_status = IoStatusBlock::default();
    // SAFETY: `file` and `dir` are open for the borrow; `bytes` is a
    // FILE_RENAME_INFORMATION of `HEADER + name_bytes` bytes that outlives the
    // call; `io_status` is a writable IO_STATUS_BLOCK.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut io_status,
            bytes.as_ptr().cast(),
            (HEADER + name_bytes) as u32,
            FILE_RENAME_INFORMATION,
        )
    };
    // NT_SUCCESS is `status >= 0`; informational and warning statuses are not
    // what a rename answers, but any negative one is a failure.
    if status < 0 {
        return Err(nt_status_error(status));
    }
    Ok(())
}

/// A plain reinterpretation of a `u64` slice as bytes (no external crate).
fn bytemuck_cast(buf: &mut [u64]) -> &mut [u8] {
    // SAFETY: every bit pattern is a valid u8; the length is 8x the u64 count
    // and the alignment of u64 exceeds u8.
    unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), buf.len() * 8) }
}

/// `%ProgramData%` (normally `C:\ProgramData`), from the known-folder API: a
/// machine-wide location set in HKLM, which a user cannot redirect the way
/// they can their own folders or the `PROGRAMDATA` environment variable.
pub fn program_data() -> io::Result<PathBuf> {
    // FOLDERID_ProgramData, {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}.
    const FOLDERID_PROGRAM_DATA: GUID = GUID::from_u128(0x62ab5d82_fdc1_4dc3_a9dd_070d1d495d97);
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: the GUID outlives the call; on return `raw` is a CoTaskMem
    // string (also on failure, when it may be null), freed below exactly once.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_PROGRAM_DATA, 0, std::ptr::null_mut(), &mut raw) };
    let path = if hr >= 0 && !raw.is_null() {
        // SAFETY: on success `raw` is a NUL-terminated wide string.
        let len = (0..).take_while(|&i| unsafe { *raw.add(i) } != 0).count();
        // SAFETY: `len` units were just read up to the terminator.
        let units = unsafe { std::slice::from_raw_parts(raw, len) };
        Ok(PathBuf::from(OsString::from_wide(units)))
    } else {
        Err(io::Error::other(format!(
            "SHGetKnownFolderPath(ProgramData) failed: {hr:#x}"
        )))
    };
    // SAFETY: `raw` came from SHGetKnownFolderPath (null is allowed).
    unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(raw as *const c_void)) };
    path
}

/// When the process `pid` started, in 100 ns since 1601. Windows gives an id
/// to another process once its own is over, but no start time changes: the two
/// together name one process. `None` when no process runs under this id, or the
/// one that does ends `within` that time; an error when Windows does not let
/// this process look at it.
pub fn process_started(pid: u32, within: Duration) -> io::Result<Option<u64>> {
    use windows::Win32::Foundation::{ERROR_INVALID_PARAMETER, FILETIME, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };

    let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: takes no pointers.
    let process = match unsafe { OpenProcess(rights, false, pid) } {
        Ok(process) => process,
        // What it answers for an id no process has.
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // SAFETY: opened above; closed here, once, on every path.
    let _open = unsafe { OwnedHandle::from_raw_handle(process.0) };
    // A process that ended can still be opened while anybody holds a handle to
    // it. SAFETY: `process` is open.
    if unsafe { WaitForSingleObject(process, within.as_millis() as u32) } == WAIT_OBJECT_0 {
        return Ok(None);
    }
    let [mut started, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: `process` is open for the query, and the four times are writable.
    unsafe { GetProcessTimes(process, &mut started, &mut ended, &mut kernel, &mut user) }?;
    Ok(Some(
        (u64::from(started.dwHighDateTime) << 32) | u64::from(started.dwLowDateTime),
    ))
}

/// What `Process32FirstW` and `Process32NextW` fill in (tlhelp32.h).
#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    default_heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    base_priority: i32,
    flags: u32,
    exe_file: [u16; 260],
}

/// The ids of the running processes whose program file is called `exe` (ASCII
/// case aside), in every Windows session. The list has the processes of every
/// user, also those that may not be opened. Empty when Windows gives no list.
pub fn processes_named(exe: &str) -> Vec<u32> {
    use windows::Win32::Foundation::HANDLE;
    const TH32CS_SNAPPROCESS: u32 = 0x2;

    let mut found = Vec::new();
    // SAFETY: takes no pointers.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if HANDLE(snapshot).is_invalid() {
        return found;
    }
    // SAFETY: opened above; closed here, once, on every path.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: a struct of integers, and zero is a value of each.
    let mut entry: ProcessEntry = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry>() as u32;
    // SAFETY: the snapshot is open; `entry` is writable and says its size.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while more != 0 {
        let name = entry.exe_file.split(|&unit| unit == 0).next();
        let named = OsString::from_wide(name.unwrap_or_default()).eq_ignore_ascii_case(exe);
        // The list is a moment old: what is on it can be over by now.
        if named && !matches!(process_started(entry.pid, Duration::ZERO), Ok(None)) {
            found.push(entry.pid);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_compare_equal_up_to_ascii_case_only() {
        assert!(same_path(
            Path::new(r"\\?\C:\Users\A\AppData\Roaming\BirdoVPN\logs\birdo.log.1"),
            Path::new(r"\\?\c:\users\a\appdata\roaming\birdovpn\LOGS\BIRDO.LOG.1"),
        ));
        assert!(!same_path(
            Path::new(r"\\?\C:\x\birdo.log"),
            Path::new(r"\\?\C:\x\birdo.log.1"),
        ));
        // KELVIN SIGN lowercases to 'k' under Unicode rules; NTFS keeps them
        // apart, and so must this.
        assert!(!same_path(Path::new("k"), Path::new("\u{212A}")));
    }

    #[test]
    fn program_data_is_a_machine_folder() {
        let dir = program_data().expect("ProgramData");
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(dir.is_dir(), "{}", dir.display());
    }

    #[test]
    fn a_handle_resolves_to_where_the_file_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.txt");
        std::fs::write(&path, "x").unwrap();
        let file = File::open(&path).unwrap();
        let resolved = final_path(&file).unwrap();
        let expected = final_path(&File::open(&path).unwrap()).unwrap();
        assert!(same_path(&resolved, &expected));
        assert!(resolved.ends_with("x.txt"), "{}", resolved.display());
    }

    /// R6: an NTSTATUS becomes the Win32 error it stands for, so callers
    /// match on `kind()` as for any other I/O error.
    #[test]
    fn an_nt_status_maps_to_its_win32_error_kind() {
        const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
        const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
        const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
        const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
        let denied = nt_status_error(STATUS_ACCESS_DENIED as i32);
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(denied.raw_os_error(), Some(5));
        assert_eq!(
            nt_status_error(STATUS_OBJECT_NAME_NOT_FOUND as i32).kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            nt_status_error(STATUS_OBJECT_NAME_COLLISION as i32).kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            nt_status_error(STATUS_SHARING_VIOLATION as i32).raw_os_error(),
            Some(32)
        );
        // A status with no Win32 equivalent keeps the NTSTATUS in the text.
        let unmapped = nt_status_error(0xC0FF_EE00_u32 as i32);
        assert!(unmapped.to_string().contains("0xc0ffee00"), "{unmapped}");
    }

    /// R6, through the real call: renaming onto an existing DIRECTORY is
    /// refused by the kernel, and the error says so as PermissionDenied (it
    /// used to be `ErrorKind::Other` with a hex status).
    #[test]
    fn a_failed_rename_reports_a_real_error_kind() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.tmp"), "x").unwrap();
        std::fs::create_dir(dir.path().join("taken")).unwrap();
        let source = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .open(dir.path().join("a.tmp"))
            .unwrap();
        let parent = std::fs::OpenOptions::new()
            .access_mode(0x1 | FILE_READ_ATTRIBUTES) // FILE_LIST_DIRECTORY
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir.path())
            .unwrap();
        let err = rename_by_handle(&source, &parent, &wide(OsStr::new("taken"))).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(dir.path().join("a.tmp").exists());
        // And a good rename still lands.
        rename_by_handle(&source, &parent, &wide(OsStr::new("b.txt"))).unwrap();
        assert!(dir.path().join("b.txt").exists());
    }

    #[test]
    fn delete_on_handle_deletes_the_open_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone.txt");
        std::fs::write(&path, "x").unwrap();
        let file = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .open(&path)
            .unwrap();
        delete_on_handle(&file).unwrap();
        drop(file);
        assert!(!path.exists());
    }

    /// A real process that runs for about `seconds`.
    fn ping_for(seconds: u32) -> std::process::Child {
        crate::utils::hidden_cmd("ping")
            .args(["-n", &(seconds + 1).to_string(), "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("ping runs")
    }

    /// A process keeps its start time while it runs, and is gone once it ended,
    /// also while somebody still holds a handle to it (here the `Child`).
    #[test]
    fn a_process_is_seen_until_it_ends() {
        let now = Duration::ZERO;
        // Another tick of the clock than this process started in.
        std::thread::sleep(Duration::from_millis(50));
        let mut child = ping_for(30);
        let id = child.id();
        let looks = [
            process_started(id, now),
            process_started(id, Duration::from_millis(100)),
        ];
        let listed = processes_named("ping.exe").contains(&id);
        child.kill().unwrap();
        child.wait().unwrap();

        let [started, again] = looks.map(|look| look.unwrap().expect("it runs"));
        assert_eq!(started, again);
        assert!(listed, "it runs");
        let this = process_started(std::process::id(), now).unwrap();
        assert_ne!(this.expect("this one runs"), started);

        assert_eq!(process_started(id, now).unwrap(), None, "it ended");
        assert!(!processes_named("ping.exe").contains(&id), "it ended");
        drop(child);
        assert_ne!(process_started(id, now).ok().flatten(), Some(started));
    }

    /// The uninstaller stops the app and asks about it right after, when it may
    /// still be ending.
    #[test]
    fn a_process_that_is_about_to_end_is_waited_for() {
        let mut child = ping_for(1);
        let look = process_started(child.id(), Duration::from_secs(30));
        child.wait().unwrap();
        assert_eq!(look.unwrap(), None);
    }

    #[test]
    fn a_process_is_found_by_the_name_of_its_program() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        for name in [name.to_string(), name.to_ascii_uppercase()] {
            assert!(
                processes_named(&name).contains(&std::process::id()),
                "{name}"
            );
        }
        assert!(processes_named("no program is called this.exe").is_empty());
    }
}
