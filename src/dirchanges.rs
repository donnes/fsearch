//! Changes on Windows, in the shape fsevents.rs gives the engine: batches of
//! folder events with ids, from ReadDirectoryChangesW.
//!
//! - One watch covers a folder and everything under it, so each process
//!   watches the roots (the user's home) and the data dir for itself; there
//!   is no journal for followers to read, as on Linux.
//! - Ids are wall-clock nanoseconds, as on Linux, and Windows keeps no
//!   history either: a stream asked to start in the past sends a
//!   must-scan-subdirs event on "/" instead, which the engine answers by
//!   relisting what changed. A change buffer that overflowed is a kernel
//!   drop, answered the same way.
//! - Folders outside the roots are never heard: the relist at launch is
//!   how their changes are found.

use std::collections::HashSet;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};

pub const MUST_SCAN_SUBDIRS: u32 = 0x1;
pub const USER_DROPPED: u32 = 0x2;
pub const KERNEL_DROPPED: u32 = 0x4;
pub const HISTORY_DONE: u32 = 0x10;

pub struct Event {
    pub path: Vec<u8>,
    pub flags: u32,
    pub id: u64,
    /// Which `watch` delivered it (its `stream` number).
    pub stream: u32,
}

/// The folders watched with everything under them: the user's home, set
/// by `Engine::start`.
pub static ROOTS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

/// Why a root goes unwatched, while it does.
static ERROR: Mutex<Option<String>> = Mutex::new(None);

pub fn error() -> Option<String> {
    ERROR.lock().unwrap().clone()
}

/// The last id handed out.
static LAST: AtomicU64 = AtomicU64::new(0);
/// The last id `current_id` handed out: a stream from it starts now.
static FRESH: AtomicU64 = AtomicU64::new(0);

/// A new id: now, in nanoseconds, and past every id before it.
fn next_id() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    if LAST.fetch_max(now, Ordering::SeqCst) < now { now } else { LAST.fetch_add(1, Ordering::SeqCst) + 1 }
}

/// The newest event id: now.
pub fn current_id() -> u64 {
    let id = next_id();
    FRESH.store(id, Ordering::SeqCst);
    id
}

fn log(msg: impl AsRef<str>) {
    eprintln!("{} {}", crate::query::now_secs(), msg.as_ref());
}

/// An event handle, closed when dropped.
struct Handle(HANDLE);

// Kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// A running stream; dropping it stops it.
pub struct Stream {
    /// Set to stop the watching threads.
    stop: std::sync::Arc<Handle>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        unsafe { SetEvent(self.stop.0) };
    }
}

/// Watch the roots (and `ours`, the data dir) from `since`. Batches of
/// folder events, stamped with `stream`, arrive on `tx` until the returned
/// stream is dropped. Owner or not, every process watches for itself.
pub fn watch(since: u64, tx: Sender<Vec<Event>>, stream: u32, ours: &[u8], _owner: bool) -> Stream {
    // Anything but the id `current_id` just handed out asks for history.
    let replay = since == 0 || since != FRESH.load(Ordering::SeqCst);
    let stop = std::sync::Arc::new(Handle(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }));
    let roots = ROOTS.get().cloned().unwrap_or_default();
    let mut failed = Vec::new();
    let data = (!roots.iter().any(|r| crate::engine::under(ours, r))).then(|| ours.to_vec());
    for root in roots.into_iter().chain(data) {
        match Watch::start(&root) {
            Ok(mut w) => {
                let (tx, stop) = (tx.clone(), stop.clone());
                let ours = ours.to_vec();
                std::thread::Builder::new().name("fsearch-dirchanges".into()).spawn(move || w.run(&root, &ours, &stop, &tx, stream)).expect("spawn");
            }
            Err(e) => failed.push(format!("{} ({e})", crate::sys::os_path(&root).display())),
        }
    }
    *ERROR.lock().unwrap() = (!failed.is_empty()).then(|| {
        let e = format!("ReadDirectoryChangesW: can't watch {}; changes there show only after a restart", failed.join(", "));
        log(&e);
        e
    });
    let mut first = Vec::new();
    if replay {
        first.push(Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS, id: next_id(), stream });
    }
    first.push(Event { path: b"/".to_vec(), flags: HISTORY_DONE, id: next_id(), stream });
    let _ = tx.send(first);
    Stream { stop }
}

/// One folder watched with everything under it. Windows records changes
/// only once a read is asked for, so `start` asks for the first before the
/// stream is handed back; the kernel holds what changes between reads.
struct Watch {
    dir: Handle,
    done: Handle,
    ov: OVERLAPPED,
    /// DWORD-aligned, as the records are.
    buf: Vec<u32>,
}

// The handles and the buffer the pending read fills are the watching
// thread's alone once it starts.
unsafe impl Send for Watch {}

impl Watch {
    /// Boxed: the pending read holds the overlapped struct's address.
    fn start(path: &[u8]) -> std::io::Result<Box<Watch>> {
        let wide: Vec<u16> = crate::sys::os_path(path).as_os_str().encode_wide().chain([0]).collect();
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED;
        let h = unsafe { CreateFileW(wide.as_ptr(), FILE_LIST_DIRECTORY, share, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let done = Handle(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
        let mut w = Box::new(Watch { dir: Handle(h), done, ov: unsafe { std::mem::zeroed() }, buf: vec![0u32; 16 * 1024] });
        w.read()?;
        Ok(w)
    }

    /// Ask for the next changes.
    fn read(&mut self) -> std::io::Result<()> {
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;
        self.ov = unsafe { std::mem::zeroed() };
        self.ov.hEvent = self.done.0;
        let len = (self.buf.len() * 4) as u32;
        let ok = unsafe { ReadDirectoryChangesW(self.dir.0, self.buf.as_mut_ptr().cast(), len, 1, filter, std::ptr::null_mut(), &mut self.ov, None) };
        let e = std::io::Error::last_os_error();
        if ok == 0 && e.raw_os_error() != Some(ERROR_IO_PENDING as i32) { Err(e) } else { Ok(()) }
    }

    /// Send what each read brings, until `stop` is set: a batch per read, a
    /// folder once.
    fn run(&mut self, root: &[u8], ours: &[u8], stop: &Handle, tx: &Sender<Vec<Event>>, stream: u32) {
        loop {
            let waits = [self.done.0, stop.0];
            let woke = unsafe { WaitForMultipleObjects(2, waits.as_ptr(), 0, INFINITE) };
            let mut n = 0u32;
            if woke != WAIT_OBJECT_0 {
                unsafe {
                    CancelIoEx(self.dir.0, &self.ov);
                    GetOverlappedResult(self.dir.0, &self.ov, &mut n, 1);
                }
                return;
            }
            let ok = unsafe { GetOverlappedResult(self.dir.0, &self.ov, &mut n, 0) } != 0;
            let mut batch = if ok && n > 0 {
                let bytes = unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), n as usize) };
                folders(bytes, root, ours, stream)
            } else {
                // The kernel's change buffer overflowed: what changed is lost.
                vec![Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS | KERNEL_DROPPED, id: 0, stream }]
            };
            if let Err(e) = self.read() {
                let e = format!("ReadDirectoryChangesW: {e}; changes show only after a restart");
                log(&e);
                *ERROR.lock().unwrap() = Some(e);
                return;
            }
            batch.iter_mut().for_each(|e| e.id = next_id());
            if !batch.is_empty() && tx.send(batch).is_err() {
                return;
            }
        }
    }
}

/// The folders whose listings the records in `bytes` changed (each record's
/// parent folder), once each, but none under a skipped folder unless it's
/// in the data dir.
fn folders(bytes: &[u8], root: &[u8], ours: &[u8], stream: u32) -> Vec<Event> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::new();
    let mut p = 0usize;
    // FILE_NOTIFY_INFORMATION: next u32, action u32, name length u32, name.
    while p + 12 <= bytes.len() {
        let word = |i: usize| u32::from_ne_bytes(bytes[p + i..p + i + 4].try_into().unwrap()) as usize;
        let (next, len) = (word(0), word(8));
        let Some(name) = bytes.get(p + 12..p + 12 + len) else { break };
        let wide: Vec<u16> = name.as_chunks::<2>().0.iter().map(|&c| u16::from_ne_bytes(c)).collect();
        let rel: Vec<u8> = std::ffi::OsString::from_wide(&wide).into_encoded_bytes().into_iter().map(|c| if c == b'\\' { b'/' } else { c }).collect();
        let path = crate::live::join(root, &rel);
        let parent = path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0).max(1)].to_vec();
        if (crate::engine::under(&parent, ours) || !crate::walk::blocked(&parent)) && seen.insert(parent.clone()) {
            out.push(Event { path: parent, flags: 0, id: 0, stream });
        }
        if next == 0 {
            break;
        }
        p += next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    /// The changed folders, flags merged, until `want` has arrived or a
    /// few seconds pass.
    fn until(rx: &std::sync::mpsc::Receiver<Vec<Event>>, want: &[&[u8]]) -> HashMap<Vec<u8>, u32> {
        let mut got: HashMap<Vec<u8>, u32> = HashMap::new();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !want.iter().all(|p| got.contains_key(*p)) {
            let Ok(b) = rx.recv_timeout(end.saturating_duration_since(std::time::Instant::now())) else { break };
            for e in b {
                *got.entry(e.path).or_default() |= e.flags;
            }
        }
        got
    }

    /// A tree under the data dir: a stream started in the past says it
    /// can't replay; a file made in a new folder, and a folder moved, are
    /// heard at the folders whose listings they change.
    #[test]
    fn follows_a_tree() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-dirchanges-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a")).unwrap();
        let r = crate::sys::index_path(&root.canonicalize().unwrap());
        let p = |s: &str| crate::live::join(&r, s.as_bytes());
        let (tx, rx) = std::sync::mpsc::channel();
        let s = watch(0, tx, 7, &r, true);
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.iter().any(|e| e.path == b"/" && e.flags == MUST_SCAN_SUBDIRS), "a stream from the past didn't ask for a relist");
        assert!(first.iter().all(|e| e.stream == 7) && first.last().unwrap().flags == HISTORY_DONE);
        std::fs::create_dir(root.join("a/new")).unwrap();
        std::fs::write(root.join("a/new/f"), "x").unwrap();
        let got = until(&rx, &[&p("a"), &p("a/new")]);
        assert!(got.contains_key(&p("a")) && got.contains_key(&p("a/new")), "a new folder or the file in it wasn't heard");
        std::fs::rename(root.join("a/new"), root.join("moved")).unwrap();
        let got = until(&rx, &[&r, &p("a")]);
        assert!(got.contains_key(&r) && got.contains_key(&p("a")), "a move wasn't heard at both folders");
        // Stopped: nothing more arrives.
        drop(s);
        while rx.recv_timeout(Duration::from_millis(200)).is_ok() {}
        std::fs::write(root.join("a/late"), "x").unwrap();
        let late = rx.recv_timeout(Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(&root);
        assert!(late.is_err(), "a stopped stream still sends");
    }
}
