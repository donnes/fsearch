//! Changes on Linux, in the shape fsevents.rs gives the engine: batches of
//! folder events with ids, from inotify.
//!
//! inotify watches one folder at a time and keeps no history, so:
//! - Folders under the roots (the user's home) are watched breadth-first
//!   (visible folders before hidden ones at each depth), up to a polite budget
//!   (1/8 of fs.inotify.max_user_watches, capped at 32,768) so the rest of the
//!   user's processes (IDEs, browsers, dev servers) keep most of the limit.
//! - Churn, toolchain and cache folders (caches, ~/.local/share apps,
//!   node_modules, .git/objects, CACHEDIR.TAG folders, etc.) are watched at
//!   their top only, and a change there rescans them whole.
//! - Ids are wall-clock nanoseconds, so a save's id compares across
//!   processes as an FSEvents id does.
//! - A stream asked to start in the past can't replay what it missed: it
//!   sends a must-scan-subdirs event on "/" instead, which the engine
//!   answers by relisting what changed ("history unavailable"). A queue
//!   overflow is a kernel drop, answered the same way.
//! - Folders outside the roots are never heard: the relist at launch is
//!   how their changes are found.
//! - Watches cost kernel memory, so only the owner of the index files
//!   watches the roots. It appends every batch it hears to a journal in
//!   the data dir, and followers tail that with one watch on the data dir.

use crate::live::join;
use crate::walk;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};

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

/// Why folders under the roots go unwatched, while they do.
static ERROR: Mutex<Option<String>> = Mutex::new(None);

pub fn error() -> Option<String> {
    ERROR.lock().unwrap().clone()
}

const MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_MODIFY
    | libc::IN_ATTRIB
    | libc::IN_ONLYDIR
    | libc::IN_DONT_FOLLOW
    | libc::IN_EXCL_UNLINK;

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

/// At most this share of `fs.inotify.max_user_watches` (1/8) and never more
/// than `MAX_WATCHES`, leaving the bulk of the per-user limit for IDEs,
/// browsers and other desktop apps.
const WATCH_SHARE: usize = 8;
const MAX_WATCHES: usize = 32_768;
const FALLBACK_WATCHES: usize = 8_192;

fn read_watch_limit() -> Option<usize> {
    std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches").ok()?.trim().parse().ok()
}

fn watch_budget(limit: Option<usize>) -> usize {
    match limit {
        Some(0) => 0,
        Some(limit) => (limit / WATCH_SHARE).clamp(1, MAX_WATCHES),
        None => FALLBACK_WATCHES,
    }
}

/// Prefixes whose direct children are each watched as one sealed folder
/// (not descended into). Longest matching prefix wins, so `~/.local/share/Trash`
/// still watches `Trash/files` and `Trash/info` while the rest of
/// `~/.local/share` (Steam, Flatpak, containers, toolchains) takes one watch
/// per app.
#[rustfmt::skip]
const SEAL_PREFIXES: &[&str] = &[
    "~/.cache", "~/.local/state", "~/.local/share", "~/.local/share/Trash",
    "~/.var", "~/snap",
    "~/.npm", "~/.bun", "~/.yarn", "~/.pnpm-store",
    "~/.nvm", "~/.fnm", "~/.pyenv", "~/.rbenv", "~/.rustup",
    "~/.cargo/registry", "~/.cargo/git", "~/.cargo/advisory-dbs",
    "~/.gradle", "~/.m2", "~/.nuget", "~/.pub-cache",
    "~/.conda", "~/.virtualenvs",
    "~/.android", "~/.steam", "~/.wine",
    "~/go/pkg",
    "/var", "/tmp",
];

/// Folder names sealed wherever they appear under home: their top folder is
/// watched so a change there rescans them, without spending watches on every
/// subfolder inside.
#[rustfmt::skip]
const SEAL_NAMES: &[&str] = &[
    "node_modules", "__pycache__",
    ".venv", "venv", ".tox",
    ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", ".nuxt", ".turbo", ".svelte-kit", ".parcel-cache",
    ".gradle", ".terraform", "Pods",
];

/// Linux watch-sealing rules: what gets watched at its top only so huge
/// caches, app stores and package trees don't eat the inotify budget.
struct Seal {
    /// Absolute normalized prefixes, longest first.
    prefixes: Vec<Vec<u8>>,
    names: Vec<Vec<u8>>,
}

impl Seal {
    fn build(home: &[u8]) -> Self {
        let mut prefixes: Vec<Vec<u8>> = SEAL_PREFIXES.iter().map(|p| walk::expand(p.as_bytes(), home)).collect();
        prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));
        let names = SEAL_NAMES.iter().map(|n| n.as_bytes().to_vec()).collect();
        Self { prefixes, names }
    }

    fn seals(&self, dir: &[u8]) -> bool {
        for p in &self.prefixes {
            if dir == p.as_slice() {
                return false;
            }
            if dir.starts_with(p.as_slice()) && dir.get(p.len()) == Some(&b'/') {
                return true;
            }
        }
        // `.git/objects` holds up to 256 fan-out buckets per repo while `.git`
        // itself (HEAD, index, refs, info/exclude) stays watched.
        if dir.ends_with(b"/.git/objects") {
            return true;
        }
        let base = dir.rsplit(|&b| b == b'/').next().unwrap_or(dir);
        self.names.iter().any(|n| base == n.as_slice())
    }
}

/// Whether `path` has a dot-prefixed component below `root`.
fn under_hidden(path: &[u8], root: &[u8]) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.split(|&b| b == b'/').any(|part| part.starts_with(b"."))
}

/// A running stream; dropping it stops it.
pub struct Stream {
    /// Written to stop the reading thread, if one runs.
    stop: Option<Arc<OwnedFd>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            let one = 1u64;
            unsafe { libc::write(stop.as_raw_fd(), (&raw const one).cast(), 8) };
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Watch the roots (and `ours`, the data dir) from `since`. Returns once
/// every folder within the budget is watched; batches of folder events,
/// stamped with `stream`, arrive on `tx` until the returned stream is
/// dropped. A follower (not `owner`) reads them from the owner's journal
/// instead.
pub fn watch(since: u64, tx: Sender<Vec<Event>>, stream: u32, ours: &[u8], owner: bool) -> Stream {
    // Anything but the id `current_id` just handed out asks for history.
    let replay = since == 0 || since != FRESH.load(Ordering::SeqCst);
    let own = |fd: i32| (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
    let fds = (own(unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) }), own(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }));
    let (Some(fd), Some(stop)) = fds else {
        let e = format!("inotify: {}; changes show only after a restart", std::io::Error::last_os_error());
        log(&e);
        *ERROR.lock().unwrap() = Some(e);
        let scan = replay.then(|| Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS, id: next_id(), stream });
        let _ = tx.send(scan.into_iter().chain([Event { path: b"/".to_vec(), flags: HISTORY_DONE, id: next_id(), stream }]).collect());
        return Stream { stop: None, thread: None };
    };
    let stop = Arc::new(stop);
    let running = Some(stop.clone());
    let thread = if owner { watch_roots(since, replay, tx, stream, ours, fd, stop) } else { tail(since, tx, stream, ours, fd, stop) };
    Stream { stop: running, thread: Some(thread) }
}

fn watch_roots(
    since: u64,
    replay: bool,
    tx: Sender<Vec<Event>>,
    stream: u32,
    ours: &[u8],
    fd: OwnedFd,
    stop: Arc<OwnedFd>,
) -> std::thread::JoinHandle<()> {
    let roots = ROOTS.get().cloned().unwrap_or_default();
    let mut w = Watches {
        fd,
        dirs: HashMap::new(),
        wds: BTreeMap::new(),
        seal: Seal::build(roots.first().map_or(b"/".as_slice(), Vec::as_slice)),
        budget: watch_budget(read_watch_limit()),
    };
    *ERROR.lock().unwrap() = None;
    let t = std::time::Instant::now();
    // Watch the data dir first so a tight budget (or sealing ~/.local/share)
    // never leaves it unwatched.
    if roots.iter().any(|r| crate::engine::under(ours, r)) {
        w.add_one(ours);
    } else {
        w.add_tree(ours);
    }
    for root in &roots {
        w.add_tree(root);
    }
    if !roots.is_empty() {
        log(format!("watching {} folders in {:.2?}", w.dirs.len(), t.elapsed()));
    }
    let start = if replay { next_id() } else { since };
    let journal = Journal::create(Path::new(OsStr::from_bytes(ours)), start, false)
        .map_err(|e| log(format!("journal: {e}; followers won't hear changes")))
        .ok();
    let mut first = Vec::new();
    if replay {
        first.push(Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS, id: next_id(), stream });
    }
    first.push(Event { path: b"/".to_vec(), flags: HISTORY_DONE, id: next_id(), stream });
    let _ = tx.send(first);
    std::thread::Builder::new().name("fsearch-inotify".into()).spawn(move || w.run(&stop, &tx, stream, journal)).expect("spawn")
}

/// Follow the owner's journal in `ours` from `since`: what it holds past
/// `since` first, then what the owner appends.
fn tail(since: u64, tx: Sender<Vec<Event>>, stream: u32, ours: &[u8], fd: OwnedFd, stop: Arc<OwnedFd>) -> std::thread::JoinHandle<()> {
    let dir = Path::new(OsStr::from_bytes(ours));
    let watched = CString::new(ours).is_ok_and(|c| {
        let mask = libc::IN_CREATE | libc::IN_MODIFY | libc::IN_MOVED_TO | libc::IN_ONLYDIR;
        unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c.as_ptr(), mask) >= 0 }
    });
    *ERROR.lock().unwrap() = (!watched).then(|| {
        let e = format!("inotify: can't watch {} ({}); changes arrive once a second", dir.display(), std::io::Error::last_os_error());
        log(&e);
        e
    });
    let mut t = Tail { path: dir.join(JOURNAL), file: None, part: Vec::new(), last: since };
    let mut first = Vec::new();
    if t.reopen(since, stream, &mut first).unwrap_or(true) {
        first.push(Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS, id: next_id(), stream });
    }
    t.read(since, stream, &mut first);
    first.push(Event { path: b"/".to_vec(), flags: HISTORY_DONE, id: next_id(), stream });
    let _ = tx.send(first);
    std::thread::Builder::new()
        .name("fsearch-tail".into())
        .spawn(move || {
            let mut buf = vec![0u64; 512];
            loop {
                let mut fds = [
                    libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                    libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                ];
                if unsafe { libc::poll(fds.as_mut_ptr(), 2, if watched { -1 } else { 1000 }) } < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return;
                }
                if fds[1].revents != 0 {
                    return;
                }
                while unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len() * 8) } > 0 {}
                let batch = t.next(since, stream);
                if !batch.is_empty() && tx.send(batch).is_err() {
                    return;
                }
            }
        })
        .expect("spawn")
}

/// The journal's name in the data dir, and the name it is written under
/// before it replaces the last one. Owners skip both in every folder they
/// watch, since one may watch another's data dir.
const JOURNAL: &str = "fsearch-events";
const JOURNAL_TMP: &str = "fsearch-events.tmp";
const MAGIC: &[u8; 4] = b"FSJ1";
/// Magic, start id (u64), continues (u8).
const HEADER: usize = 13;
/// Past this size the owner starts a new journal that continues this one.
const JOURNAL_CAP: u64 = 32 << 20;

/// The owner's record of what it heard, for followers: a header, then
/// one record per event (id u64, flags u32, path length u32, path),
/// little-endian.
struct Journal {
    dir: PathBuf,
    file: File,
    len: u64,
    last: u64,
    /// A write failed, so the next append starts a journal that doesn't
    /// continue this one.
    broken: bool,
}

/// A journal's header: it holds every event after `start`, and follows
/// on from the journal it replaced if it `continues`.
struct Header {
    start: u64,
    continues: bool,
}

impl Journal {
    fn create(dir: &Path, start: u64, continues: bool) -> std::io::Result<Journal> {
        let tmp = dir.join(JOURNAL_TMP);
        std::fs::write(&tmp, [MAGIC.as_slice(), &start.to_le_bytes(), &[continues as u8]].concat())?;
        let file = File::options().append(true).open(&tmp)?;
        std::fs::rename(&tmp, dir.join(JOURNAL))?;
        Ok(Journal { dir: dir.to_path_buf(), file, len: HEADER as u64, last: start, broken: false })
    }

    /// Append `batch` in one write, so a follower never reads half of
    /// one batch's records.
    fn append(&mut self, batch: &[Event]) {
        if self.broken {
            self.replace(false);
        }
        let mut out = Vec::new();
        for e in batch {
            out.extend_from_slice(&e.id.to_le_bytes());
            out.extend_from_slice(&e.flags.to_le_bytes());
            out.extend_from_slice(&(e.path.len() as u32).to_le_bytes());
            out.extend_from_slice(&e.path);
            self.last = self.last.max(e.id);
        }
        if self.broken {
            return;
        }
        if let Err(e) = self.file.write_all(&out) {
            log(format!("journal: {e}"));
            self.broken = true;
            self.replace(false);
            return;
        }
        self.len += out.len() as u64;
        if self.len > JOURNAL_CAP {
            self.replace(true);
        }
    }

    /// Start a new journal from the last event, which `continues` this one.
    fn replace(&mut self, continues: bool) {
        match Journal::create(&self.dir, self.last, continues) {
            Ok(j) => *self = j,
            Err(e) => log(format!("journal: {e}")),
        }
    }
}

/// A follower's place in the owner's journal.
struct Tail {
    path: PathBuf,
    file: Option<File>,
    /// Read past the last whole record.
    part: Vec<u8>,
    /// The id the follower has read up to: the last record's, or the
    /// journal's start.
    last: u64,
}

impl Tail {
    /// Switch to the journal at `path` if it replaced the one open, once
    /// the rest of the old one is read into `out`: whether the new one
    /// leaves a gap to relist across, or None if there was no switch.
    fn reopen(&mut self, since: u64, stream: u32, out: &mut Vec<Event>) -> Option<bool> {
        let ino = |m: std::fs::Metadata| (m.dev(), m.ino());
        let now = std::fs::metadata(&self.path).ok().map(ino);
        if now.is_none() || now == self.file.as_ref().and_then(|f| f.metadata().ok()).map(ino) {
            return None;
        }
        let mut f = File::open(&self.path).ok()?;
        let mut h = [0u8; HEADER];
        f.read_exact(&mut h).ok().filter(|()| h.starts_with(MAGIC))?;
        let h = Header { start: u64::from_le_bytes(h[4..12].try_into().unwrap()), continues: h[12] != 0 };
        self.read(since, stream, out);
        let gap = h.start > self.last || (self.file.is_some() && !h.continues);
        self.file = Some(f);
        self.part.clear();
        self.last = h.start;
        Some(gap)
    }

    /// What the owner journaled since the last call, past `since`, with a
    /// relist where the journal was replaced across a gap.
    fn next(&mut self, since: u64, stream: u32) -> Vec<Event> {
        let mut batch = Vec::new();
        if self.reopen(since, stream, &mut batch) == Some(true) {
            batch.push(Event { path: b"/".to_vec(), flags: MUST_SCAN_SUBDIRS, id: next_id(), stream });
        }
        self.read(since, stream, &mut batch);
        batch
    }

    /// The records appended since the last read, those past `since` into
    /// `out`.
    fn read(&mut self, since: u64, stream: u32, out: &mut Vec<Event>) {
        let Some(f) = &mut self.file else { return };
        let _ = f.read_to_end(&mut self.part);
        let mut p = 0;
        while let Some(rec) = self.part.get(p..p + 16) {
            let id = u64::from_le_bytes(rec[..8].try_into().unwrap());
            let flags = u32::from_le_bytes(rec[8..12].try_into().unwrap());
            let len = u32::from_le_bytes(rec[12..16].try_into().unwrap()) as usize;
            let Some(path) = self.part.get(p + 16..p + 16 + len) else { break };
            self.last = self.last.max(id);
            if id > since {
                LAST.fetch_max(id, Ordering::SeqCst);
                out.push(Event { path: path.to_vec(), flags, id, stream });
            }
            p += 16 + len;
        }
        self.part.drain(..p);
    }
}

struct Watches {
    fd: OwnedFd,
    /// Folder by watch, and whether it is a churn folder watched at its top
    /// only.
    dirs: HashMap<i32, (Vec<u8>, bool)>,
    /// Watch by folder, to find a moved folder's subtree.
    wds: BTreeMap<Vec<u8>, i32>,
    /// Which folders are sealed (watched at their top only).
    seal: Seal,
    /// Maximum watches this instance will hold.
    budget: usize,
}

/// Threads for watching a tree: opening and listing its folders scales,
/// adding the watches mostly doesn't.
fn pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| rayon::ThreadPoolBuilder::new().num_threads(8).thread_name(|i| format!("fsearch-watch-{i}")).build().unwrap())
}

struct Watched {
    path: Vec<u8>,
    wd: i32,
    sealed: bool,
    children: Vec<Vec<u8>>,
}

/// Watch `path`, then list it for the folders to watch below it: a folder
/// made after the listing is heard by the watch.
fn watch_one(fd: i32, path: Vec<u8>, seal: &Seal, enospc: &AtomicBool) -> Option<Watched> {
    if enospc.load(Ordering::Relaxed) || walk::blocked(&path) {
        return None;
    }
    let c = CString::new(path.as_slice()).ok()?;
    let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), MASK) };
    if wd < 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) {
            enospc.store(true, Ordering::Relaxed);
        }
        return None;
    }
    let dir = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    let (kids, tagged) = if dir >= 0 {
        let r = walk::subdirs(dir);
        unsafe { libc::close(dir) };
        r
    } else {
        (Vec::new(), false)
    };
    let sealed = tagged || seal.seals(&path);
    let children = if sealed { Vec::new() } else { kids.into_iter().map(|k| join(&path, k.to_bytes())).collect() };
    Some(Watched { path, wd, sealed, children })
}

impl Watches {
    fn record(&mut self, path: Vec<u8>, wd: i32, sealed: bool) {
        if let Some((old, _)) = self.dirs.insert(wd, (path.clone(), sealed))
            && old != path
            && self.wds.get(&old) == Some(&wd)
        {
            self.wds.remove(&old);
        }
        self.wds.insert(path, wd);
    }

    /// Watch `path` alone, without descending into it.
    fn add_one(&mut self, path: &[u8]) {
        if self.wds.contains_key(path) || self.dirs.len() >= self.budget {
            return;
        }
        let Ok(c) = CString::new(path) else { return };
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), MASK) };
        if wd >= 0 {
            self.record(path.to_vec(), wd, false);
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) {
            self.report_limit(true, false);
        }
    }

    /// Watch `root` and the folders below it, breadth-first (visible folders
    /// before hidden ones at each depth), stopping at `self.budget`.
    fn add_tree(&mut self, root: &[u8]) {
        let mut frontier = vec![root.to_vec()];
        let mut capped = false;
        let enospc = AtomicBool::new(false);
        while !frontier.is_empty() {
            frontier.retain(|p| !self.wds.contains_key(p) && !walk::blocked(p));
            if frontier.is_empty() {
                break;
            }
            let remaining = self.budget.saturating_sub(self.dirs.len());
            if remaining == 0 {
                capped = true;
                break;
            }
            if frontier.len() > 1 {
                frontier.sort_by(|a, b| (under_hidden(a, root), a.as_slice()).cmp(&(under_hidden(b, root), b.as_slice())));
            }
            if frontier.len() > remaining {
                frontier.truncate(remaining);
                capped = true;
            }
            let fd = self.fd.as_raw_fd();
            let seal = &self.seal;
            let results: Vec<_> = if frontier.len() == 1 {
                frontier.into_iter().filter_map(|p| watch_one(fd, p, seal, &enospc)).collect()
            } else {
                pool().install(|| frontier.into_par_iter().filter_map(|p| watch_one(fd, p, seal, &enospc)).collect())
            };
            let mut next = Vec::new();
            for item in results {
                self.record(item.path, item.wd, item.sealed);
                next.extend(item.children);
            }
            if enospc.load(Ordering::Relaxed) {
                break;
            }
            frontier = next;
        }
        self.report_limit(enospc.into_inner(), capped);
    }

    fn report_limit(&self, enospc: bool, capped: bool) {
        if !enospc && !capped {
            return;
        }
        let limit = read_watch_limit().map_or_else(|| "unknown".to_string(), |n| n.to_string());
        let e = if enospc {
            format!(
                "inotify's watch limit (fs.inotify.max_user_watches = {limit}) is reached: {} folders are watched, and changes in the others show only after a restart",
                self.dirs.len()
            )
        } else {
            format!(
                "inotify watch budget ({} of fs.inotify.max_user_watches = {limit}) is reached: {} folders are watched, and changes in the others show only after a restart",
                self.budget,
                self.dirs.len()
            )
        };
        let mut err = ERROR.lock().unwrap();
        if err.is_none() {
            log(&e);
        }
        *err = Some(e);
    }

    /// Stop watching `path` and the folders below it.
    fn drop_tree(&mut self, path: &[u8]) {
        let hi = [path, b"0"].concat(); // '/' + 1 == '0'
        let gone: Vec<(Vec<u8>, i32)> =
            self.wds.range(path.to_vec()..hi).filter(|(p, _)| crate::engine::under(p, path)).map(|(p, &wd)| (p.clone(), wd)).collect();
        for (p, wd) in gone {
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
            self.wds.remove(&p);
            self.dirs.remove(&wd);
        }
    }

    /// The kernel dropped watch `wd` (its folder is gone).
    fn forget(&mut self, wd: i32) {
        if let Some((p, _)) = self.dirs.remove(&wd)
            && self.wds.get(&p) == Some(&wd)
        {
            self.wds.remove(&p);
        }
    }

    /// One inotify event: the folder it changed goes in `out`, with the
    /// engine's flags for it.
    fn handle(&mut self, wd: i32, mask: u32, name: &[u8], out: &mut Vec<(Vec<u8>, u32)>) {
        if mask & libc::IN_Q_OVERFLOW != 0 {
            out.push((b"/".to_vec(), MUST_SCAN_SUBDIRS | KERNEL_DROPPED));
            return;
        }
        if mask & libc::IN_IGNORED != 0 {
            self.forget(wd);
            return;
        }
        let Some((dir, sealed)) = self.dirs.get(&wd).cloned() else { return };
        if mask & libc::IN_ISDIR == 0 && (name == JOURNAL.as_bytes() || name == JOURNAL_TMP.as_bytes()) {
            return;
        }
        if mask & libc::IN_ISDIR != 0 && !sealed && !name.is_empty() {
            let child = join(&dir, name);
            if mask & libc::IN_MOVED_FROM != 0 {
                self.drop_tree(&child);
            }
            if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                self.add_tree(&child);
            }
        }
        out.push((dir, if sealed { MUST_SCAN_SUBDIRS } else { 0 }));
    }

    /// Read events until `stop` is written: each read's folders go out as
    /// one batch, a folder once, journaled first.
    fn run(mut self, stop: &OwnedFd, tx: &Sender<Vec<Event>>, stream: u32, mut journal: Option<Journal>) {
        // Aligned for struct inotify_event.
        let mut buf = vec![0u64; 8192];
        loop {
            let mut fds = [
                libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return;
            }
            if fds[1].revents != 0 {
                return;
            }
            let mut changed = Vec::new();
            loop {
                let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len() * 8) };
                if n <= 0 {
                    break;
                }
                let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
                let mut p = 0;
                // struct inotify_event: wd i32, mask u32, cookie u32, len u32, name.
                while p + 16 <= bytes.len() {
                    let word = |i: usize| u32::from_ne_bytes(bytes[p + i..p + i + 4].try_into().unwrap());
                    let (wd, mask, len) = (word(0) as i32, word(4), word(12) as usize);
                    let name = &bytes[p + 16..p + 16 + len];
                    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(len)];
                    self.handle(wd, mask, name, &mut changed);
                    p += 16 + len;
                }
            }
            let mut seen: HashMap<Vec<u8>, usize> = HashMap::new();
            let mut batch: Vec<Event> = Vec::new();
            for (path, flags) in changed {
                match seen.get(&path) {
                    Some(&i) => batch[i].flags |= flags,
                    None => {
                        seen.insert(path.clone(), batch.len());
                        batch.push(Event { path, flags, id: 0, stream });
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            batch.iter_mut().for_each(|e| e.id = next_id());
            if let Some(j) = &mut journal {
                j.append(&batch);
            }
            if tx.send(batch).is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    /// The changed folders, flags merged, until `want` has arrived or a
    /// few seconds pass.
    fn until(rx: &std::sync::mpsc::Receiver<Vec<Event>>, want: &[(&[u8], u32)]) -> HashMap<Vec<u8>, u32> {
        let mut got: HashMap<Vec<u8>, u32> = HashMap::new();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !want.iter().all(|(p, f)| got.get(*p).is_some_and(|g| g & f == *f)) {
            let Ok(b) = rx.recv_timeout(end.saturating_duration_since(std::time::Instant::now())) else { break };
            for e in b {
                *got.entry(e.path).or_default() |= e.flags;
            }
        }
        got
    }

    /// A tree under the data dir (watched as the roots are): a new folder
    /// is watched as it appears, a folder moved away stops being heard, a
    /// node_modules is watched at its top only, and a stream started in
    /// the past says it can't replay.
    #[test]
    fn follows_a_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-inotify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a/node_modules/pkg")).unwrap();
        let root = root.canonicalize().unwrap();
        let r = root.as_os_str().as_encoded_bytes();
        let p = |s: &str| [r, b"/", s.as_bytes()].concat();
        let (tx, rx) = std::sync::mpsc::channel();
        let _s = watch(0, tx, 7, r, true);
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.iter().any(|e| e.path == b"/" && e.flags == MUST_SCAN_SUBDIRS), "a stream from the past didn't ask for a relist");
        assert!(first.iter().all(|e| e.stream == 7) && first.last().unwrap().flags == HISTORY_DONE);
        // A new folder, then a file in it: both heard.
        std::fs::create_dir(root.join("a/new")).unwrap();
        let got = until(&rx, &[(&p("a"), 0)]);
        assert!(got.contains_key(&p("a")));
        std::fs::write(root.join("a/new/f"), "x").unwrap();
        assert!(until(&rx, &[(&p("a/new"), 0)]).contains_key(&p("a/new")), "a folder made after the watch started isn't heard");
        // Inside node_modules: its top is heard as must-scan-subdirs, below it nothing.
        std::fs::write(root.join("a/node_modules/pkg/x"), "x").unwrap();
        std::fs::write(root.join("a/node_modules/y"), "x").unwrap();
        let got = until(&rx, &[(&p("a/node_modules"), MUST_SCAN_SUBDIRS)]);
        assert_eq!(got.get(&p("a/node_modules")), Some(&MUST_SCAN_SUBDIRS));
        assert!(!got.contains_key(&p("a/node_modules/pkg")), "a folder inside node_modules is watched");
        // Moved: heard at its new path, not its old one.
        std::fs::rename(root.join("a/new"), root.join("moved")).unwrap();
        until(&rx, &[(r, 0)]);
        std::fs::write(root.join("moved/g"), "x").unwrap();
        let got = until(&rx, &[(&p("moved"), 0)]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(got.contains_key(&p("moved")) && !got.contains_key(&p("a/new")), "a moved folder is heard at its old path");
    }

    /// A scratch data dir under target, made fresh.
    fn scratch(name: &str, dirs: &[&str]) -> std::path::PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in dirs {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::create_dir_all(&root).unwrap();
        root.canonicalize().unwrap()
    }

    fn relists(got: &HashMap<Vec<u8>, u32>) -> bool {
        got.get(b"/".as_slice()).is_some_and(|f| f & MUST_SCAN_SUBDIRS != 0)
    }

    /// The owner journals what it hears, but not its own journal writes; a
    /// follower started from an id gets what was journaled after it, then
    /// what the owner hears next, including the owner's writes to the data
    /// dir.
    #[test]
    fn followers_read_the_owners_journal() {
        let root = scratch("journal", &["a", "b"]);
        let r = root.as_os_str().as_encoded_bytes();
        let p = |s: &str| [r, b"/", s.as_bytes()].concat();
        let (otx, orx) = std::sync::mpsc::channel();
        let _owner = watch(0, otx, 1, r, true);
        let since = orx.recv_timeout(Duration::from_secs(5)).unwrap().last().unwrap().id;
        std::fs::write(root.join("a/x"), "x").unwrap();
        assert!(until(&orx, &[(&p("a"), 0)]).contains_key(&p("a")));
        // The journal write for "a" is queued before "b"'s change.
        std::fs::write(root.join("b/y"), "x").unwrap();
        let got = until(&orx, &[(&p("b"), 0)]);
        assert!(got.contains_key(&p("b")) && !got.contains_key(r), "the owner heard its own journal");

        let (ftx, frx) = std::sync::mpsc::channel();
        let _follower = watch(since, ftx, 2, r, false);
        let first = frx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(first.iter().all(|e| e.stream == 2) && first.last().unwrap().flags == HISTORY_DONE);
        assert!(!first.iter().any(|e| e.flags & MUST_SCAN_SUBDIRS != 0), "a follower within the journal relisted");
        assert!(first.iter().any(|e| e.path == p("a")) && first.iter().any(|e| e.path == p("b")), "the journal's events didn't replay");
        std::fs::write(root.join("a/z"), "x").unwrap();
        assert!(until(&frx, &[(&p("a"), 0)]).contains_key(&p("a")), "a follower didn't hear a change after it started");
        std::fs::write(root.join("index.bin"), "x").unwrap();
        let got = until(&frx, &[(r, 0)]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(got.contains_key(r), "a follower didn't hear the owner write to the data dir");
    }

    /// A follower relists when the journal can't cover its `since`: none
    /// yet, one that starts after it, or a new owner's fresh one. A journal
    /// that continues the last one, after it grew too big, is followed on.
    #[test]
    fn followers_relist_only_across_gaps() {
        let root = scratch("journal-gaps", &[]);
        let r = root.as_os_str().as_encoded_bytes();
        let ev = |path: &[u8], id| Event { path: path.to_vec(), flags: 0, id, stream: 0 };
        let first = |since| {
            let (tx, rx) = std::sync::mpsc::channel();
            let s = watch(since, tx, 3, r, false);
            let b = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            (s, rx, b.iter().any(|e| e.flags & MUST_SCAN_SUBDIRS != 0))
        };
        assert!(first(100).2, "no journal, but no relist");
        let mut j = Journal::create(&root, 100, false).unwrap();
        j.append(&[ev(b"/x/a", 101)]);
        assert!(first(99).2, "a journal starting after `since` didn't relist");
        let (_s, rx, scanned) = first(100);
        assert!(!scanned);
        j.append(&[ev(b"/x/b", 102)]);
        j.replace(true);
        j.append(&[ev(b"/x/c", 103)]);
        let got = until(&rx, &[(b"/x/b", 0), (b"/x/c", 0)]);
        assert!(got.contains_key(b"/x/b".as_slice()) && got.contains_key(b"/x/c".as_slice()));
        assert!(!relists(&got), "a journal that continues the last one made a follower relist");
        let mut j = Journal::create(&root, 200, false).unwrap();
        j.append(&[ev(b"/x/d", 201)]);
        let got = until(&rx, &[(b"/", MUST_SCAN_SUBDIRS), (b"/x/d", 0)]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(relists(&got) && got.contains_key(b"/x/d".as_slice()), "a new owner's journal didn't make a follower relist");
    }

    /// A follower reads the end of a journal replaced since it last looked,
    /// and relists when a whole journal went by in between.
    #[test]
    fn followers_finish_a_replaced_journal() {
        let root = scratch("journal-replaced", &[]);
        let ev = |path: &[u8], id| Event { path: path.to_vec(), flags: 0, id, stream: 0 };
        let mut j = Journal::create(&root, 100, false).unwrap();
        let mut t = Tail { path: root.join(JOURNAL), file: None, part: Vec::new(), last: 100 };
        assert!(t.next(100, 0).is_empty());
        j.append(&[ev(b"/x/a", 101)]);
        j.replace(true);
        let paths = |b: Vec<Event>| b.into_iter().map(|e| e.path).collect::<Vec<_>>();
        assert_eq!(paths(t.next(100, 0)), [b"/x/a"], "a batch appended just before a rotation was lost");
        j.append(&[ev(b"/x/b", 102)]);
        j.replace(true);
        j.append(&[ev(b"/x/c", 103)]);
        j.replace(true);
        let got = t.next(100, 0);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(got[0].path, b"/x/b");
        assert!(got.iter().any(|e| e.path == b"/" && e.flags & MUST_SCAN_SUBDIRS != 0), "a follower that missed a journal didn't relist");
    }

    /// A failed append doesn't leave followers believing the journal is
    /// whole: the next append starts a fresh one, which they relist from.
    #[test]
    fn a_broken_journal_makes_followers_relist() {
        let root = scratch("journal-broken", &[]);
        let ev = |path: &[u8], id| Event { path: path.to_vec(), flags: 0, id, stream: 0 };
        let mut j = Journal::create(&root, 100, false).unwrap();
        let mut t = Tail { path: root.join(JOURNAL), file: None, part: Vec::new(), last: 100 };
        j.append(&[ev(b"/x/a", 101)]);
        assert_eq!(t.next(100, 0).len(), 1);
        j.file = File::open(root.join(JOURNAL)).unwrap();
        j.append(&[ev(b"/x/b", 102)]);
        let lost = t.next(100, 0);
        j.append(&[ev(b"/x/c", 103)]);
        let got = t.next(100, 0);
        let _ = std::fs::remove_dir_all(&root);
        assert!(lost.iter().any(|e| e.path == b"/" && e.flags & MUST_SCAN_SUBDIRS != 0), "a lost batch didn't make followers relist at once");
        assert!(got.iter().any(|e| e.path == b"/x/c"), "the journal didn't resume after a failed append");
    }

    /// An owner whose tree holds another owner's data dir doesn't hear that
    /// one's journal: two such owners would journal each other forever.
    #[test]
    fn owners_skip_each_others_journals() {
        let root = scratch("two-owners", &["b/d", "c"]);
        let r = root.as_os_str().as_encoded_bytes();
        let p = |s: &str| [r, b"/", s.as_bytes()].concat();
        let (atx, arx) = std::sync::mpsc::channel();
        let _a = watch(0, atx, 5, r, true);
        arx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (btx, brx) = std::sync::mpsc::channel();
        let _b = watch(0, btx, 6, &p("b"), true);
        brx.recv_timeout(Duration::from_secs(5)).unwrap();
        std::fs::write(root.join("b/d/x"), "x").unwrap();
        assert!(until(&brx, &[(&p("b/d"), 0)]).contains_key(&p("b/d")));
        // A folder that only shares the journal's name is watched as any
        // other: its parent's event arrives once its watch is placed.
        std::fs::create_dir(root.join("c/fsearch-events")).unwrap();
        let first = until(&arx, &[(&p("b/d"), 0), (&p("c"), 0)]);
        std::fs::write(root.join("c/fsearch-events/z"), "x").unwrap();
        let then = until(&arx, &[(&p("c/fsearch-events"), 0)]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(first.contains_key(&p("c")));
        assert!(then.contains_key(&p("c/fsearch-events")), "a folder named like the journal went unwatched");
        assert!(!first.contains_key(&p("b")) && !then.contains_key(&p("b")), "an owner heard another owner's journal");
    }

    /// A follower that can't watch the data dir still reads the journal.
    #[test]
    fn followers_read_an_unwatched_journal() {
        let root = scratch("journal-unwatched", &[]);
        let dir = root.join("data");
        let (tx, rx) = std::sync::mpsc::channel();
        let _s = watch(100, tx, 4, dir.as_os_str().as_encoded_bytes(), false);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let mut j = Journal::create(&dir, 100, false).unwrap();
        j.append(&[Event { path: b"/x/a".to_vec(), flags: 0, id: 101, stream: 0 }]);
        let got = until(&rx, &[(b"/x/a", 0)]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(got.contains_key(b"/x/a".as_slice()), "a follower without its watch never read the journal");
    }

    /// Ids grow, even within one nanosecond's reading of the clock.
    #[test]
    fn ids_grow() {
        let a = current_id();
        assert!(next_id() > a);
    }

    #[test]
    fn watch_budget_leaves_headroom() {
        assert_eq!(watch_budget(Some(65_536)), 8_192);
        assert_eq!(watch_budget(Some(8_192)), 1_024);
        assert_eq!(watch_budget(Some(131_072)), 16_384);
        assert_eq!(watch_budget(Some(524_288)), MAX_WATCHES);
        assert_eq!(watch_budget(Some(0)), 0);
        assert_eq!(watch_budget(Some(4)), 1);
        assert_eq!(watch_budget(None), FALLBACK_WATCHES);
    }

    /// Sealing stops descent into app stores, toolchains, caches and
    /// `.git/objects`, while keeping Trash's `files`/`info` and `.git` itself
    /// watched.
    #[test]
    fn seal_rules() {
        let s = Seal::build(b"/home/u");
        assert!(!s.seals(b"/home/u/.local/share"));
        assert!(s.seals(b"/home/u/.local/share/Steam"));
        assert!(s.seals(b"/home/u/.local/share/containers"));
        assert!(!s.seals(b"/home/u/.local/share/Trash"));
        assert!(s.seals(b"/home/u/.local/share/Trash/files"));
        assert!(s.seals(b"/home/u/.local/share/Trash/info"));
        assert!(!s.seals(b"/home/u/Work/proj/.git"));
        assert!(!s.seals(b"/home/u/Work/proj/.git/refs"));
        assert!(s.seals(b"/home/u/Work/proj/.git/objects"));
        assert!(s.seals(b"/home/u/Work/proj/node_modules"));
        assert!(s.seals(b"/home/u/Work/proj/.venv"));
        assert!(s.seals(b"/home/u/snap/firefox"));
        assert!(s.seals(b"/home/u/.var/app"));
        assert!(!s.seals(b"/home/u/Documents/notes"));
    }

    /// A tight budget stops at the cap, watches shallow visible folders before
    /// deep or hidden ones, and holds the cap as new folders are created.
    #[test]
    fn budget_caps_breadth_first_and_dynamically() {
        let root = scratch("budget", &["a/d1/d2/d3", "b", ".dot/sub"]);
        let r = root.as_os_str().as_encoded_bytes();
        let p = |s: &str| [r, b"/", s.as_bytes()].concat();

        let fd = unsafe { OwnedFd::from_raw_fd(libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC)) };
        let mut w = Watches { fd, dirs: HashMap::new(), wds: BTreeMap::new(), seal: Seal::build(r), budget: 3 };
        w.add_tree(r);
        // Budget of 3 watches: root, then visible depth-1 folders "a" and "b",
        // leaving ".dot" and "a/d1/..." unwatched rather than exhausting the
        // budget down "a/d1/d2/d3".
        assert_eq!(w.dirs.len(), 3);
        assert!(w.wds.contains_key(r));
        assert!(w.wds.contains_key(&p("a")));
        assert!(w.wds.contains_key(&p("b")));
        assert!(!w.wds.contains_key(&p(".dot")));
        assert!(!w.wds.contains_key(&p("a/d1")));

        // Creating a new folder while at the cap must not grow past budget.
        std::fs::create_dir(root.join("b/extra")).unwrap();
        w.add_tree(&p("b/extra"));
        assert_eq!(w.dirs.len(), 3);
        assert!(!w.wds.contains_key(&p("b/extra")));

        // Dropping a watched folder frees a slot that a new folder can use.
        w.drop_tree(&p("a"));
        assert_eq!(w.dirs.len(), 2);
        w.add_tree(&p("b/extra"));
        assert_eq!(w.dirs.len(), 3);
        assert!(w.wds.contains_key(&p("b/extra")));

        let _ = std::fs::remove_dir_all(&root);
    }
}
