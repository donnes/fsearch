//! Changes on Linux, in the shape fsevents.rs gives the engine: batches of
//! folder events with ids, from inotify.
//!
//! inotify watches one folder at a time and keeps no history, so:
//! - Every folder under the roots (the user's home) gets a watch, except
//!   inside churn folders (a folder right in a lazy prefix such as
//!   ~/.cache, a node_modules, a folder holding a CACHEDIR.TAG). Those are
//!   watched at their top only, and a change there rescans them whole:
//!   they hold most of a developer's folders, and every watch counts
//!   against fs.inotify.max_user_watches, shared by the user's processes.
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
use crate::walk::{self, LazyDirs};
use rayon::Scope;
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

/// A running stream; dropping it stops it.
pub struct Stream {
    /// Written to stop the reading thread, if one runs.
    stop: Option<Arc<OwnedFd>>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            let one = 1u64;
            unsafe { libc::write(stop.as_raw_fd(), (&raw const one).cast(), 8) };
        }
    }
}

/// Watch the roots (and `ours`, the data dir) from `since`. Returns once
/// every folder is watched; batches of folder events, stamped with `stream`,
/// arrive on `tx` until the returned stream is dropped. A follower (not
/// `owner`) reads them from the owner's journal instead.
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
        return Stream { stop: None };
    };
    let stop = Arc::new(stop);
    let running = Some(stop.clone());
    if owner {
        watch_roots(since, replay, tx, stream, ours, fd, stop);
    } else {
        tail(since, tx, stream, ours, fd, stop);
    }
    Stream { stop: running }
}

fn watch_roots(since: u64, replay: bool, tx: Sender<Vec<Event>>, stream: u32, ours: &[u8], fd: OwnedFd, stop: Arc<OwnedFd>) {
    let roots = ROOTS.get().cloned().unwrap_or_default();
    let mut w = Watches {
        fd,
        dirs: HashMap::new(),
        wds: BTreeMap::new(),
        churn: LazyDirs::build(roots.first().map_or(b"/".as_slice(), Vec::as_slice), false),
    };
    *ERROR.lock().unwrap() = None;
    let t = std::time::Instant::now();
    for root in roots.iter().chain((!roots.iter().any(|r| crate::engine::under(ours, r))).then_some(&ours.to_vec())) {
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
    std::thread::Builder::new().name("fsearch-inotify".into()).spawn(move || w.run(&stop, &tx, stream, journal)).expect("spawn");
}

/// Follow the owner's journal in `ours` from `since`: what it holds past
/// `since` first, then what the owner appends.
fn tail(since: u64, tx: Sender<Vec<Event>>, stream: u32, ours: &[u8], fd: OwnedFd, stop: Arc<OwnedFd>) {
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
        .expect("spawn");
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
    /// The churn folders: the default lazy set, whatever LAZY says.
    churn: LazyDirs,
}

/// A folder tree being watched (see `visit`).
struct Visit<'a> {
    fd: i32,
    churn: &'a LazyDirs,
    found: Mutex<Vec<(Vec<u8>, i32, bool)>>,
    full: AtomicBool,
}

/// Threads for watching a tree: opening and listing its folders scales,
/// adding the watches mostly doesn't.
fn pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| rayon::ThreadPoolBuilder::new().num_threads(8).thread_name(|i| format!("fsearch-watch-{i}")).build().unwrap())
}

/// Watch `path`, then list it for the folders to watch below it: a folder
/// made after the listing is heard by the watch.
fn visit<'s>(s: &Scope<'s>, path: Vec<u8>, v: &'s Visit<'s>) {
    if v.full.load(Ordering::Relaxed) || walk::blocked(&path) {
        return;
    }
    let Ok(c) = CString::new(path.as_slice()) else { return };
    let wd = unsafe { libc::inotify_add_watch(v.fd, c.as_ptr(), MASK) };
    if wd < 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSPC) {
            v.full.store(true, Ordering::Relaxed);
        }
        return;
    }
    let dir = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    let (kids, tagged) = if dir >= 0 {
        let r = walk::subdirs(dir);
        unsafe { libc::close(dir) };
        r
    } else {
        (Vec::new(), false)
    };
    let sealed = tagged || v.churn.seals(&path);
    if !sealed {
        for k in kids {
            let p = join(&path, k.to_bytes());
            s.spawn(move |s| visit(s, p, v));
        }
    }
    v.found.lock().unwrap().push((path, wd, sealed));
}

impl Watches {
    /// Watch `root` and the folders below it.
    fn add_tree(&mut self, root: &[u8]) {
        let v = Visit { fd: self.fd.as_raw_fd(), churn: &self.churn, found: Mutex::new(Vec::new()), full: AtomicBool::new(false) };
        pool().scope(|s| visit(s, root.to_vec(), &v));
        for (path, wd, sealed) in v.found.into_inner().unwrap() {
            self.wds.insert(path.clone(), wd);
            self.dirs.insert(wd, (path, sealed));
        }
        if v.full.into_inner() {
            let limit = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches").unwrap_or_default();
            let e = format!(
                "inotify's watch limit (fs.inotify.max_user_watches = {}) is reached: {} folders are watched, and changes in the others show only after a restart",
                limit.trim(),
                self.dirs.len()
            );
            let mut err = ERROR.lock().unwrap();
            if err.is_none() {
                log(&e);
            }
            *err = Some(e);
        }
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
}
