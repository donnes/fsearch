//! Parallel whole-disk enumeration. Directories fan out over a rayon pool;
//! each is listed by the platform's sibling module (`macos`, `linux`,
//! `windows`), which also decides which mount points are crossed.

use rayon::Scope;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "linux")]
pub(crate) use linux::subdirs;
#[cfg(target_os = "macos")]
use macos as platform;
pub use platform::is_mount;
#[cfg(unix)]
pub(crate) use unix::NOFOLLOW;
#[cfg(unix)]
pub(crate) use unix::denied;
#[cfg(unix)]
use unix::{Dir, entry_count, list};
#[cfg(windows)]
use windows as platform;
#[cfg(windows)]
pub(crate) use windows::denied;
#[cfg(windows)]
pub(crate) use windows::local_drives;
#[cfg(windows)]
use windows::{Dir, entry_count, list};

pub const NONE: u32 = u32::MAX;

/// Folders never to open: consent-gated ones when the daemon runs without
/// Full Disk Access (opening one pops a privacy prompt and blocks the call
/// until someone answers it). `LAZY` folders are indexed but their
/// changes applied in batches; `SKIP` ones are never opened.
pub static SKIP: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();

/// Churn folders whose contents are indexed like everything else, but
/// whose changes batch until quiet (see `LazyDirs` and engine's `Lazy`).
/// `~` is the user's home.
#[cfg(target_os = "macos")]
#[rustfmt::skip]
const LAZY_PREFIXES: &[&str] = &[
    "~/.cache", "~/Library/Caches", "~/Library/Logs", "~/.Trash", "~/.npm",
    "~/.cargo/registry", "~/.gradle/caches",
    "~/Library/Developer/Xcode/DerivedData", "~/Library/Developer/CoreSimulator",
    "/private/var", "/private/tmp", "/Library/Caches",
];

/// Their Linux counterparts: XDG's cache, state and Trash folders, and the
/// system's /var and /tmp.
#[cfg(target_os = "linux")]
#[rustfmt::skip]
const LAZY_PREFIXES: &[&str] = &[
    "~/.cache", "~/.local/state", "~/.local/share/Trash", "~/.npm",
    "~/.cargo/registry", "~/.gradle/caches",
    "/var", "/tmp",
];

/// Their Windows counterparts: the user's and the system's temp folders,
/// the browser and package caches, and Windows Update's downloads.
#[cfg(windows)]
#[rustfmt::skip]
const LAZY_PREFIXES: &[&str] = &[
    "~/AppData/Local/Temp", "~/AppData/Local/Microsoft/Windows/INetCache", "~/AppData/Local/npm-cache",
    "~/.cargo/registry", "~/.gradle/caches",
    "/C:/Windows/Temp", "/C:/Windows/SoftwareDistribution", "/C:/$Recycle.Bin",
];

/// Folder names lazy wherever they appear. (.git is deliberately not one:
/// its contents feed git status refreshes and info/exclude lookups.)
const LAZY_NAMES: &[&str] = &["node_modules", "__pycache__"];

/// A folder holding a regular file with this name declares itself a cache
/// (cargo writes one into target/): lazy wherever it is.
const CACHE_TAG: &[u8] = b"CACHEDIR.TAG";

/// The folders whose changes are applied lazily, learned from the
/// defaults and from CACHEDIR.TAG files found while crawling.
/// FSEARCH_NO_LAZY turns the defaults off.
pub static LAZY: std::sync::OnceLock<LazyDirs> = std::sync::OnceLock::new();

pub struct LazyDirs {
    /// Absolute paths (normalized, no trailing '/').
    prefixes: Vec<Vec<u8>>,
    /// Basenames lazy wherever they appear ("node_modules").
    names: Vec<Vec<u8>>,
    /// Folders found holding a CACHEDIR.TAG, in crawl or live listings.
    pub cachedir: RwLock<HashSet<Vec<u8>>>,
    /// What `cachedir` held after its last prune.
    kept: AtomicUsize,
    /// CACHEDIR.TAG marking is on (off with the defaults).
    cache_dirs: bool,
}

/// The set is not pruned on growth below twice this.
const PRUNE_MIN: usize = 1024;

/// `p` as an absolute normalized path: `~` and bare names are home-relative.
pub(crate) fn expand(p: &[u8], home: &[u8]) -> Vec<u8> {
    let p = match p.strip_prefix(b"~") {
        Some(rest) => [home, rest].concat(),
        None if p.starts_with(b"/") => p.to_vec(),
        None => crate::live::join(home, p),
    };
    crate::live::normalize(&p)
}

impl LazyDirs {
    /// The lazy set: the defaults above, unless `no_lazy` (FSEARCH_NO_LAZY).
    pub fn build(home: &[u8], no_lazy: bool) -> LazyDirs {
        LazyDirs {
            prefixes: if no_lazy { Vec::new() } else { LAZY_PREFIXES.iter().map(|p| expand(p.as_bytes(), home)).collect() },
            names: if no_lazy { Vec::new() } else { LAZY_NAMES.iter().map(|n| n.as_bytes().to_vec()).collect() },
            cachedir: RwLock::new(HashSet::new()),
            kept: AtomicUsize::new(0),
            cache_dirs: !no_lazy,
        }
    }

    /// Anything lazy at all: if not, LAZY stays unset.
    pub fn used(&self) -> bool {
        !self.prefixes.is_empty() || !self.names.is_empty() || self.cache_dirs
    }

    /// Learn the CACHEDIR.TAG folders `idx` already holds: a restart loads
    /// an index rather than crawling, and listings are the only other way
    /// a tagged folder is learned.
    pub fn seed(&self, idx: &crate::index::Index) {
        if self.cache_dirs {
            self.cachedir.write().unwrap().extend(idx.holding(CACHE_TAG));
        }
    }

    /// Remember a tagged folder. A folder deleted whole is never listed to
    /// be forgotten, and compaction may be far off: once the set has
    /// doubled since the last prune it prunes itself.
    fn learn(&self, path: &[u8]) {
        let n = {
            let mut set = self.cachedir.write().unwrap();
            set.insert(path.to_vec());
            set.len()
        };
        if n > 2 * self.kept.load(Ordering::Relaxed).max(PRUNE_MIN) {
            self.prune();
        }
    }

    /// Forget CACHEDIR dirs whose tag file is gone: a folder that lost its
    /// tag (or was deleted) stops being a lazy unit. Costly — compaction
    /// calls this, and `learn` as the set doubles.
    pub fn prune(&self) {
        let mut set = self.cachedir.write().unwrap();
        set.retain(|p| {
            let tag = [p.as_slice(), b"/", CACHE_TAG].concat();
            std::fs::symlink_metadata(crate::sys::os_path(&tag)).is_ok_and(|m| m.is_file())
        });
        self.kept.store(set.len(), Ordering::Relaxed);
    }

    /// Does everything under `dir` belong to `dir`'s own unit (a
    /// node_modules, a CACHEDIR.TAG folder, a folder right in a lazy
    /// prefix)?
    #[cfg(target_os = "linux")]
    pub(crate) fn seals(&self, dir: &[u8]) -> bool {
        self.unit(dir) == Some(dir.len()) && self.unit(&crate::live::join(dir, b"x")) == Some(dir.len())
    }

    /// The unit a lazy path's changes batch under, as its length within
    /// `path`: a lazy prefix plus one more component (the prefix itself
    /// when the event is on it), else the topmost lazy-name or CACHEDIR
    /// dir on the path.
    pub fn unit(&self, path: &[u8]) -> Option<usize> {
        for p in &self.prefixes {
            if path.starts_with(p.as_slice()) && (path.len() == p.len() || path[p.len()] == b'/') {
                if path.len() == p.len() {
                    return Some(p.len());
                }
                let r = &path[p.len() + 1..];
                return Some(match r.iter().position(|&b| b == b'/') {
                    Some(i) => p.len() + 1 + i,
                    None => path.len(),
                });
            }
        }
        let set = self.cachedir.read().unwrap();
        let mut i = 0usize;
        while i < path.len() {
            let start = if path[i] == b'/' { i + 1 } else { i };
            if start >= path.len() {
                break;
            }
            let end = path[start..].iter().position(|&b| b == b'/').map_or(path.len(), |p| start + p);
            if self.names.iter().any(|n| &path[start..end] == n.as_slice()) || (!set.is_empty() && set.contains(&path[..end])) {
                return Some(end);
            }
            i = end;
        }
        None
    }
}

/// Folders a scan was refused (EPERM): without Full Disk Access macOS also
/// silently denies some, like ~/Library/Mail. Recorded only while paths are
/// tracked, i.e. while SKIP is set.
pub static DENIED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Entries the first run's whole-disk crawl has listed so far.
pub static LISTED: AtomicUsize = AtomicUsize::new(0);

/// Work a search is waiting on (listing or reading one folder): while any
/// runs, background work (the whole-disk crawl, content builds) waits in
/// `yield_to_searches`, so the search gets the cores and the kernel to
/// itself (they are bound by the same per-file kernel costs).
static HOLD: AtomicUsize = AtomicUsize::new(0);

/// Holds background work off while it lives (see `HOLD`).
pub struct Hold(());

impl Hold {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Hold {
        HOLD.fetch_add(1, Ordering::Relaxed);
        Hold(())
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        HOLD.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Background work's turn: wait while a `Hold` lives, but at most 2 s, so
/// searches back to back never stall it for good.
pub fn yield_to_searches() {
    let t = std::time::Instant::now();
    while HOLD.load(Ordering::Relaxed) > 0 && t.elapsed() < std::time::Duration::from_secs(2) {
        std::thread::sleep(std::time::Duration::from_micros(500));
    }
}

pub fn blocked(path: &[u8]) -> bool {
    SKIP.get().is_some_and(|s| s.iter().any(|s| path.starts_with(s.as_slice()) && (path.len() == s.len() || path[s.len()] == b'/')))
}

/// A folder holding a regular file named CACHEDIR.TAG is a cache wherever
/// it sits: remember it so its changes are applied lazily — and forget it
/// the day a listing of it no longer holds the tag.
fn learn_cachedir(path: Option<&[u8]>, l: &Listing) {
    if !LAZY.get().is_some_and(|s| s.cache_dirs) {
        return;
    }
    let tagged =
        l.ents.iter().any(|e| e.kind & 3 == KIND_FILE && &l.names[e.name_off as usize..e.name_off as usize + e.name_len as usize] == CACHE_TAG);
    let Some(p) = path else { return };
    let set = &LAZY.get().unwrap().cachedir;
    if tagged {
        LAZY.get().unwrap().learn(p);
    } else if set.read().unwrap().contains(p) {
        set.write().unwrap().remove(p);
    }
}

pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;
pub const KIND_LINK: u8 = 2;
pub const KIND_OTHER: u8 = 3;

/// Entry flag bit: UF_HIDDEN set by the Finder.
pub const FLAG_HIDDEN: u8 = 1 << 2;
/// Directory that is a mount point we did not descend into.
pub const FLAG_MOUNT: u8 = 1 << 3;
/// Only while a listing is parsed: a directory its parent reports empty.
/// Firmlinks report 0 too (their entries live on the data volume), so they
/// never get it; grafts (MobileAsset images) do, so `finish_dir` checks.
const MAYBE_EMPTY: u8 = 1 << 7;

#[derive(Clone, Copy)]
pub struct RawEnt {
    pub name_off: u32,
    pub name_len: u16,
    /// kind in the low 2 bits, FLAG_* above.
    pub kind: u8,
    pub size: u64,
    pub mtime: u32,
    /// Temp id of the listing for this directory, or NONE.
    pub child: u32,
}

#[derive(Default)]
pub struct Listing {
    pub id: u32,
    pub names: Vec<u8>,
    pub ents: Vec<RawEnt>,
}

struct Ctx {
    next_id: AtomicU32,
    out: Vec<Mutex<Vec<Listing>>>,
    /// The whole-disk crawl: counts LISTED, yields to searches.
    disk: bool,
}

/// Scan `root` recursively. Listing id 0 is `root` itself.
pub fn scan(root: &[u8], threads: usize) -> Vec<Listing> {
    scan_with(root, threads, false)
}

/// The first run's crawl of the whole disk (see `LISTED`, `HOLD`).
pub fn scan_disk(threads: usize) -> Vec<Listing> {
    scan_with(b"/", threads, true)
}

fn scan_with(root: &[u8], threads: usize, disk: bool) -> Vec<Listing> {
    #[cfg(unix)]
    unix::raise_fd_limit();
    let mut dir = if blocked(root) { None } else { Dir::open(root).ok() };
    // Paths are only tracked when there is something to skip or to learn
    // (a CACHEDIR.TAG needs its folder's path).
    let path = (SKIP.get().is_some() || LAZY.get().is_some()).then(|| root.to_vec());
    let mut l = Listing { id: 0, names: Vec::new(), ents: Vec::new() };
    if let Some(d) = &mut dir {
        if disk {
            yield_to_searches();
        }
        list(d, &mut l);
        learn_cachedir(path.as_deref(), &l);
    }
    // A folder holding no folder (most new ones) needs no pool: its threads
    // cost ~120 us of CPU a scan, most of what a burst of new folders costs.
    if !l.ents.iter().any(|e| e.kind & 3 == KIND_DIR && e.kind & FLAG_MOUNT == 0) {
        for e in &mut l.ents {
            e.kind &= !MAYBE_EMPTY;
        }
        if disk {
            LISTED.fetch_add(l.ents.len(), Ordering::Relaxed);
        }
        return vec![l];
    }
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).start_handler(|_| crate::no_materialize()).build().unwrap();
    let ctx = Ctx { next_id: AtomicU32::new(1), out: (0..threads + 1).map(|_| Mutex::new(Vec::new())).collect(), disk };
    pool.scope(|s| descend(s, dir, path, l, &ctx));
    let parts: Vec<Vec<Listing>> = ctx.out.into_iter().map(|m| m.into_inner().unwrap()).collect();
    let mut out = Vec::with_capacity(parts.iter().map(Vec::len).sum());
    for p in parts {
        out.extend(p);
    }
    out
}

/// List a single directory (no recursion). Subdirectories come back with
/// `child == NONE`. Used by the live updater.
pub fn list_one(path: &[u8]) -> Option<Listing> {
    if blocked(path) {
        return None;
    }
    let mut l = Listing { id: 0, names: Vec::new(), ents: Vec::new() };
    if !list_into(path, &mut l) {
        // Gone, or no longer a folder: it holds no tag now.
        learn_cachedir(Some(path), &Listing::default());
        return None;
    }
    learn_cachedir(Some(path), &l);
    for e in &mut l.ents {
        e.kind &= !MAYBE_EMPTY;
    }
    Some(l)
}

// Children are opened relative to the parent (openat() on Unix), so paths
// never get rebuilt and PATH_MAX never bites. Measured on this Mac: open() +
// close() is ~19us per directory (two Endpoint Security clients tax every
// open), getattrlistbulk ~14us; past ~8 threads the kernel side stops scaling.
// 18% of directories are empty: those the parent's listing already says
// so (rechecked with one lookup) are never opened.
fn finish_dir<'s>(s: &Scope<'s>, mut dir: Option<Dir>, mut path: Option<Vec<u8>>, mut id: u32, ctx: &'s Ctx) {
    loop {
        let mut l = Listing { id, names: Vec::new(), ents: Vec::new() };
        let Some(mut d) = dir else {
            push(l, ctx);
            return;
        };
        if ctx.disk {
            yield_to_searches();
        }
        list(&mut d, &mut l);
        learn_cachedir(path.as_deref(), &l);
        match descend_step(s, Some(d), path, l, ctx) {
            Some((next_dir, next_path, next_id)) => {
                dir = next_dir;
                path = next_path;
                id = next_id;
            }
            None => return,
        }
    }
}

/// Push `l`, the listing of `dir`, and scan its folders.
fn descend<'s>(s: &Scope<'s>, dir: Option<Dir>, path: Option<Vec<u8>>, l: Listing, ctx: &'s Ctx) {
    if let Some((next_dir, next_path, next_id)) = descend_step(s, dir, path, l, ctx) {
        finish_dir(s, next_dir, next_path, next_id, ctx);
    }
}

fn open_child(parent: Option<&Dir>, name: &[u8], path: Option<&Vec<u8>>) -> Option<Dir> {
    match parent?.child(name) {
        Ok(d) => Some(d),
        Err(e) => {
            if denied(&e)
                && let Some(p) = path
            {
                DENIED.lock().unwrap().push(p.clone());
            }
            None
        }
    }
}

/// A child folder to open: its name, listing id and path (when tracked).
type Kid = (Vec<u8>, u32, Option<Vec<u8>>);

/// Push `l`, spawn all but one child directory, and return the last child to
/// process inline (avoiding `Arc` and task spawn for leaf and single-child dirs).
fn descend_step<'s>(
    s: &Scope<'s>,
    dir: Option<Dir>,
    path: Option<Vec<u8>>,
    mut l: Listing,
    ctx: &'s Ctx,
) -> Option<(Option<Dir>, Option<Vec<u8>>, u32)> {
    let mut kids: Vec<Kid> = Vec::new();
    let mut empty = Vec::new();
    for e in l.ents.iter_mut() {
        let maybe_empty = e.kind & MAYBE_EMPTY != 0;
        e.kind &= !MAYBE_EMPTY;
        if e.kind & 3 == KIND_DIR && e.kind & FLAG_MOUNT == 0 {
            let name = &l.names[e.name_off as usize..e.name_off as usize + e.name_len as usize];
            let child_path = path.as_ref().map(|p| crate::live::join(p, name));
            if child_path.as_deref().is_some_and(blocked) {
                continue;
            }
            e.child = ctx.next_id.fetch_add(1, Ordering::Relaxed);
            // (With paths tracked, opening is how refusals get recorded.)
            if maybe_empty && child_path.is_none() && dir.as_ref().and_then(|d| entry_count(d, name)) == Some(0) {
                empty.push(e.child);
            } else {
                kids.push((name.to_vec(), e.child, child_path));
            }
        }
    }
    push(l, ctx);
    for id in empty {
        push(Listing { id, names: Vec::new(), ents: Vec::new() }, ctx);
    }
    let (last_name, last_cid, last_path) = kids.pop()?;
    if kids.is_empty() {
        let child = open_child(dir.as_ref(), &last_name, last_path.as_ref());
        return Some((child, last_path, last_cid));
    }
    let me = std::sync::Arc::new(dir);
    for (name, cid, child_path) in kids {
        let parent = me.clone();
        s.spawn(move |s| {
            let child = open_child((*parent).as_ref(), &name, child_path.as_ref());
            drop(parent);
            finish_dir(s, child, child_path, cid, ctx);
        });
    }
    let child = open_child((*me).as_ref(), &last_name, last_path.as_ref());
    drop(me);
    Some((child, last_path, last_cid))
}

fn push(l: Listing, ctx: &Ctx) {
    if ctx.disk {
        LISTED.fetch_add(l.ents.len(), Ordering::Relaxed);
    }
    let slot = rayon::current_thread_index().unwrap_or(ctx.out.len() - 1);
    ctx.out[slot].lock().unwrap().push(l);
}

/// Returns false if the directory could not be opened.
fn list_into(path: &[u8], l: &mut Listing) -> bool {
    let Ok(mut d) = Dir::open(path) else { return false };
    list(&mut d, l);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Lazy units: a lazy prefix plus one component (the prefix itself
    /// when the event is on it), the topmost lazy-name or CACHEDIR dir,
    /// and nothing at all for ordinary paths.
    #[test]
    fn lazy_units() {
        let s = LazyDirs::build(b"/home/u", false);
        fn unit<'a>(s: &LazyDirs, p: &'a [u8]) -> Option<&'a [u8]> {
            s.unit(p).map(|n| &p[..n])
        }
        // The system's churn folder.
        let var: &[u8] = if cfg!(target_os = "macos") {
            b"/private/var"
        } else if cfg!(windows) {
            b"/C:/Windows/Temp"
        } else {
            b"/var"
        };
        let at = |p: &str| [var, p.as_bytes()].concat();
        assert_eq!(unit(&s, &at("/folders/zz/x")), Some(&at("/folders")[..]));
        assert_eq!(unit(&s, var), Some(var));
        // A cache in home.
        let cache: &[u8] = if cfg!(windows) { b"/home/u/AppData/Local/Temp" } else { b"/home/u/.cache" };
        let cached = |p: &str| [cache, p.as_bytes()].concat();
        assert_eq!(unit(&s, &cached("/foo/deep")), Some(&cached("/foo")[..]));
        assert_eq!(unit(&s, b"/a/b/node_modules/c/d"), Some(&b"/a/b/node_modules"[..]));
        assert_eq!(unit(&s, b"/a/b/node_modules"), Some(&b"/a/b/node_modules"[..]));
        assert_eq!(unit(&s, b"/x/__pycache__/m"), Some(&b"/x/__pycache__"[..]));
        // .git is not lazy: git status refreshes read its entries.
        assert_eq!(unit(&s, b"/a/b/.git/x"), None);
        assert!(unit(&s, b"/usr/lib").is_none() && unit(&s, b"/home/u/Documents/x").is_none());
        // A name inside a lazy prefix: the prefix unit (topmost) wins.
        assert_eq!(unit(&s, &at("/x/node_modules/y")), Some(&at("/x")[..]));
        // A name nested in a name: the outer one is the unit.
        assert_eq!(unit(&s, b"/a/node_modules/x/node_modules/y"), Some(&b"/a/node_modules"[..]));
        // A learned CACHEDIR dir, and the topmost one of two.
        s.cachedir.write().unwrap().insert(b"/cc/target".to_vec());
        s.cachedir.write().unwrap().insert(b"/cc/target/inner".to_vec());
        assert_eq!(unit(&s, b"/cc/target/deep/d"), Some(&b"/cc/target"[..]));
        assert_eq!(unit(&s, b"/cc/target"), Some(&b"/cc/target"[..]));
        assert_eq!(unit(&s, b"/cc/other"), None);
        // FSEARCH_NO_LAZY: nothing is lazy.
        let s = LazyDirs::build(b"/home/u", true);
        assert!(!s.used() && s.unit(b"/home/u/.cache/x").is_none() && s.unit(b"/a/node_modules/x").is_none());
    }

    /// A scan over a temp tree: CACHEDIR.TAG and node_modules children
    /// are indexed (nothing is skipped), and the tagged folder is learned.
    #[test]
    fn lazy_dirs_index_their_children() {
        // Under the ignored target/, not the temp dir: /var is a symlink
        // (O_NOFOLLOW_ANY refuses it) and /private/var a lazy prefix.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("cache/deep")).unwrap();
        std::fs::write(root.join("cache/CACHEDIR.TAG"), b"tag").unwrap();
        std::fs::write(root.join("cache/deep/f.rs"), b"x").unwrap();
        std::fs::create_dir_all(root.join("proj/node_modules/pkg")).unwrap();
        std::fs::write(root.join("proj/node_modules/pkg/index.js"), b"x").unwrap();
        std::fs::write(root.join("proj/app.rs"), b"x").unwrap();
        // SKIP/LAZY are per-process OnceLocks; this config also carries
        // the engine tests' prefix so whichever set wins keeps theirs.
        let _ = SKIP.set(vec![b"/nonexistent-fsearch-skip".to_vec()]);
        let _ = LAZY.set(LazyDirs::build(b"/h", false));
        let r = root.to_str().unwrap().as_bytes();
        let ls = scan(r, 2);
        let mut paths = Vec::new();
        crate::live::for_each_path(&ls, r, |p, _| paths.push(p));
        let has = |suffix: &[u8]| paths.iter().any(|p| p.ends_with(suffix));
        assert!(has(b"/CACHEDIR.TAG") && has(b"/deep") && has(b"/index.js") && has(b"/app.rs"));
        // The tagged folder was learned: paths beneath it are lazy, in its
        // unit or in target/'s, which holds cargo's own CACHEDIR.TAG and is
        // learned once any test lists it.
        let tagged = [r, b"/cache"].concat();
        assert!(LAZY.get().unwrap().cachedir.read().unwrap().contains(&tagged.to_vec()));
        let unit = LAZY.get().unwrap().unit(&[tagged.as_slice(), b"/x"].concat());
        assert!(unit.is_some_and(|n| n == tagged.len() || tagged.get(..n).is_some_and(|p| p.ends_with(b"/target"))), "{unit:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A restart loads an index rather than crawling: the folders it holds
    /// a CACHEDIR.TAG file in are cache dirs from the start (a folder
    /// merely named so is not).
    #[test]
    fn cachedir_is_seeded_from_an_index() {
        let ent = |off: usize, len: usize, kind, child| RawEnt { name_off: off as u32, name_len: len as u16, kind, size: 0, mtime: 0, child };
        let tag = CACHE_TAG.len();
        let ls = vec![
            Listing { id: 0, names: b"pq".to_vec(), ents: vec![ent(0, 1, KIND_DIR, 1), ent(1, 1, KIND_DIR, 2)] },
            Listing { id: 1, names: b"target".to_vec(), ents: vec![ent(0, 6, KIND_DIR, 3)] },
            Listing { id: 2, names: CACHE_TAG.to_vec(), ents: vec![ent(0, tag, KIND_DIR, 4)] },
            Listing { id: 3, names: [CACHE_TAG, b"debug"].concat(), ents: vec![ent(0, tag, KIND_FILE, NONE), ent(tag, 5, KIND_DIR, 5)] },
            Listing { id: 4, ..Default::default() },
            Listing { id: 5, ..Default::default() },
        ];
        let s = LazyDirs::build(b"/h", false);
        s.seed(&crate::index::Index::build(ls, 0, 0, b"/h"));
        assert_eq!(*s.cachedir.read().unwrap(), HashSet::from([b"/p/target".to_vec()]));
        assert_eq!(s.unit(b"/p/target/debug/x"), Some(b"/p/target".len()));
        assert_eq!(s.unit(b"/q/CACHEDIR.TAG/x"), None);
        // With the defaults off, nothing is learned.
        let s = LazyDirs::build(b"/h", true);
        s.seed(&crate::index::Index::build(
            vec![Listing { id: 0, names: CACHE_TAG.to_vec(), ents: vec![ent(0, tag, KIND_FILE, NONE)] }],
            0,
            0,
            b"/h",
        ));
        assert!(s.cachedir.read().unwrap().is_empty());
    }

    /// A tagged folder that is gone (a failed listing) is forgotten at
    /// once, rather than kept until a compaction prunes it.
    #[test]
    fn cachedir_gone_is_forgotten() {
        let _ = LAZY.set(LazyDirs::build(b"/h", false));
        let gone = b"/nonexistent-fsearch-cachedir".to_vec();
        LAZY.get().unwrap().cachedir.write().unwrap().insert(gone.clone());
        assert!(list_one(&gone).is_none());
        assert!(!LAZY.get().unwrap().cachedir.read().unwrap().contains(&gone));
    }

    /// Tagged folders deleted whole (their parent's listing alone says so)
    /// are never listed to be forgotten: unique ones created and deleted
    /// over and over, with compaction far off, may not pile up for good.
    #[test]
    fn cachedir_set_stays_bounded() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("CACHEDIR.TAG"), b"tag").unwrap();
        let s = LazyDirs::build(b"/h", false);
        s.learn(root.to_str().unwrap().as_bytes());
        for i in 0..5000 {
            s.learn(format!("/nonexistent-fsearch-bound/{i}").as_bytes());
        }
        let (n, kept) = (s.cachedir.read().unwrap().len(), s.cachedir.read().unwrap().contains(root.to_str().unwrap().as_bytes()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(n <= 2048, "{n} folders held, nearly all gone");
        assert!(kept, "a tagged folder that is there was forgotten");
    }

    /// A folder whose listing loses its CACHEDIR.TAG is forgotten (and one
    /// that gains it is learned); `prune` drops tags gone from disk.
    #[test]
    fn cachedir_is_forgotten() {
        let s = LazyDirs::build(b"/h", false);
        let mut l = Listing {
            id: 0,
            names: b"CACHEDIR.TAG".to_vec(),
            ents: vec![RawEnt { name_off: 0, name_len: 12, kind: KIND_FILE, size: 0, mtime: 0, child: NONE }],
        };
        // Learned when the tag is listed, forgotten when it isn't.
        let _ = LAZY.set(LazyDirs::build(b"/h", false));
        learn_cachedir(Some(b"/x"), &l);
        assert!(LAZY.get().unwrap().cachedir.read().unwrap().contains(b"/x".as_slice()));
        l.ents.clear();
        learn_cachedir(Some(b"/x"), &l);
        assert!(!LAZY.get().unwrap().cachedir.read().unwrap().contains(b"/x".as_slice()));
        // prune() keeps a tag that exists and drops one that is gone.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("CACHEDIR.TAG"), b"tag").unwrap();
        let p = root.to_str().unwrap().as_bytes().to_vec();
        s.cachedir.write().unwrap().insert(p.clone());
        s.cachedir.write().unwrap().insert(b"/gone".to_vec());
        s.prune();
        {
            let set = s.cachedir.read().unwrap();
            assert!(set.contains(&p) && !set.contains(b"/gone".as_slice()));
        }
        std::fs::remove_file(root.join("CACHEDIR.TAG")).unwrap();
        s.prune();
        assert!(s.cachedir.read().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
