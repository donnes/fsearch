//! Whole-disk file search for macOS and Linux: a fuzzy name index over
//! every entry on disk, kept live from FSEvents (inotify on Linux), plus a
//! trigram content index for text files. `Engine` runs it all in-process; the `fsearch` binary wraps one in
//! a daemon with a JSON-lines socket.

pub mod alloc;
pub mod content;
mod engine;
#[cfg(target_os = "macos")]
mod fsevents;
pub mod index;
#[cfg(target_os = "linux")]
mod inotify;
#[cfg(target_os = "linux")]
use inotify as fsevents;
pub mod live;
pub mod query;
pub mod sys;
pub mod walk;

pub use content::{Case, FileMatches, Grep, GrepResult, Hit};
pub use engine::{Engine, Found, Options, Status, default_dir, gated, has_full_disk_access, no_materialize};
pub use query::{GrepMode, Query};
