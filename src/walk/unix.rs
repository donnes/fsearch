//! Folders on macOS and Linux, as file descriptors: a child is opened with
//! openat() relative to its parent, and listed by the platform module.

use super::{Listing, platform};
use std::ffi::CString;

// O_NOFOLLOW only checks the last component of a full path; O_NOFOLLOW_ANY
// refuses a link anywhere in it. It needs macOS 11, so Apple Silicon only.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) const NOFOLLOW: i32 = libc::O_NOFOLLOW_ANY;
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) const NOFOLLOW: i32 = libc::O_NOFOLLOW;

const OPEN_DIR: i32 = libc::O_RDONLY | libc::O_DIRECTORY | NOFOLLOW | libc::O_CLOEXEC;

/// An open folder; dropping it closes it.
pub(super) struct Dir(i32);

impl Dir {
    pub(super) fn open(path: &[u8]) -> std::io::Result<Dir> {
        let c = CString::new(path)?;
        Dir::checked(unsafe { libc::open(c.as_ptr(), OPEN_DIR) })
    }

    pub(super) fn child(&self, name: &[u8]) -> std::io::Result<Dir> {
        let c = CString::new(name)?;
        Dir::checked(unsafe { libc::openat(self.0, c.as_ptr(), OPEN_DIR) })
    }

    fn checked(fd: i32) -> std::io::Result<Dir> {
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(Dir(fd)) }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub(super) fn list(d: &mut Dir, l: &mut Listing) {
    platform::list_fd(d.0, l);
}

pub(super) fn entry_count(d: &Dir, name: &[u8]) -> Option<u32> {
    platform::entry_count(d.0, &CString::new(name).ok()?)
}

/// A refusal the walk records (EPERM: macOS's privacy protections).
pub(crate) fn denied(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::EPERM)
}

pub(super) fn raise_fd_limit() {
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) };
    r.rlim_cur = r.rlim_max.min(65536);
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &r) };
}
