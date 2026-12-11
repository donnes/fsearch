#[cfg(unix)]
mod cli;
#[cfg(unix)]
mod frecency;
#[cfg(unix)]
mod git;
#[cfg(unix)]
mod mcp;
#[cfg(unix)]
mod server;

/// See `fsearch::alloc`.
#[global_allocator]
static GLOBAL: fsearch::alloc::Alloc = fsearch::alloc::Alloc;

#[cfg(unix)]
fn main() {
    cli::main()
}

/// The daemon serves a Unix socket: on Windows, fsearch is a library only.
#[cfg(windows)]
fn main() {
    eprintln!("fsearch: the command runs on macOS and Linux; on Windows, use the fsearch library");
    std::process::exit(1);
}
