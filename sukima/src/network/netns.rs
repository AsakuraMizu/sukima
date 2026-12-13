//! Synchronous socket creation in a pre-existing Linux network namespace.

use std::{
    fs::File,
    io,
    os::fd::AsRawFd,
    path::{Component, Path},
};

use anyhow::Context as _;
use socket2::{Domain, Protocol, Socket, Type};

pub(super) struct Namespace {
    target: File,
    original: File,
}

impl Namespace {
    pub(super) fn open(name: &Path) -> anyhow::Result<Self> {
        let path = if name.is_absolute() {
            name.to_owned()
        } else if matches!(
            name.components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        ) {
            Path::new("/run/netns").join(name)
        } else {
            anyhow::bail!(
                "expected a namespace name or absolute path, got {}",
                name.display()
            );
        };
        Ok(Self {
            target: File::open(&path)
                .with_context(|| format!("open network namespace {}", path.display()))?,
            original: File::open("/proc/thread-self/ns/net")?,
        })
    }

    pub(super) fn socket(&self, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        // The single-threaded runtime stays in its original namespace except
        // for this synchronous socket(2). Restore it even if creation fails.
        enter(&self.target)?;
        let socket = Socket::new(Domain::IPV4, kind, Some(protocol));
        if let Err(error) = enter(&self.original) {
            eprintln!("cannot restore original network namespace: {error}");
            std::process::abort();
        }
        socket
    }
}

fn enter(ns: &File) -> io::Result<()> {
    // SAFETY: ns owns a live descriptor throughout the syscall.
    if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
