//! Synchronous socket creation in a pre-existing Linux network namespace.

use std::{
    fs::File,
    io::{self, Write as _},
    os::fd::AsRawFd,
    path::Path,
};

use anyhow::Context as _;
use socket2::{Domain, Protocol, Socket, Type};

pub(super) struct Namespace {
    target: File,
    original: File,
}

impl Namespace {
    pub(super) fn open(path: &Path) -> anyhow::Result<Self> {
        let ns = Self {
            target: File::open(path)
                .with_context(|| format!("open network namespace {}", path.display()))?,
            original: File::open("/proc/thread-self/ns/net")?,
        };
        // Opening the file alone does not establish that setns is allowed.
        ns.socket(Type::STREAM, Protocol::TCP).with_context(|| {
            format!("create TCP socket in network namespace {}", path.display())
        })?;
        Ok(ns)
    }

    pub(super) fn socket(&self, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        // The single-threaded runtime stays in its original namespace except
        // for this synchronous socket(2). Restore it even if creation fails.
        enter(&self.target)?;
        let socket = Socket::new(Domain::IPV4, kind, Some(protocol));
        if let Err(error) = enter(&self.original) {
            // A failed diagnostic must not panic before we abort.
            let _ = writeln!(
                io::stderr(),
                "cannot restore original network namespace: {error}"
            );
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

#[cfg(test)]
mod tests {
    use super::Namespace;

    #[test]
    fn open_rejects_a_regular_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(Namespace::open(file.path()).is_err());
    }
}
