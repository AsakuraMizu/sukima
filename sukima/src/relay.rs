//! Byte relaying between two connections, for the ingress tunnels and the
//! forwarded ports.

use std::{io, pin::pin, time::Duration};

use compio::{
    io::{
        AsyncRead, AsyncWrite,
        util::{Splittable, copy},
    },
    time,
};
use futures_util::{FutureExt as _, future, select};

/// How long bytes from a connection on sukima's stack may take to reach the
/// other side once the connection is closed: an orderly close keeps its tail,
/// a reset or a vanished peer does not hold the relay forever.
pub const CLOSE_GRACE: Duration = Duration::from_secs(30);

/// Relays bytes both ways between `a` and `b`. A direction that ends shuts
/// down its writer while the other carries on; an error in either drops both
/// connections, so that neither side waits on a peer that is gone.
///
/// `a` is watched with futures from `a_closed`, which resolve once `a`'s
/// connection is closed: a direction that waits on `b` alone would otherwise
/// not notice. While bytes from `b` to `a` may still come, sukima has not
/// closed its side, so `a` closing means it was reset or timed out: the relay
/// fails at once. Bytes from `a` to `b` may still be on their way after an
/// orderly close, so they get `grace` to reach `b` before the relay fails.
pub async fn relay<F: Future<Output = ()>>(
    a: impl Splittable<ReadHalf: AsyncRead, WriteHalf: AsyncWrite>,
    b: impl Splittable<ReadHalf: AsyncRead, WriteHalf: AsyncWrite>,
    a_closed: impl Fn() -> F,
    grace: Duration,
) -> io::Result<()> {
    let (mut a_read, mut a_write) = a.split();
    let (mut b_read, mut b_write) = b.split();
    let a_to_b = async {
        let gone = async {
            a_closed().await;
            time::sleep(grace).await;
        };
        select! {
            result = pin!(copy(&mut a_read, &mut b_write).fuse()) => result,
            () = pin!(gone.fuse()) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the other side took too long to take the rest",
            )),
        }
    };
    let b_to_a = async {
        select! {
            result = pin!(copy(&mut b_read, &mut a_write).fuse()) => result,
            () = pin!(a_closed().fuse()) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection reset",
            )),
        }
    };
    future::try_join(a_to_b, b_to_a).await?;
    Ok(())
}
