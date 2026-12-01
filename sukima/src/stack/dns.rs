//! Name resolution: the static table first, then sukima's own DNS servers. The
//! host's resolver configuration is never consulted.

use std::{future::poll_fn, io, net::Ipv4Addr, task::Poll};

use smoltcp::{
    socket::dns,
    wire::{DnsQueryType, IpAddress},
};

use super::Net;

pub(super) fn socket(servers: &[Ipv4Addr]) -> dns::Socket<'static> {
    let servers: Vec<IpAddress> = servers.iter().map(|&a| a.into()).collect();
    dns::Socket::new(&servers, vec![])
}

impl Net {
    pub(super) async fn resolve(&self, host: &str) -> io::Result<Ipv4Addr> {
        if let Ok(addr) = host.parse() {
            return Ok(addr);
        }
        let handle = {
            let mut stack = self.stack.borrow_mut();
            let stack = &mut *stack;
            if let Some(&addr) = stack.hosts.get(host) {
                return Ok(addr);
            }
            let dns = stack.sockets.get_mut::<dns::Socket>(stack.dns);
            dns.start_query(stack.iface.context(), host, DnsQueryType::A)
                .map_err(|e| io::Error::other(format!("resolve {host}: {e}")))?
        };
        let mut query = Query {
            net: self,
            handle,
            done: false,
        };
        self.kick();
        let addrs = poll_fn(|cx| {
            let mut stack = self.stack.borrow_mut();
            let stack = &mut *stack;
            let dns = stack.sockets.get_mut::<dns::Socket>(stack.dns);
            match dns.get_query_result(handle) {
                Err(dns::GetQueryResultError::Pending) => {
                    dns.register_query_waker(handle, cx.waker());
                    Poll::Pending
                }
                result => {
                    query.done = true;
                    Poll::Ready(result)
                }
            }
        })
        .await
        .map_err(|e| io::Error::other(format!("resolve {host}: {e}")))?;
        addrs
            .first()
            .map(|&IpAddress::Ipv4(a)| a)
            .ok_or_else(|| io::Error::other(format!("resolve {host}: no A record")))
    }
}

/// Frees the query slot when the resolving future is dropped before the query
/// finished.
struct Query<'a> {
    net: &'a Net,
    handle: dns::QueryHandle,
    done: bool,
}

impl Drop for Query<'_> {
    fn drop(&mut self) {
        if !self.done {
            let mut stack = self.net.stack.borrow_mut();
            let stack = &mut *stack;
            stack
                .sockets
                .get_mut::<dns::Socket>(stack.dns)
                .cancel_query(self.handle);
        }
    }
}
