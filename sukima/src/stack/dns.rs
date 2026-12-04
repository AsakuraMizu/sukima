//! DNS over the stack: queries to sukima's own DNS servers. The host's
//! resolver configuration is never consulted.

use std::{future::poll_fn, io, net::Ipv4Addr, task::Poll};

use smoltcp::{
    socket::dns,
    wire::{DnsQueryType, IpAddress},
};

use super::Stack;

impl Stack {
    /// Queries the configured DNS servers for an A record of `host`.
    pub async fn resolve(&self, host: &str) -> io::Result<Ipv4Addr> {
        let handle = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let dns = state.sockets.get_mut::<dns::Socket>(state.dns);
            dns.start_query(state.iface.context(), host, DnsQueryType::A)
                .map_err(|e| io::Error::other(format!("resolve {host}: {e}")))?
        };
        let mut query = Query {
            stack: self,
            handle,
            is_finished: false,
        };
        self.kick();
        let addrs = poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let dns = state.sockets.get_mut::<dns::Socket>(state.dns);
            match dns.get_query_result(handle) {
                Err(dns::GetQueryResultError::Pending) => {
                    dns.register_query_waker(handle, cx.waker());
                    Poll::Pending
                }
                result => {
                    query.is_finished = true;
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
    stack: &'a Stack,
    handle: dns::QueryHandle,
    is_finished: bool,
}

impl Drop for Query<'_> {
    fn drop(&mut self) {
        if !self.is_finished {
            let mut state = self.stack.state.borrow_mut();
            let state = &mut *state;
            state
                .sockets
                .get_mut::<dns::Socket>(state.dns)
                .cancel_query(self.handle);
        }
    }
}

/// Creates the stack's DNS socket, querying `servers`.
pub(super) fn socket(servers: &[Ipv4Addr]) -> dns::Socket<'static> {
    let servers: Vec<IpAddress> = servers.iter().map(|&a| a.into()).collect();
    dns::Socket::new(&servers, vec![])
}
