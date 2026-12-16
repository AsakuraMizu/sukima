//! Socket creation and device validation for a Linux VRF master.

use std::io;

use anyhow::Context as _;
use socket2::{Domain, Protocol, Socket, Type};

pub(super) struct Vrf {
    name: String,
    index: u32,
}

impl Vrf {
    pub(super) fn open(name: &str) -> anyhow::Result<Self> {
        let index = check_vrf(name).with_context(|| format!("validate VRF master {name:?}"))?;
        Ok(Self {
            name: name.to_owned(),
            index,
        })
    }

    pub(super) fn socket(&self, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
        let name = &self.name;
        socket
            .bind_device(Some(name.as_bytes()))
            .map_err(|e| io::Error::new(e.kind(), format!("bind to VRF {name}: {e}")))?;
        // A replacement interface can reuse both the name and the index.
        // Check the bound socket and the current link kind before sending.
        if socket.device_index_v4()?.map(|i| i.get()) != Some(self.index)
            || check_vrf(name).map_err(io::Error::other)? != self.index
        {
            return Err(io::Error::other(format!(
                "VRF {name} changed since startup"
            )));
        }
        Ok(socket)
    }
}

/// SO_BINDTODEVICE accepts ordinary interfaces too. Ask the kernel for the
/// link kind before accepting a device as a VRF master.
fn check_vrf(name: &str) -> anyhow::Result<u32> {
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{
        RouteNetlinkMessage,
        link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage},
    };
    use netlink_sys::{SocketAddr, protocols::NETLINK_ROUTE};

    let mut link = LinkMessage::default();
    link.attributes.push(LinkAttribute::IfName(name.to_owned()));
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
    request.header.flags = NLM_F_REQUEST;
    request.finalize();
    let mut buf = vec![0; request.buffer_len()];
    request.serialize(&mut buf);
    let socket = netlink_sys::Socket::new(NETLINK_ROUTE)?;
    socket.send_to(&buf, &SocketAddr::new(0, 0), 0)?;
    let (reply, sender) = socket.recv_from_full()?;
    anyhow::ensure!(sender.port_number() == 0, "unexpected netlink sender");
    let link = match NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply)?.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => link,
        NetlinkPayload::Error(error) => return Err(error.to_io().into()),
        _ => anyhow::bail!("unexpected response to RTM_GETLINK"),
    };
    let is_vrf = link.attributes.iter().any(|attr| {
        matches!(attr, LinkAttribute::LinkInfo(info) if info.contains(&LinkInfo::Kind(InfoKind::Vrf)))
    });
    anyhow::ensure!(is_vrf, "{name} is not a VRF master");
    Ok(link.header.index)
}

#[cfg(test)]
mod tests {
    use super::check_vrf;

    #[test]
    fn rejects_an_ordinary_interface_as_a_vrf_master() {
        let error = check_vrf("lo").unwrap_err();
        assert!(error.to_string().contains("not a VRF master"), "{error}");
    }
}
