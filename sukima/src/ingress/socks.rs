//! SOCKS5 (RFC 1928), the part a proxy client needs: no authentication, the
//! CONNECT command, and IPv4 or domain name addresses. Names are resolved by
//! sukima, as with `socks5h://`.

use std::{io, net::Ipv4Addr};

use compio::io::AsyncWriteExt as _;

use super::{Buffered, Client};

pub(super) const VERSION: u8 = 5;
const NO_AUTHENTICATION: u8 = 0x00;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CONNECT: u8 = 0x01;
const IPV4: u8 = 0x01;
const DOMAIN_NAME: u8 = 0x03;

// Reply codes.
pub(super) const SUCCEEDED: u8 = 0x00;
const HOST_UNREACHABLE: u8 = 0x04;
const CONNECTION_REFUSED: u8 = 0x05;
const TTL_EXPIRED: u8 = 0x06;
const COMMAND_NOT_SUPPORTED: u8 = 0x07;
const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Negotiates with the client and returns the address it asks to connect to,
/// or answers with a refusal and returns none.
pub(super) async fn read_target<S: Client>(
    stream: &mut Buffered<S>,
) -> io::Result<Option<(String, u16)>> {
    let [_, methods] = stream.take().await?;
    if !stream
        .take_slice(methods.into())
        .await?
        .contains(&NO_AUTHENTICATION)
    {
        stream.write_all([VERSION, NO_ACCEPTABLE_METHOD]).await.0?;
        return Ok(None);
    }
    stream.write_all([VERSION, NO_AUTHENTICATION]).await.0?;

    let [_, command, _, address_type] = stream.take().await?;
    let host = match address_type {
        IPV4 => Ipv4Addr::from(stream.take::<4>().await?).to_string(),
        DOMAIN_NAME => {
            let [len] = stream.take().await?;
            String::from_utf8_lossy(stream.take_slice(len.into()).await?).into_owned()
        }
        _ => {
            reply(stream, ADDRESS_TYPE_NOT_SUPPORTED).await?;
            return Ok(None);
        }
    };
    let port = u16::from_be_bytes(stream.take().await?);
    if command != CONNECT {
        reply(stream, COMMAND_NOT_SUPPORTED).await?;
        return Ok(None);
    }
    Ok(Some((host, port)))
}

/// Sends a reply with `code`. The bound address means nothing here and is left
/// empty.
pub(super) async fn reply<S: Client>(stream: &mut Buffered<S>, code: u8) -> io::Result<()> {
    stream
        .write_all([VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0])
        .await
        .0
}

/// Returns the reply code for a failed connection.
pub(super) fn failure(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => CONNECTION_REFUSED,
        io::ErrorKind::TimedOut => TTL_EXPIRED,
        _ => HOST_UNREACHABLE,
    }
}
