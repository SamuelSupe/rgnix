use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::AsyncReadExt;

const MAX_V2_PAYLOAD_LEN: usize = 8192;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY protocol header")
}
pub(crate) async fn read<T: tokio::io::AsyncRead + Unpin>(
    stream: &mut T,
) -> io::Result<Option<SocketAddr>> {
    let mut first = [0; 12];
    stream.read_exact(&mut first).await?;
    if &first == b"\r\n\r\n\0\r\nQUIT\n" {
        let mut tail = [0; 4];
        stream.read_exact(&mut tail).await?;
        let length = u16::from_be_bytes([tail[2], tail[3]]) as usize;
        if tail[0] >> 4 != 2 || length > MAX_V2_PAYLOAD_LEN {
            return Err(invalid());
        }
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await?;
        if tail[0] & 15 == 0 {
            return Ok(None);
        }
        if tail[0] & 15 != 1 {
            return Err(invalid());
        }
        return match tail[1] {
            0x11 if length >= 12 => Ok(Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    payload[0], payload[1], payload[2], payload[3],
                )),
                u16::from_be_bytes([payload[8], payload[9]]),
            ))),
            0x21 if length >= 36 => Ok(Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&payload[..16]).unwrap(),
                )),
                u16::from_be_bytes([payload[32], payload[33]]),
            ))),
            0x00 => Ok(None),
            _ => Err(invalid()),
        };
    }
    if !first.starts_with(b"PROXY ") {
        return Err(invalid());
    }
    let mut line = first.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= 108 {
            return Err(invalid());
        }
        line.push(stream.read_u8().await?);
    }
    let line = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| invalid())?;
    let fields: Vec<_> = line.split(' ').collect();
    if fields.get(1) == Some(&"UNKNOWN") {
        return Ok(None);
    }
    if fields.len() != 6 {
        return Err(invalid());
    }
    let source: IpAddr = fields[2].parse().map_err(|_| invalid())?;
    let destination: IpAddr = fields[3].parse().map_err(|_| invalid())?;
    let port = fields[4].parse().map_err(|_| invalid())?;
    let _: u16 = fields[5].parse().map_err(|_| invalid())?;
    if !((fields[1] == "TCP4" && source.is_ipv4() && destination.is_ipv4())
        || (fields[1] == "TCP6" && source.is_ipv6() && destination.is_ipv6()))
    {
        return Err(invalid());
    }
    Ok(Some(SocketAddr::new(source, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_pp2_v4(src: [u8; 4], sport: u16, tlv_len: usize) -> Vec<u8> {
        let payload_len = 12 + tlv_len;
        let mut buf = Vec::with_capacity(16 + payload_len);
        buf.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        buf.push(0x21); // v2 PROXY
        buf.push(0x11); // AF_INET STREAM
        buf.extend_from_slice(&(payload_len as u16).to_be_bytes());
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&[10, 0, 0, 1]);
        buf.extend_from_slice(&sport.to_be_bytes());
        buf.extend_from_slice(&443u16.to_be_bytes());
        buf.resize(16 + payload_len, 0xaa);
        buf
    }

    #[tokio::test]
    async fn pp2_accepts_large_tlvs_up_to_8192_and_rejects_oversized() {
        // 2048-byte TLV payload (previously rejected at 512 bytes) succeeds.
        let large = build_pp2_v4([203, 0, 113, 9], 54321, 2048);
        let mut cursor = io::Cursor::new(large);
        assert_eq!(
            read(&mut cursor).await.unwrap(),
            Some("203.0.113.9:54321".parse().unwrap())
        );

        // Exact 8192-byte payload limit succeeds.
        let max_ok = build_pp2_v4([198, 51, 100, 7], 12345, MAX_V2_PAYLOAD_LEN - 12);
        let mut cursor = io::Cursor::new(max_ok);
        assert_eq!(
            read(&mut cursor).await.unwrap(),
            Some("198.51.100.7:12345".parse().unwrap())
        );

        // 8193-byte payload is rejected.
        let too_big = build_pp2_v4([198, 51, 100, 7], 12345, MAX_V2_PAYLOAD_LEN - 11);
        let mut cursor = io::Cursor::new(too_big);
        assert_eq!(
            read(&mut cursor).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
