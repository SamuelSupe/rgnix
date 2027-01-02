use super::{artifact::Inputs, config, kernel::Loaded};
use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::CString,
    net::SocketAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    time::Duration,
};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKINFO: u16 = 18;
const IFLA_XDP: u16 = 43;

const IFLA_INFO_KIND: u16 = 1;

const IFLA_XDP_ATTACHED: u16 = 2;
const IFLA_XDP_PROG_ID: u16 = 4;
const IFLA_XDP_DRV_PROG_ID: u16 = 5;
const IFLA_XDP_SKB_PROG_ID: u16 = 6;
const IFLA_XDP_HW_PROG_ID: u16 = 7;

const NLA_TYPE_MASK: u16 = 0x3fff;

#[inline]
fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn operstate_name(state: u8) -> &'static str {
    match state {
        0 => "UNKNOWN",
        1 => "NOTPRESENT",
        2 => "DOWN",
        3 => "LOWERLAYERDOWN",
        4 => "TESTING",
        5 => "DORMANT",
        6 => "UP",
        _ => "UNKNOWN",
    }
}

fn ifi_flags_list(flags: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    let table: [(u32, &'static str); 10] = [
        (libc::IFF_UP as u32, "UP"),
        (libc::IFF_BROADCAST as u32, "BROADCAST"),
        (libc::IFF_LOOPBACK as u32, "LOOPBACK"),
        (libc::IFF_POINTOPOINT as u32, "POINTOPOINT"),
        (libc::IFF_RUNNING as u32, "RUNNING"),
        (libc::IFF_NOARP as u32, "NOARP"),
        (libc::IFF_PROMISC as u32, "PROMISC"),
        (libc::IFF_MULTICAST as u32, "MULTICAST"),
        (libc::IFF_LOWER_UP as u32, "LOWER_UP"),
        (libc::IFF_DORMANT as u32, "DORMANT"),
    ];
    for (bit, name) in table {
        if flags & bit != 0 {
            out.push(name);
        }
    }
    out
}

fn xdp_attached_mode(attached: u8) -> &'static str {
    match attached {
        0 => "none",
        1 => "drv",
        2 => "skb",
        3 => "hw",
        4 => "multi",
        _ => "unknown",
    }
}

fn parse_nlattrs(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while slice.len() >= 4 {
        let len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let kind = u16::from_ne_bytes([slice[2], slice[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > slice.len() {
            break;
        }
        attrs.push((kind, &slice[4..len]));
        let step = nlmsg_align(len);
        if step >= slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    attrs
}

fn parse_rtm_newlink(buf: &[u8]) -> Result<serde_json::Value> {
    ensure!(buf.len() >= 16, "truncated netlink response header");
    let nlmsg_len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    ensure!(
        nlmsg_len >= 16 && nlmsg_len <= buf.len(),
        "invalid netlink message length {nlmsg_len}"
    );
    if nlmsg_type == NLMSG_ERROR {
        ensure!(nlmsg_len >= 20, "truncated NLMSG_ERROR payload");
        let code = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
        if code != 0 {
            let errno = code.saturating_neg();
            bail!(
                "RTNETLINK RTM_GETLINK failed: {}",
                std::io::Error::from_raw_os_error(errno)
            );
        }
        bail!("RTNETLINK returned empty acknowledgement instead of RTM_NEWLINK");
    }
    ensure!(
        nlmsg_type == RTM_NEWLINK,
        "unexpected RTNETLINK message type {nlmsg_type}"
    );
    ensure!(nlmsg_len >= 32, "truncated RTM_NEWLINK ifinfomsg");

    let ifindex = i32::from_ne_bytes(buf[20..24].try_into().unwrap());
    let ifi_flags = u32::from_ne_bytes(buf[24..28].try_into().unwrap());

    let mut ifname = String::new();
    let mut mtu: Option<u32> = None;
    let mut txqlen: Option<u32> = None;
    let mut operstate: &'static str = "UNKNOWN";
    let mut address: Option<String> = None;
    let mut info_kind: Option<String> = None;
    let mut xdp_attached: u8 = 0;
    let mut xdp_prog_id: Option<u32> = None;
    let mut xdp_drv_prog_id: Option<u32> = None;
    let mut xdp_skb_prog_id: Option<u32> = None;
    let mut xdp_hw_prog_id: Option<u32> = None;

    for (kind, payload) in parse_nlattrs(&buf[32..nlmsg_len]) {
        match kind {
            IFLA_IFNAME => {
                let nul = payload
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(payload.len());
                ifname = String::from_utf8_lossy(&payload[..nul]).into_owned();
            }
            IFLA_MTU if payload.len() >= 4 => {
                mtu = Some(u32::from_ne_bytes(payload[0..4].try_into().unwrap()));
            }
            IFLA_TXQLEN if payload.len() >= 4 => {
                txqlen = Some(u32::from_ne_bytes(payload[0..4].try_into().unwrap()));
            }
            IFLA_OPERSTATE if !payload.is_empty() => {
                operstate = operstate_name(payload[0]);
            }
            IFLA_ADDRESS if !payload.is_empty() => {
                address = Some(
                    payload
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                );
            }
            IFLA_LINKINFO => {
                for (sub_kind, sub_payload) in parse_nlattrs(payload) {
                    if sub_kind == IFLA_INFO_KIND {
                        let nul = sub_payload
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(sub_payload.len());
                        info_kind = Some(String::from_utf8_lossy(&sub_payload[..nul]).into_owned());
                    }
                }
            }
            IFLA_XDP => {
                for (sub_kind, sub_payload) in parse_nlattrs(payload) {
                    match sub_kind {
                        IFLA_XDP_ATTACHED if !sub_payload.is_empty() => {
                            xdp_attached = sub_payload[0];
                        }
                        IFLA_XDP_PROG_ID if sub_payload.len() >= 4 => {
                            let id = u32::from_ne_bytes(sub_payload[0..4].try_into().unwrap());
                            if id != 0 {
                                xdp_prog_id = Some(id);
                            }
                        }
                        IFLA_XDP_DRV_PROG_ID if sub_payload.len() >= 4 => {
                            let id = u32::from_ne_bytes(sub_payload[0..4].try_into().unwrap());
                            if id != 0 {
                                xdp_drv_prog_id = Some(id);
                            }
                        }
                        IFLA_XDP_SKB_PROG_ID if sub_payload.len() >= 4 => {
                            let id = u32::from_ne_bytes(sub_payload[0..4].try_into().unwrap());
                            if id != 0 {
                                xdp_skb_prog_id = Some(id);
                            }
                        }
                        IFLA_XDP_HW_PROG_ID if sub_payload.len() >= 4 => {
                            let id = u32::from_ne_bytes(sub_payload[0..4].try_into().unwrap());
                            if id != 0 {
                                xdp_hw_prog_id = Some(id);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let mut obj = serde_json::Map::new();
    obj.insert("ifindex".into(), serde_json::json!(ifindex));
    obj.insert("ifname".into(), serde_json::json!(ifname));
    obj.insert("flags".into(), serde_json::json!(ifi_flags_list(ifi_flags)));
    if let Some(m) = mtu {
        obj.insert("mtu".into(), serde_json::json!(m));
    }
    if let Some(q) = txqlen {
        obj.insert("txqlen".into(), serde_json::json!(q));
    }
    obj.insert("operstate".into(), serde_json::json!(operstate));
    if let Some(addr) = address {
        obj.insert("address".into(), serde_json::json!(addr));
    }
    if let Some(kind) = info_kind {
        obj.insert("linkinfo".into(), serde_json::json!({ "info_kind": kind }));
    }
    if xdp_attached != 0 {
        let mut xdp_map = serde_json::Map::new();
        xdp_map.insert(
            "mode".into(),
            serde_json::json!(xdp_attached_mode(xdp_attached)),
        );
        if let Some(id) = xdp_prog_id {
            xdp_map.insert("prog".into(), serde_json::json!({ "id": id }));
        }
        if let Some(id) = xdp_drv_prog_id {
            xdp_map.insert("drv_prog_id".into(), serde_json::json!(id));
        }
        if let Some(id) = xdp_skb_prog_id {
            xdp_map.insert("skb_prog_id".into(), serde_json::json!(id));
        }
        if let Some(id) = xdp_hw_prog_id {
            xdp_map.insert("hw_prog_id".into(), serde_json::json!(id));
        }
        obj.insert("xdp".into(), serde_json::Value::Object(xdp_map));
    }
    Ok(serde_json::Value::Object(obj))
}

fn inspect_link_native(interface: &str) -> Result<serde_json::Value> {
    let cname = CString::new(interface).context("interface name contains NUL")?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    ensure!(ifindex != 0, "network interface {interface} does not exist");

    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    ensure!(
        raw_fd >= 0,
        "open NETLINK_ROUTE socket: {}",
        std::io::Error::last_os_error()
    );
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    ensure!(
        rc == 0,
        "set NETLINK_ROUTE SO_RCVTIMEO: {}",
        std::io::Error::last_os_error()
    );

    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    ensure!(
        rc == 0,
        "bind NETLINK_ROUTE socket: {}",
        std::io::Error::last_os_error()
    );

    // nlmsghdr (16 bytes) + ifinfomsg (16 bytes) = 32 bytes.
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
    req[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes()); // nlmsg_type
    req[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes()); // nlmsg_flags
    req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    // nlmsg_pid = 0 (kernel), ifi_family = AF_UNSPEC (0), pad = 0, ifi_type = 0
    req[20..24].copy_from_slice(&(ifindex as i32).to_ne_bytes()); // ifi_index

    let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel_addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    ensure!(
        sent == req.len() as isize,
        "send RTM_GETLINK request: {}",
        std::io::Error::last_os_error()
    );

    let mut buf = vec![0u8; 16384];
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    ensure!(
        n > 0,
        "recv RTM_GETLINK reply: {}",
        std::io::Error::last_os_error()
    );
    let mut info = parse_rtm_newlink(&buf[..n as usize])?;

    // Enrich with read-only sysfs metadata (NIC driver name & RX queue count) when available.
    if let Some(obj) = info.as_object_mut() {
        let sys_base = Path::new("/sys/class/net").join(interface);
        if let Ok(target) = std::fs::read_link(sys_base.join("device/driver"))
            && let Some(driver) = target.file_name().and_then(|s| s.to_str())
        {
            obj.insert("driver".into(), serde_json::json!(driver));
        }
        if let Ok(entries) = std::fs::read_dir(sys_base.join("queues")) {
            let rx_queues = entries
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("rx-"))
                })
                .count();
            if rx_queues > 0 {
                obj.insert("rx_queues".into(), serde_json::json!(rx_queues));
            }
        }
    }

    // Emit a 1-element array matching `ip -j -d link show dev <iface>` JSON shape.
    Ok(serde_json::Value::Array(vec![info]))
}

pub fn doctor(interface: &str) -> Result<()> {
    let resolved = super::resolve_interfaces(interface)?;
    ensure!(
        resolved.len() == 1,
        "xdp doctor expects a single interface (got {})",
        resolved.join(",")
    );
    let interface = resolved[0].as_str();
    ensure!(
        !interface.is_empty() && interface.len() < libc::IFNAMSIZ,
        "invalid interface"
    );
    let link = inspect_link_native(interface)?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    let capabilities: Vec<_> = status
        .lines()
        .filter(|line| {
            line.starts_with("Cap") || line.starts_with("NoNewPrivs") || line.starts_with("Seccomp")
        })
        .collect();
    let mounts = std::fs::read_to_string("/proc/mounts")?;
    let tcp_syncookies = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_syncookies")
        .ok()
        .map(|s| s.trim().to_owned());
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease")?.trim(),
            "architecture": std::env::consts::ARCH,
            "interface": link,
            "capabilities": capabilities,
            "bpffs_mounted": mounts.lines().any(|l| l.split_whitespace().nth(2) == Some("bpf")),
            "kernel_btf": Path::new("/sys/kernel/btf/vmlinux").exists(),
            "builtin_core_embedded": super::builtin::is_embedded(),
            "tcp_syncookies": tcp_syncookies,
            "requirements": ["CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON", "bpffs writable private pin directory", "native or generic selected explicitly", "existing XDP attachment must not be overwritten", "sysctl net.ipv4.tcp_syncookies=2 for XDP SYN-Cookie offload"],
            "cni": "rgnix run refuses existing attachments. For a libxdp-compatible CNI, compile --dispatcher produces an immutable BTF component for xdp-loader; it must never replace an incompatible legacy program.",
            "validation": "Read-only preflight via native RTNETLINK/sysfs (no external iproute2 required); native NIC support and kernel verifier acceptance must be tested on the target interface/kernel."
        }))?
    );
    Ok(())
}
pub fn status(
    admin: SocketAddr,
    admin_url: Option<&str>,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    ready: bool,
    health: bool,
) -> Result<()> {
    crate::tls_policy::init_crypto_provider();
    let timeout_secs =
        crate::runtime::env_parse_clamped("RGNIX_XDP_STATUS_TIMEOUT_SECS", 3u64, 1, 60);
    let base = match admin_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => crate::defense::cli::validate_admin_origin(url)?,
        None => format!("http://{admin}"),
    };
    let token = token_file
        .map(|p| {
            Ok::<_, anyhow::Error>(
                String::from_utf8(crate::controls::read_bounded(p, 4098)?)?
                    .trim()
                    .to_owned(),
            )
        })
        .transpose()?;
    let mut builder = crate::http_client::blocking::Client::builder()
        .no_proxy()
        .redirect(crate::http_client::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs));
    if let Some(ca) = ca_file {
        let pem = crate::controls::read_bounded(ca, 1024 * 1024)?;
        for cert in crate::http_client::Certificate::from_pem_bundle(&pem)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    let client = builder.build()?;
    let get = |path: &str| -> Result<crate::http_client::blocking::Response> {
        let mut req = client.get(format!("{base}/{path}"));
        if let Some(t) = token.as_deref() {
            req = req.bearer_auth(t);
        }
        Ok(req.send()?.error_for_status()?)
    };
    if ready || health {
        let _ = get(if ready { "readyz" } else { "healthz" })?;
        println!("ok");
        return Ok(());
    }
    let response = get("status")?;
    println!("{}", response.text()?);
    Ok(())
}
pub fn replay(source: &Path, pcap: &Path, config: Option<&Path>, clang: &Path) -> Result<()> {
    let loaded = Loaded::configured(Inputs::read(source, config)?.prepare(clang, None)?, None)?;
    let max_pcap = crate::runtime::env_parse_clamped(
        "RGNIX_XDP_REPLAY_MAX_BYTES",
        64 * 1024 * 1024usize,
        1024 * 1024,
        512 * 1024 * 1024,
    );
    let max_frames = crate::runtime::env_parse_clamped(
        "RGNIX_XDP_REPLAY_MAX_FRAMES",
        10_000usize,
        100,
        1_000_000,
    );
    let bytes = config::read_bounded(pcap, max_pcap)?;
    ensure!(bytes.len() >= 24, "truncated PCAP header");
    let little = match &bytes[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => anyhow::bail!("expected classic PCAP (pcapng is not supported)"),
    };
    let word = |at: usize| {
        let a: [u8; 4] = bytes[at..at + 4].try_into().unwrap();
        if little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    ensure!(word(20) == 1, "PCAP link type must be Ethernet");
    let mut offset = 24;
    let mut index = 0;
    while offset < bytes.len() {
        ensure!(
            index < max_frames && offset + 16 <= bytes.len(),
            "PCAP exceeds {max_frames} frames or has a truncated record"
        );
        let size = word(offset + 8) as usize;
        ensure!(
            size <= 65536 && offset + 16 + size <= bytes.len(),
            "invalid PCAP frame length"
        );
        ensure!(
            size == word(offset + 12) as usize,
            "PCAP contains snaplen-truncated frame {index}; replay needs the complete Ethernet packet"
        );
        let before = loaded.rule_stats()?;
        let result = loaded.test(&bytes[offset + 16..offset + 16 + size], 1)?;
        let after = loaded.rule_stats()?;
        let hits: Vec<_> = before
            .iter()
            .zip(&after)
            .filter_map(|(old, new)| {
                let action = if new.drop.packets > old.drop.packets {
                    "drop"
                } else if new.would_drop.packets > old.would_drop.packets {
                    "would_drop"
                } else if new.pass.packets > old.pass.packets {
                    "pass"
                } else {
                    return None;
                };
                Some(serde_json::json!({"rule": new.rule, "action": action}))
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({"packet": index, "action": result["action"], "duration_ns": result["duration_ns"], "hits": hits})
        );
        index += 1;
        offset += 16 + size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nlattr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    #[test]
    fn parse_rtm_newlink_decodes_ifname_linkinfo_and_xdp_attachment() {
        let mut linkinfo = Vec::new();
        push_nlattr(&mut linkinfo, IFLA_INFO_KIND, b"veth\0");

        let mut xdp = Vec::new();
        push_nlattr(&mut xdp, IFLA_XDP_ATTACHED, &[1u8]);
        push_nlattr(&mut xdp, IFLA_XDP_PROG_ID, &42u32.to_ne_bytes());

        let mut attrs = Vec::new();
        push_nlattr(&mut attrs, IFLA_IFNAME, b"rgnix0\0");
        push_nlattr(&mut attrs, IFLA_MTU, &1500u32.to_ne_bytes());
        push_nlattr(&mut attrs, IFLA_OPERSTATE, &[6u8]);
        push_nlattr(
            &mut attrs,
            IFLA_ADDRESS,
            &[0x02, 0x42, 0xac, 0x11, 0x00, 0x02],
        );
        push_nlattr(&mut attrs, IFLA_LINKINFO, &linkinfo);
        push_nlattr(&mut attrs, IFLA_XDP, &xdp);

        let total_len = (32 + attrs.len()) as u32;
        let mut msg = vec![0u8; 32];
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        msg[20..24].copy_from_slice(&7i32.to_ne_bytes());
        let flags = (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOWER_UP) as u32;
        msg[24..28].copy_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&attrs);

        let parsed = parse_rtm_newlink(&msg).unwrap();
        assert_eq!(parsed["ifindex"], 7);
        assert_eq!(parsed["ifname"], "rgnix0");
        assert_eq!(parsed["mtu"], 1500);
        assert_eq!(parsed["operstate"], "UP");
        assert_eq!(parsed["address"], "02:42:ac:11:00:02");
        assert_eq!(parsed["linkinfo"]["info_kind"], "veth");
        assert_eq!(parsed["xdp"]["mode"], "drv");
        assert_eq!(parsed["xdp"]["prog"]["id"], 42);
    }

    #[test]
    fn inspect_loopback_via_native_rtnetlink() {
        let arr = inspect_link_native("lo").unwrap();
        assert_eq!(arr[0]["ifname"], "lo");
        assert!(arr[0]["ifindex"].as_i64().unwrap() > 0);
        assert!(arr[0]["mtu"].as_u64().unwrap() >= 1500);
    }
}
