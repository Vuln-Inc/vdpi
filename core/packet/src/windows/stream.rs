//! Adapt WinDivert's network layer to the existing userspace TCP pipeline. No TUN adapter or route change.
use super::{
    inject_packet, parse_ip_transport, EngineContext, PacketEngineStats, WinDivertAddress,
    WinDivertSession,
};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};
use vdpi_tun::{
    config::TunProfile,
    events::EventRing,
    pipeline::{run_tun_pipeline, TunStats},
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
};

type Flow = (SocketAddr, SocketAddr);
type Routes = Arc<Mutex<HashMap<Flow, (u32, u32, Instant)>>>;

fn endpoints(raw: &[u8]) -> Option<(Flow, u8)> {
    let (6, off) = parse_ip_transport(raw)? else {
        return None;
    };
    let tcp = raw.get(off..off + 20)?;
    let (a, b): (IpAddr, IpAddr) = match raw[0] >> 4 {
        4 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(&raw[12..16]).ok()?).into(),
            Ipv4Addr::from(<[u8; 4]>::try_from(&raw[16..20]).ok()?).into(),
        ),
        6 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24]).ok()?).into(),
            Ipv6Addr::from(<[u8; 16]>::try_from(&raw[24..40]).ok()?).into(),
        ),
        _ => return None,
    };
    Some((
        (
            SocketAddr::new(a, u16::from_be_bytes([tcp[0], tcp[1]])),
            SocketAddr::new(b, u16::from_be_bytes([tcp[2], tcp[3]])),
        ),
        tcp[13],
    ))
}

// Query only on opening SYNs. Never guess ownership on a snapshot miss, and never
// intercept an existing native connection or a stream handler's own upstream socket.
fn owner((src, dst): Flow) -> Option<u32> {
    let v4 = src.is_ipv4();
    let family = u32::from(if v4 { AF_INET } else { AF_INET6 });
    let mut words = vec![0u32; 1024];
    for _ in 0..3 {
        let mut size = (words.len() * 4) as u32;
        let err = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast(),
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if err == ERROR_INSUFFICIENT_BUFFER && size <= 16 * 1024 * 1024 {
            words.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        if err != 0 || size < 4 {
            return None;
        }
        macro_rules! rows { ($table:ty,$row:ty) => {{
            let off = std::mem::offset_of!($table,table);
            let count = words[0] as usize;
            if count > ((size as usize).min(words.len()*4)).checked_sub(off)? / std::mem::size_of::<$row>() {return None;}
            // IP Helper's POD rows have DWORD alignment. Offset and initialized buffer bounds checked above.
            unsafe {std::slice::from_raw_parts(words.as_ptr().cast::<u8>().add(off).cast::<$row>(),count)}
        }}; }
        if v4 {
            return rows!(MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID)
                .iter()
                .find(|r| {
                    Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()) == src.ip()
                        && Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()) == dst.ip()
                        && u16::from_be(r.dwLocalPort as u16) == src.port()
                        && u16::from_be(r.dwRemotePort as u16) == dst.port()
                        && (r.dwState == 3 || r.dwState == 5)
                })
                .map(|r| r.dwOwningPid);
        } else {
            return rows!(MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID)
                .iter()
                .find(|r| {
                    Ipv6Addr::from(r.ucLocalAddr) == src.ip()
                        && Ipv6Addr::from(r.ucRemoteAddr) == dst.ip()
                        && u16::from_be(r.dwLocalPort as u16) == src.port()
                        && u16::from_be(r.dwRemotePort as u16) == dst.port()
                        && (r.dwState == 3 || r.dwState == 5)
                })
                .map(|r| r.dwOwningPid);
        }
    }
    None
}

pub(super) struct TcpBridge {
    routes: Routes,
    ingress: mpsc::Sender<Vec<u8>>,
    stats: Arc<PacketEngineStats>,
    tasks: Vec<JoinHandle<()>>,
}
impl TcpBridge {
    pub(super) fn start(
        session: Arc<WinDivertSession>,
        ctx: EngineContext,
        stats: Arc<PacketEngineStats>,
        stop: watch::Receiver<bool>,
    ) -> Self {
        let profile = TunProfile::DESKTOP;
        let (ingress, rx) = mpsc::channel(profile.channel_capacity);
        let (tx, mut replies) = mpsc::channel(profile.channel_capacity);
        let stack = tokio::spawn(async move {
            if let Err(e) = run_tun_pipeline(
                rx,
                tx,
                ctx,
                Arc::new(TunStats::default()),
                Arc::new(EventRing::new()),
                1500,
                profile,
                stop,
            )
            .await
            {
                tracing::error!(error=%e,"packet TCP pipeline stopped");
            }
        });
        let routes = Routes::default();
        let map = routes.clone();
        let counters = stats.clone();
        let writer = tokio::task::spawn_blocking(move || {
            while let Some(raw) = replies.blocking_recv() {
                let Some(((remote, local), _)) = endpoints(&raw) else {
                    continue;
                };
                let nic = {
                    let mut m = map.lock().unwrap();
                    m.get_mut(&(local, remote)).map(|(i, s, t)| {
                        *t = Instant::now();
                        (*i, *s)
                    })
                };
                if let Some((i, s)) = nic {
                    let mut a = WinDivertAddress::default();
                    a.set_if_idx(i);
                    a.set_sub_if_idx(s);
                    a.set_ipv6(local.is_ipv6());
                    a.set_ip_checksum(local.is_ipv4());
                    a.set_tcp_checksum(true);
                    if let Err(e) = inject_packet(&session, &raw, &a) {
                        counters.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(error=%e,"packet TCP reply failed");
                    }
                }
            }
        });
        Self {
            routes,
            ingress,
            stats,
            tasks: vec![stack, writer],
        }
    }
    pub(super) fn route(&mut self, raw: &[u8], addr: &WinDivertAddress) -> bool {
        let Some((key, flags)) = endpoints(raw) else {
            return false;
        };
        if self.ingress.is_closed() {
            return false;
        }
        let syn = flags & 0x17 == 0x02;
        let now = Instant::now();
        let mut map = self.routes.lock().unwrap();
        if syn {
            map.retain(|_, (_, _, t)| now.duration_since(*t) < Duration::from_secs(7200));
            if !owner(key).is_some_and(|p| p != 0 && p != std::process::id()) {
                map.remove(&key);
                return false;
            }
            if !map.contains_key(&key) {
                if map.len() >= 8192 {
                    return false;
                }
                self.stats.tcp_desynced.fetch_add(1, Ordering::Relaxed);
            }
            map.insert(key, (addr.if_idx(), addr.sub_if_idx(), now));
        } else if let Some(entry) = map.get_mut(&key) {
            entry.2 = now;
        } else {
            return false;
        }
        if flags & 4 != 0 {
            map.remove(&key);
        }
        drop(map);
        // A full queue is TCP loss, not permission to send midstream bytes down a different path.
        if self.ingress.try_send(raw.to_vec()).is_err() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        true
    }
}
impl Drop for TcpBridge {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_owner_is_exact_and_identifies_own_upstream() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let l = std::net::TcpListener::bind(addr).unwrap();
            let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let _peer = l.accept().unwrap();
            assert_eq!(
                owner((s.local_addr().unwrap(), s.peer_addr().unwrap())),
                Some(std::process::id())
            );
            assert_eq!(
                owner((
                    s.local_addr().unwrap(),
                    SocketAddr::new(s.peer_addr().unwrap().ip(), 0)
                )),
                None
            );
        }
    }
}
