//! Native Linux NFQUEUE + raw socket packet desync engine.
//!
//! Pure-Rust implementation over `AF_NETLINK` (`NETLINK_NETFILTER`) and raw
//! IPv4/IPv6 sockets via `libc`, requiring zero C `libnetfilter_queue` headers
//! so all GNU and musl Linux targets (`x86_64`, `aarch64`) build cleanly.

use crate::{craft, PacketEngineConfig, PacketEngineStats};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Dedicated NFQUEUE number owned by vdpi Packet Mode.
pub const NFQUEUE_NUM: u16 = 5644;

/// Packet mark bitmask applied to raw-injected packets to avoid NFQUEUE loops.
pub const INJECTION_MARK: u32 = 0x5644;

/// Dedicated nftables inet table name owned by vdpi Packet Mode.
pub const NFT_TABLE_NAME: &str = "vdpi_packet";

/// Comment tag attached to fallback iptables/ip6tables rules for clean teardown.
pub const IPTABLES_RULE_TAG: &str = "vdpi_packet_nfq";

// Linux Netlink / Netfilter UAPI constants (defined directly so gnu and musl
// targets across x86_64 and aarch64 never depend on C headers or libc extras).
pub const NFNL_SUBSYS_QUEUE: u16 = 3;
pub const NFNETLINK_V0: u8 = 0;

pub const NFQNL_MSG_PACKET: u16 = 0;
pub const NFQNL_MSG_VERDICT: u16 = 1;
pub const NFQNL_MSG_CONFIG: u16 = 2;

pub const NFQNL_CFG_CMD_BIND: u8 = 1;
pub const NFQNL_CFG_CMD_UNBIND: u8 = 2;

pub const NFQNL_COPY_PACKET: u8 = 2;

pub const NFQA_PACKET_HDR: u16 = 1;
pub const NFQA_VERDICT_HDR: u16 = 2;
pub const NFQA_MARK: u16 = 3;
pub const NFQA_PAYLOAD: u16 = 10;

pub const NFQA_CFG_CMD: u16 = 1;
pub const NFQA_CFG_PARAMS: u16 = 2;
pub const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
pub const NFQA_CFG_MASK: u16 = 4;
pub const NFQA_CFG_FLAGS: u16 = 5;

pub const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLA_HDRLEN: usize = 4;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;

const NLA_TYPE_MASK: u16 = 0x3fff;

const AF_UNSPEC_U8: u8 = 0;
const AF_INET_U16: u16 = 2;

const SOL_NETLINK: libc::c_int = 270;
const NETLINK_NO_ENOBUFS: libc::c_int = 5;
const IPV6_HDRINCL: libc::c_int = 36;

const IPPROTO_TCP_U8: u8 = 6;
const IPPROTO_UDP_U8: u8 = 17;

const DEFAULT_COPY_RANGE: u32 = 0xffff;
const DEFAULT_QUEUE_MAXLEN: u32 = 4096;
const RECV_BUF_SIZE: usize = 70 * 1024;
const RECV_TIMEOUT_USEC: i64 = 200_000;

// ---------------------------------------------------------------------------
// Firewall rules: nftables primary + iptables/ip6tables fallback + RAII guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum FirewallBackend {
    Nft,
    Iptables {
        rules: Vec<Vec<String>>,
        ipv6_installed: bool,
    },
}

/// RAII guard that installs scoped NFQUEUE firewall rules on creation and
/// removes them automatically on drop.
pub struct NfqueueRuleGuard {
    backend: FirewallBackend,
    active: bool,
}

impl NfqueueRuleGuard {
    /// Installs scoped outbound NFQUEUE rules for `cfg`, preferring `nft` and
    /// falling back to `iptables` + `ip6tables` if `nft` is unavailable.
    pub fn install(cfg: &PacketEngineConfig) -> Result<Self> {
        let want_tcp = cfg.desync_tcp;
        let want_udp = cfg.desync_udp || cfg.block_quic;

        if !want_tcp && !want_udp {
            bail!("Packet Mode requires at least one of desync_tcp, desync_udp, or block_quic");
        }

        // Remove any stale rules left behind by a previously crashed process.
        if let Err(err) = cleanup_stale_nfqueue_rules() {
            debug!(%err, "pre-install NFQUEUE rule cleanup reported a non-fatal error");
        }

        let nft_ruleset = build_nft_ruleset(NFQUEUE_NUM, INJECTION_MARK, want_tcp, want_udp);
        match apply_nft_ruleset(&nft_ruleset) {
            Ok(()) => {
                info!(
                    table = NFT_TABLE_NAME,
                    queue = NFQUEUE_NUM,
                    "installed scoped nftables NFQUEUE rules"
                );
                Ok(Self {
                    backend: FirewallBackend::Nft,
                    active: true,
                })
            }
            Err(nft_err) => {
                warn!(
                    %nft_err,
                    "nftables setup unavailable or failed; falling back to iptables/ip6tables"
                );
                let rules =
                    build_iptables_rule_specs(NFQUEUE_NUM, INJECTION_MARK, want_tcp, want_udp);
                let ipv6_installed = install_iptables_rules(&rules).with_context(|| {
                    format!(
                        "failed to install Linux NFQUEUE firewall rules via both nft ({nft_err}) and iptables/ip6tables (requires root or CAP_NET_ADMIN)"
                    )
                })?;
                info!(
                    queue = NFQUEUE_NUM,
                    rule_count = rules.len(),
                    ipv6_installed,
                    "installed scoped iptables NFQUEUE fallback rules"
                );
                Ok(Self {
                    backend: FirewallBackend::Iptables {
                        rules,
                        ipv6_installed,
                    },
                    active: true,
                })
            }
        }
    }

    /// Explicitly tears down the installed rules (idempotent).
    pub fn teardown(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        match &self.backend {
            FirewallBackend::Nft => {
                if let Err(err) = delete_nft_table() {
                    warn!(%err, "failed to delete nftables table during NFQUEUE teardown");
                }
            }
            FirewallBackend::Iptables {
                rules,
                ipv6_installed,
            } => {
                remove_iptables_rule_specs("iptables", rules);
                if *ipv6_installed {
                    remove_iptables_rule_specs("ip6tables", rules);
                }
                cleanup_tagged_iptables_rules("iptables");
                if *ipv6_installed {
                    cleanup_tagged_iptables_rules("ip6tables");
                }
            }
        }
    }
}

impl Drop for NfqueueRuleGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// Removes any stale `vdpi_packet` nftables table and tagged `iptables`/`ip6tables`
/// NFQUEUE rules left behind by prior runs.
pub fn cleanup_stale_nfqueue_rules() -> Result<()> {
    if let Err(err) = delete_nft_table() {
        debug!(%err, "nft stale table cleanup skipped or already absent");
    }

    let canonical_rules = build_iptables_rule_specs(NFQUEUE_NUM, INJECTION_MARK, true, true);
    cleanup_tagged_iptables_rules("iptables");
    remove_iptables_rule_specs("iptables", &canonical_rules);
    cleanup_tagged_iptables_rules("ip6tables");
    remove_iptables_rule_specs("ip6tables", &canonical_rules);

    Ok(())
}

/// Builds the atomic `nft -f -` script for dedicated table `inet vdpi_packet`.
pub fn build_nft_ruleset(
    queue_num: u16,
    mark: u32,
    desync_tcp: bool,
    desync_udp: bool,
) -> String {
    let mut script = String::new();
    script.push_str(&format!("table inet {NFT_TABLE_NAME} {{\n"));
    script.push_str("    chain output {\n");
    script.push_str("        type filter hook output priority 0; policy accept;\n");
    script.push_str(&format!(
        "        meta mark & 0x{mark:x} == 0x{mark:x} return\n"
    ));
    if desync_tcp {
        script.push_str(&format!(
            "        tcp dport {{ 80, 443 }} queue num {queue_num} bypass\n"
        ));
    }
    if desync_udp {
        script.push_str(&format!(
            "        udp dport {{ 443, 3478, 50000-65535 }} queue num {queue_num} bypass\n"
        ));
    }
    script.push_str("    }\n");
    script.push_str("}\n");
    script
}

/// Returns the argument vector for deleting the dedicated nftables table.
pub fn build_nft_delete_args() -> Vec<String> {
    vec![
        "delete".to_string(),
        "table".to_string(),
        "inet".to_string(),
        NFT_TABLE_NAME.to_string(),
    ]
}

/// Builds canonical `iptables`/`ip6tables` rule specifications (without `-I`/`-D`).
pub fn build_iptables_rule_specs(
    queue_num: u16,
    mark: u32,
    desync_tcp: bool,
    desync_udp: bool,
) -> Vec<Vec<String>> {
    let mark_expr = format!("0x{mark:x}/0x{mark:x}");
    let queue_str = queue_num.to_string();
    let mut specs = Vec::new();

    let push_rule = |out: &mut Vec<Vec<String>>, proto: &str, dport: &str| {
        out.push(vec![
            "OUTPUT".to_string(),
            "-p".to_string(),
            proto.to_string(),
            "--dport".to_string(),
            dport.to_string(),
            "-m".to_string(),
            "mark".to_string(),
            "!".to_string(),
            "--mark".to_string(),
            mark_expr.clone(),
            "-m".to_string(),
            "comment".to_string(),
            "--comment".to_string(),
            IPTABLES_RULE_TAG.to_string(),
            "-j".to_string(),
            "NFQUEUE".to_string(),
            "--queue-num".to_string(),
            queue_str.clone(),
            "--queue-bypass".to_string(),
        ]);
    };

    if desync_tcp {
        push_rule(&mut specs, "tcp", "80");
        push_rule(&mut specs, "tcp", "443");
    }
    if desync_udp {
        push_rule(&mut specs, "udp", "443");
        push_rule(&mut specs, "udp", "3478");
        push_rule(&mut specs, "udp", "50000:65535");
    }

    specs
}

/// Converts a tagged `iptables -S OUTPUT` rule line (`-A OUTPUT ...`) into a
/// deletion argument list (`-D OUTPUT ...`).
pub fn parse_iptables_delete_args(rule_line: &str, tag: &str) -> Option<Vec<String>> {
    let trimmed = rule_line.trim();
    if !trimmed.starts_with("-A ") || !trimmed.contains(tag) {
        return None;
    }

    let mut args = split_iptables_tokens(trimmed);
    if args.first().map(String::as_str) != Some("-A") {
        return None;
    }
    args[0] = "-D".to_string();
    Some(args)
}

fn split_iptables_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escape = false;

    for ch in line.chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escape = true;
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn resolve_firewall_bin(name: &str) -> String {
    for candidate in [format!("/usr/sbin/{name}"), format!("/sbin/{name}")] {
        if Path::new(&candidate).is_file() {
            return candidate;
        }
    }
    name.to_string()
}

fn run_command(bin: &str, args: &[String], stdin_data: Option<&str>) -> io::Result<Output> {
    let run_once = |program: &str| -> io::Result<Output> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn()?;
        if let Some(payload) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(payload.as_bytes())?;
            }
        }
        child.wait_with_output()
    };

    match run_once(bin) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let resolved = resolve_firewall_bin(bin);
            if resolved != bin {
                run_once(&resolved)
            } else {
                Err(err)
            }
        }
        other => other,
    }
}

fn apply_nft_ruleset(ruleset: &str) -> Result<()> {
    let args = vec!["-f".to_string(), "-".to_string()];
    let output = run_command("nft", &args, Some(ruleset))
        .context("failed to execute `nft -f -`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("`nft -f -` exited with {}: {}", output.status, stderr.trim());
    }
    Ok(())
}

fn delete_nft_table() -> Result<()> {
    let args = build_nft_delete_args();
    match run_command("nft", &args, None) {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                Ok(())
            } else {
                bail!(
                    "`nft delete table inet {NFT_TABLE_NAME}` failed: {}",
                    stderr.trim()
                )
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn install_iptables_rules(rules: &[Vec<String>]) -> Result<bool> {
    let mut installed_v4 = Vec::new();
    for spec in rules {
        let mut args = vec!["-w".to_string(), "5".to_string(), "-I".to_string()];
        args.extend(spec.iter().cloned());
        let output = match run_command("iptables", &args, None) {
            Ok(out) => out,
            Err(err) => {
                remove_iptables_rule_specs("iptables", &installed_v4);
                return Err(err).context("failed to execute `iptables`");
            }
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            remove_iptables_rule_specs("iptables", &installed_v4);
            bail!(
                "`iptables` rule install failed ({}): {}",
                output.status,
                stderr.trim()
            );
        }
        installed_v4.push(spec.clone());
    }

    // Best-effort ip6tables installation; hosts with IPv6 disabled continue with IPv4.
    let mut installed_v6 = Vec::new();
    for spec in rules {
        let mut args = vec!["-w".to_string(), "5".to_string(), "-I".to_string()];
        args.extend(spec.iter().cloned());
        match run_command("ip6tables", &args, None) {
            Ok(output) if output.status.success() => {
                installed_v6.push(spec.clone());
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                warn!(
                    stderr = %stderr.trim(),
                    "ip6tables NFQUEUE rule install failed; continuing with IPv4 only"
                );
                remove_iptables_rule_specs("ip6tables", &installed_v6);
                return Ok(false);
            }
            Err(err) => {
                warn!(
                    %err,
                    "ip6tables unavailable; continuing with IPv4 only"
                );
                remove_iptables_rule_specs("ip6tables", &installed_v6);
                return Ok(false);
            }
        }
    }

    Ok(true)
}

fn remove_iptables_rule_specs(bin: &str, rules: &[Vec<String>]) {
    for spec in rules {
        let mut args = vec!["-w".to_string(), "5".to_string(), "-D".to_string()];
        args.extend(spec.iter().cloned());
        // Delete duplicates if any existed from prior runs, bounded to prevent loops.
        for _ in 0..8 {
            match run_command(bin, &args, None) {
                Ok(out) if out.status.success() => continue,
                _ => break,
            }
        }
    }
}

fn cleanup_tagged_iptables_rules(bin: &str) {
    let list_args = vec![
        "-w".to_string(),
        "5".to_string(),
        "-S".to_string(),
        "OUTPUT".to_string(),
    ];
    let output = match run_command(bin, &list_args, None) {
        Ok(out) if out.status.success() => out,
        _ => return,
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(delete_args) = parse_iptables_delete_args(line, IPTABLES_RULE_TAG) {
            let mut full_args = vec!["-w".to_string(), "5".to_string()];
            full_args.extend(delete_args);
            let _ = run_command(bin, &full_args, None);
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Netlink NFQUEUE protocol framing & parsing
// ---------------------------------------------------------------------------

#[inline]
fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn append_nlattr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (NLA_HDRLEN + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    for _ in 0..pad {
        buf.push(0);
    }
}

fn begin_nfq_msg(
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    family: u8,
    queue_num: u16,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len filled in finalize_nlmsg
    let full_type = (NFNL_SUBSYS_QUEUE << 8) | msg_type;
    buf.extend_from_slice(&full_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&pid.to_ne_bytes());
    // struct nfgenmsg
    buf.push(family);
    buf.push(NFNETLINK_V0);
    buf.extend_from_slice(&queue_num.to_be_bytes());
    buf
}

fn finalize_nlmsg(buf: &mut Vec<u8>) {
    let aligned = align4(buf.len());
    buf.resize(aligned, 0);
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Builds an `NFQNL_MSG_CONFIG` bind request (`NFQNL_CFG_CMD_BIND`).
pub fn build_config_bind_msg(queue_num: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut buf = begin_nfq_msg(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        AF_UNSPEC_U8,
        queue_num,
    );
    let pf_be = AF_INET_U16.to_be_bytes();
    let cmd_payload = [NFQNL_CFG_CMD_BIND, 0, pf_be[0], pf_be[1]];
    append_nlattr(&mut buf, NFQA_CFG_CMD, &cmd_payload);
    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `NFQNL_MSG_CONFIG` unbind request (`NFQNL_CFG_CMD_UNBIND`).
pub fn build_config_unbind_msg(queue_num: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut buf = begin_nfq_msg(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST,
        seq,
        pid,
        AF_UNSPEC_U8,
        queue_num,
    );
    let pf_be = AF_INET_U16.to_be_bytes();
    let cmd_payload = [NFQNL_CFG_CMD_UNBIND, 0, pf_be[0], pf_be[1]];
    append_nlattr(&mut buf, NFQA_CFG_CMD, &cmd_payload);
    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `NFQNL_MSG_CONFIG` params request (`NFQNL_COPY_PACKET`, queue max
/// length, and optional `NFQA_CFG_F_FAIL_OPEN`).
pub fn build_config_params_msg(
    queue_num: u16,
    seq: u32,
    pid: u32,
    copy_range: u32,
    queue_maxlen: Option<u32>,
    fail_open: bool,
) -> Vec<u8> {
    let mut buf = begin_nfq_msg(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
        AF_UNSPEC_U8,
        queue_num,
    );

    let range_be = copy_range.to_be_bytes();
    let params_payload = [
        range_be[0],
        range_be[1],
        range_be[2],
        range_be[3],
        NFQNL_COPY_PACKET,
    ];
    append_nlattr(&mut buf, NFQA_CFG_PARAMS, &params_payload);

    if let Some(maxlen) = queue_maxlen {
        append_nlattr(&mut buf, NFQA_CFG_QUEUE_MAXLEN, &maxlen.to_be_bytes());
    }

    if fail_open {
        let flags_be = NFQA_CFG_F_FAIL_OPEN.to_be_bytes();
        append_nlattr(&mut buf, NFQA_CFG_FLAGS, &flags_be);
        append_nlattr(&mut buf, NFQA_CFG_MASK, &flags_be);
    }

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds a stack-allocated 32-byte `NFQNL_MSG_VERDICT` message with zero heap
/// allocations on the hot path.
pub fn build_verdict_msg_array(
    queue_num: u16,
    packet_id: u32,
    verdict: u32,
    seq: u32,
    pid: u32,
) -> [u8; 32] {
    let mut msg = [0u8; 32];
    let nlmsg_len: u32 = 32;
    let full_type: u16 = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    let nla_len: u16 = (NLA_HDRLEN + 8) as u16;

    msg[0..4].copy_from_slice(&nlmsg_len.to_ne_bytes());
    msg[4..6].copy_from_slice(&full_type.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());

    // struct nfgenmsg
    msg[16] = AF_UNSPEC_U8;
    msg[17] = NFNETLINK_V0;
    msg[18..20].copy_from_slice(&queue_num.to_be_bytes());

    // struct nlattr (NFQA_VERDICT_HDR)
    msg[20..22].copy_from_slice(&nla_len.to_ne_bytes());
    msg[22..24].copy_from_slice(&NFQA_VERDICT_HDR.to_ne_bytes());

    // struct nfqnl_msg_verdict_hdr { __be32 verdict; __be32 id; }
    msg[24..28].copy_from_slice(&verdict.to_be_bytes());
    msg[28..32].copy_from_slice(&packet_id.to_be_bytes());
    msg
}

/// Convenience `Vec<u8>` wrapper around [`build_verdict_msg_array`].
pub fn build_verdict_msg(
    queue_num: u16,
    packet_id: u32,
    verdict: u32,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    build_verdict_msg_array(queue_num, packet_id, verdict, seq, pid).to_vec()
}

/// Decoded queued packet received from the kernel over `NFQNL_MSG_PACKET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfqPacket<'a> {
    pub queue_num: u16,
    pub packet_id: u32,
    pub hw_protocol: u16,
    pub hook: u8,
    pub mark: u32,
    pub payload: &'a [u8],
}

/// Decoded netlink message from a `NETLINK_NETFILTER` datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedNetlinkMsg<'a> {
    Packet(NfqPacket<'a>),
    Ack { seq: u32 },
    Error { seq: u32, errno: i32 },
    Noop,
    Done,
    Other { msg_type: u16 },
}

/// Parses one or more concatenated netlink messages from a `recv()` buffer.
pub fn parse_netlink_messages(buf: &[u8]) -> Vec<ParsedNetlinkMsg<'_>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let packet_msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;

    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;

        if nlmsg_len < NLMSG_HDRLEN || offset.saturating_add(nlmsg_len) > buf.len() {
            break;
        }

        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
        let nlmsg_seq = u32::from_ne_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]);
        let body = &buf[offset + NLMSG_HDRLEN..offset + nlmsg_len];

        if nlmsg_type == NLMSG_NOOP {
            out.push(ParsedNetlinkMsg::Noop);
        } else if nlmsg_type == NLMSG_DONE {
            out.push(ParsedNetlinkMsg::Done);
        } else if nlmsg_type == NLMSG_ERROR {
            if body.len() >= 4 {
                let err_code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                let orig_seq = if body.len() >= 4 + NLMSG_HDRLEN {
                    u32::from_ne_bytes([body[12], body[13], body[14], body[15]])
                } else {
                    nlmsg_seq
                };
                if err_code == 0 {
                    out.push(ParsedNetlinkMsg::Ack { seq: orig_seq });
                } else {
                    let errno = if err_code < 0 {
                        err_code.saturating_neg()
                    } else {
                        err_code
                    };
                    out.push(ParsedNetlinkMsg::Error {
                        seq: orig_seq,
                        errno,
                    });
                }
            }
        } else if nlmsg_type == packet_msg_type {
            if let Some(pkt) = parse_nfq_packet_body(body) {
                out.push(ParsedNetlinkMsg::Packet(pkt));
            }
        } else {
            out.push(ParsedNetlinkMsg::Other {
                msg_type: nlmsg_type,
            });
        }

        let step = align4(nlmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    out
}

fn parse_nfq_packet_body(body: &[u8]) -> Option<NfqPacket<'_>> {
    if body.len() < NFGENMSG_LEN {
        return None;
    }

    let queue_num = u16::from_be_bytes([body[2], body[3]]);
    let mut attr_off = NFGENMSG_LEN;
    let mut packet_id: Option<u32> = None;
    let mut hw_protocol: u16 = 0;
    let mut hook: u8 = 0;
    let mut mark: u32 = 0;
    let mut payload: Option<&[u8]> = None;

    while attr_off + NLA_HDRLEN <= body.len() {
        let nla_len = u16::from_ne_bytes([body[attr_off], body[attr_off + 1]]) as usize;
        let nla_type =
            u16::from_ne_bytes([body[attr_off + 2], body[attr_off + 3]]) & NLA_TYPE_MASK;

        if nla_len < NLA_HDRLEN || attr_off.saturating_add(nla_len) > body.len() {
            break;
        }

        let val = &body[attr_off + NLA_HDRLEN..attr_off + nla_len];
        match nla_type {
            NFQA_PACKET_HDR if val.len() >= 7 => {
                packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                hw_protocol = u16::from_be_bytes([val[4], val[5]]);
                hook = val[6];
            }
            NFQA_MARK if val.len() >= 4 => {
                mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_PAYLOAD => {
                payload = Some(val);
            }
            _ => {}
        }

        let step = align4(nla_len);
        if step == 0 {
            break;
        }
        attr_off = attr_off.saturating_add(step);
    }

    let packet_id = packet_id?;
    Some(NfqPacket {
        queue_num,
        packet_id,
        hw_protocol,
        hook,
        mark,
        payload: payload.unwrap_or(&[]),
    })
}

// ---------------------------------------------------------------------------
// Low-level RAII sockets: NFQUEUE netlink socket + raw IPv4/IPv6 injector
// ---------------------------------------------------------------------------

struct RawFdGuard(libc::c_int);

impl Drop for RawFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

fn setsockopt_raw<T>(
    fd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            val as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct NfqueueSocket {
    fd: RawFdGuard,
    queue_num: u16,
    port_id: u32,
    seq: u32,
}

impl NfqueueSocket {
    fn open_and_bind(queue_num: u16) -> Result<Self> {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error())
                .context("failed to create AF_NETLINK NETLINK_NETFILTER socket");
        }
        let fd = RawFdGuard(raw_fd);

        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        local.nl_pid = 0; // kernel auto-assigns unique port id
        local.nl_groups = 0;

        let rc = unsafe {
            libc::bind(
                fd.0,
                &local as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error())
                .context("failed to bind AF_NETLINK socket");
        }

        let mut bound: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut bound_len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockname(
                fd.0,
                &mut bound as *mut libc::sockaddr_nl as *mut libc::sockaddr,
                &mut bound_len,
            )
        };
        let port_id = if rc == 0 { bound.nl_pid } else { 0 };

        // Configure SO_RCVTIMEO so the blocking loop wakes up to poll shutdown_rx.
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        tv.tv_sec = 0;
        tv.tv_usec = RECV_TIMEOUT_USEC as libc::suseconds_t;
        setsockopt_raw(fd.0, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv)
            .context("failed to set SO_RCVTIMEO on netlink socket")?;

        // Best-effort receive buffer enlargement and ENOBUFS suppression.
        for rcvbuf in [4 * 1024 * 1024_i32, 1024 * 1024_i32] {
            let val: libc::c_int = rcvbuf;
            if setsockopt_raw(fd.0, libc::SOL_SOCKET, libc::SO_RCVBUF, &val).is_ok() {
                break;
            }
        }
        let one: libc::c_int = 1;
        let _ = setsockopt_raw(fd.0, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one);

        let mut sock = Self {
            fd,
            queue_num,
            port_id,
            seq: 0,
        };
        sock.configure()?;
        Ok(sock)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

    fn send_to_kernel(&self, bytes: &[u8]) -> io::Result<()> {
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        kernel.nl_pid = 0;
        kernel.nl_groups = 0;

        loop {
            let sent = unsafe {
                libc::sendto(
                    self.fd.0,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len(),
                    0,
                    &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if (sent as usize) != bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short netlink sendto: {sent}/{} bytes", bytes.len()),
                ));
            }
            return Ok(());
        }
    }

    fn recv_once(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let n = unsafe {
            libc::recv(
                self.fd.0,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(code)
                    if code == libc::EAGAIN
                        || code == libc::EWOULDBLOCK
                        || code == libc::EINTR =>
                {
                    Ok(None)
                }
                _ => Err(err),
            }
        } else {
            Ok(Some(n as usize))
        }
    }

    fn wait_for_ack(&mut self, expected_seq: u32) -> std::result::Result<(), io::Error> {
        let mut buf = [0u8; 4096];
        for _ in 0..8 {
            match self.recv_once(&mut buf)? {
                None => continue,
                Some(n) => {
                    for msg in parse_netlink_messages(&buf[..n]) {
                        match msg {
                            ParsedNetlinkMsg::Ack { seq } if seq == expected_seq => {
                                return Ok(());
                            }
                            ParsedNetlinkMsg::Error { seq, errno } if seq == expected_seq => {
                                return Err(io::Error::from_raw_os_error(errno));
                            }
                            ParsedNetlinkMsg::Packet(pkt) => {
                                let _ = self.send_verdict(pkt.packet_id, NF_ACCEPT);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for NFQUEUE netlink ACK (seq={expected_seq})"),
        ))
    }

    fn configure(&mut self) -> Result<()> {
        let bind_seq = self.next_seq();
        let bind_msg = build_config_bind_msg(self.queue_num, bind_seq, self.port_id);
        self.send_to_kernel(&bind_msg)
            .context("failed to send NFQNL_CFG_CMD_BIND")?;
        self.wait_for_ack(bind_seq).with_context(|| {
            format!(
                "kernel rejected NFQUEUE bind on queue {} (ensure CAP_NET_ADMIN and nfnetlink_queue support)",
                self.queue_num
            )
        })?;

        let params_seq = self.next_seq();
        let params_msg = build_config_params_msg(
            self.queue_num,
            params_seq,
            self.port_id,
            DEFAULT_COPY_RANGE,
            Some(DEFAULT_QUEUE_MAXLEN),
            true,
        );
        self.send_to_kernel(&params_msg)
            .context("failed to send NFQNL_CFG_PARAMS")?;
        if let Err(err) = self.wait_for_ack(params_seq) {
            let code = err.raw_os_error();
            if code == Some(libc::EOPNOTSUPP) || code == Some(libc::EINVAL) {
                warn!(
                    %err,
                    "kernel rejected NFQA_CFG_F_FAIL_OPEN; retrying NFQNL_COPY_PACKET without queue flags"
                );
                let fallback_seq = self.next_seq();
                let fallback_msg = build_config_params_msg(
                    self.queue_num,
                    fallback_seq,
                    self.port_id,
                    DEFAULT_COPY_RANGE,
                    Some(DEFAULT_QUEUE_MAXLEN),
                    false,
                );
                self.send_to_kernel(&fallback_msg)
                    .context("failed to send fallback NFQNL_CFG_PARAMS")?;
                self.wait_for_ack(fallback_seq)
                    .context("kernel rejected fallback NFQUEUE copy mode config")?;
            } else {
                return Err(err).context("kernel rejected NFQUEUE copy mode config");
            }
        }

        Ok(())
    }

    fn send_verdict(&mut self, packet_id: u32, verdict: u32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_verdict_msg_array(self.queue_num, packet_id, verdict, seq, self.port_id);
        self.send_to_kernel(&msg)
    }

    fn unbind(&mut self) {
        let seq = self.next_seq();
        let msg = build_config_unbind_msg(self.queue_num, seq, self.port_id);
        let _ = self.send_to_kernel(&msg);
    }
}

struct RawInjector {
    raw_v4: RawFdGuard,
    raw_v6: Option<RawFdGuard>,
}

impl RawInjector {
    fn open(mark: u32) -> Result<Self> {
        let v4_fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if v4_fd < 0 {
            return Err(io::Error::last_os_error())
                .context("failed to open AF_INET SOCK_RAW IPPROTO_RAW socket (requires CAP_NET_RAW)");
        }
        let raw_v4 = RawFdGuard(v4_fd);
        let one: libc::c_int = 1;
        setsockopt_raw(raw_v4.0, libc::IPPROTO_IP, libc::IP_HDRINCL, &one)
            .context("failed to enable IP_HDRINCL on IPv4 raw socket")?;
        setsockopt_raw(raw_v4.0, libc::SOL_SOCKET, libc::SO_MARK, &mark)
            .context("failed to set SO_MARK on IPv4 raw socket")?;

        let raw_v6 = match open_raw_v6(mark) {
            Ok(fd) => Some(fd),
            Err(err) => {
                warn!(
                    %err,
                    "IPv6 raw socket unavailable; IPv6 packets will fail open via NF_ACCEPT"
                );
                None
            }
        };

        Ok(Self { raw_v4, raw_v6 })
    }

    fn inject_packet(&self, pkt: &[u8]) -> Result<()> {
        if pkt.is_empty() {
            bail!("cannot inject empty IP packet");
        }
        let version = pkt[0] >> 4;
        match version {
            4 => self.inject_ipv4(pkt),
            6 => self.inject_ipv6(pkt),
            other => bail!("unsupported IP version {other} for raw injection"),
        }
    }

    fn inject_ipv4(&self, pkt: &[u8]) -> Result<()> {
        if pkt.len() < 20 {
            bail!("IPv4 packet shorter than 20 bytes ({})", pkt.len());
        }
        let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        dst.sin_family = libc::AF_INET as libc::sa_family_t;
        dst.sin_port = 0;
        dst.sin_addr.s_addr = u32::from_ne_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);

        loop {
            let sent = unsafe {
                libc::sendto(
                    self.raw_v4.0,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err).context("IPv4 raw sendto failed");
            }
            if (sent as usize) != pkt.len() {
                bail!("short IPv4 raw sendto: {sent}/{} bytes", pkt.len());
            }
            return Ok(());
        }
    }

    fn inject_ipv6(&self, pkt: &[u8]) -> Result<()> {
        let Some(ref raw_v6) = self.raw_v6 else {
            bail!("IPv6 raw injection socket is not available");
        };
        if pkt.len() < 40 {
            bail!("IPv6 packet shorter than 40 bytes ({})", pkt.len());
        }
        let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        dst.sin6_port = 0; // Linux AF_INET6 SOCK_RAW requires sin6_port == 0
        dst.sin6_addr.s6_addr.copy_from_slice(&pkt[24..40]);

        loop {
            let sent = unsafe {
                libc::sendto(
                    raw_v6.0,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err).context("IPv6 raw sendto failed");
            }
            if (sent as usize) != pkt.len() {
                bail!("short IPv6 raw sendto: {sent}/{} bytes", pkt.len());
            }
            return Ok(());
        }
    }
}

fn open_raw_v6(mark: u32) -> Result<RawFdGuard> {
    let v6_fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if v6_fd < 0 {
        return Err(io::Error::last_os_error())
            .context("failed to open AF_INET6 SOCK_RAW IPPROTO_RAW socket");
    }
    let raw_v6 = RawFdGuard(v6_fd);
    let one: libc::c_int = 1;
    setsockopt_raw(raw_v6.0, libc::IPPROTO_IPV6, IPV6_HDRINCL, &one)
        .context("failed to enable IPV6_HDRINCL on IPv6 raw socket")?;
    setsockopt_raw(raw_v6.0, libc::SOL_SOCKET, libc::SO_MARK, &mark)
        .context("failed to set SO_MARK on IPv6 raw socket")?;
    Ok(raw_v6)
}

// ---------------------------------------------------------------------------
// Minimal IPv4/IPv6 metadata extraction for bypass_ips / protocol gating
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketMeta {
    dst_ip: IpAddr,
    proto: u8,
    dst_port: Option<u16>,
}

fn inspect_ip_packet(pkt: &[u8]) -> Option<PacketMeta> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = pkt[9];
            let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let dst_port = if (proto == IPPROTO_TCP_U8 || proto == IPPROTO_UDP_U8)
                && pkt.len() >= ihl + 4
            {
                Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
            } else {
                None
            };
            Some(PacketMeta {
                dst_ip,
                proto,
                dst_port,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
            let mut next_hdr = pkt[6];
            let mut offset = 40usize;

            for _ in 0..8 {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if offset + 2 > pkt.len() {
                            return Some(PacketMeta {
                                dst_ip,
                                proto: next_hdr,
                                dst_port: None,
                            });
                        }
                        let hdr_len = (pkt[offset + 1] as usize + 1) * 8;
                        next_hdr = pkt[offset];
                        offset = offset.saturating_add(hdr_len);
                    }
                    // Fragment header (44): fixed 8 bytes
                    44 => {
                        if offset + 8 > pkt.len() {
                            return Some(PacketMeta {
                                dst_ip,
                                proto: next_hdr,
                                dst_port: None,
                            });
                        }
                        next_hdr = pkt[offset];
                        offset = offset.saturating_add(8);
                    }
                    // Authentication Header (51): (len + 2) * 4 bytes
                    51 => {
                        if offset + 2 > pkt.len() {
                            return Some(PacketMeta {
                                dst_ip,
                                proto: next_hdr,
                                dst_port: None,
                            });
                        }
                        let hdr_len = (pkt[offset + 1] as usize + 2) * 4;
                        next_hdr = pkt[offset];
                        offset = offset.saturating_add(hdr_len);
                    }
                    _ => break,
                }
            }

            let dst_port = if (next_hdr == IPPROTO_TCP_U8 || next_hdr == IPPROTO_UDP_U8)
                && offset + 4 <= pkt.len()
            {
                Some(u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]))
            } else {
                None
            };
            Some(PacketMeta {
                dst_ip,
                proto: next_hdr,
                dst_port,
            })
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Packet processing & main NFQUEUE engine entrypoint
// ---------------------------------------------------------------------------

fn should_shutdown(shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    if *shutdown_rx.borrow_and_update() {
        return true;
    }
    shutdown_rx.has_changed().is_err()
}

fn process_queued_packet(
    pkt: &NfqPacket<'_>,
    cfg: &PacketEngineConfig,
    bypass_ips: &HashSet<IpAddr>,
    injector: &RawInjector,
    stats: &PacketEngineStats,
) -> u32 {
    stats.packets_inspected.fetch_add(1, Ordering::Relaxed);

    // Defense-in-depth loop guard alongside kernel firewall mark exclusion.
    if (pkt.mark & INJECTION_MARK) == INJECTION_MARK {
        return NF_ACCEPT;
    }

    if pkt.payload.is_empty() {
        return NF_ACCEPT;
    }

    let Some(meta) = inspect_ip_packet(pkt.payload) else {
        return NF_ACCEPT;
    };

    if !bypass_ips.is_empty() && bypass_ips.contains(&meta.dst_ip) {
        return NF_ACCEPT;
    }

    match meta.proto {
        IPPROTO_UDP_U8 => {
            if cfg.block_quic && meta.dst_port == Some(443) {
                stats.udp_desynced.fetch_add(1, Ordering::Relaxed);
                return NF_DROP;
            }
            if !cfg.desync_udp {
                return NF_ACCEPT;
            }
        }
        IPPROTO_TCP_U8 => {
            if !cfg.desync_tcp {
                return NF_ACCEPT;
            }
        }
        _ => return NF_ACCEPT,
    }

    match craft::craft_desync_packets(
        pkt.payload,
        cfg.bad_checksum_fake,
        cfg.low_ttl_fake,
        cfg.split_pos,
        cfg.fake_repeats,
    ) {
        Ok(Some(seq)) if !seq.packets.is_empty() => {
            for raw_pkt in &seq.packets {
                if let Err(err) = injector.inject_packet(raw_pkt) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    debug!(
                        %err,
                        packet_id = pkt.packet_id,
                        "raw packet injection failed; failing open with NF_ACCEPT"
                    );
                    return NF_ACCEPT;
                }
            }
            if seq.is_tcp {
                stats.tcp_desynced.fetch_add(1, Ordering::Relaxed);
            } else {
                stats.udp_desynced.fetch_add(1, Ordering::Relaxed);
            }
            if seq.fake_count > 0 {
                stats
                    .fakes_injected
                    .fetch_add(seq.fake_count as u64, Ordering::Relaxed);
            }
            NF_DROP
        }
        Ok(_) => NF_ACCEPT,
        Err(err) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            debug!(
                %err,
                packet_id = pkt.packet_id,
                "craft_desync_packets failed; failing open with NF_ACCEPT"
            );
            NF_ACCEPT
        }
    }
}

fn run_nfqueue_blocking(
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if should_shutdown(&mut shutdown_rx) {
        return Ok(());
    }

    // Open sockets before installing firewall rules so traffic hits an already
    // bound queue and failed socket setup never mutates firewall state.
    let mut nfq = NfqueueSocket::open_and_bind(NFQUEUE_NUM)?;
    let injector = RawInjector::open(INJECTION_MARK)?;
    let mut rule_guard = NfqueueRuleGuard::install(&cfg)?;

    let bypass_ips: HashSet<IpAddr> = cfg.bypass_ips.iter().copied().collect();
    let mut recv_buf = vec![0u8; RECV_BUF_SIZE];

    info!(
        queue = NFQUEUE_NUM,
        mark = %format_args!("0x{INJECTION_MARK:x}"),
        "Linux NFQUEUE packet desync engine started"
    );

    while !should_shutdown(&mut shutdown_rx) {
        match nfq.recv_once(&mut recv_buf) {
            Ok(None) => continue,
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                let messages = parse_netlink_messages(&recv_buf[..n]);
                for msg in messages {
                    match msg {
                        ParsedNetlinkMsg::Packet(pkt) => {
                            let verdict = process_queued_packet(
                                &pkt,
                                &cfg,
                                &bypass_ips,
                                &injector,
                                &stats,
                            );
                            if let Err(err) = nfq.send_verdict(pkt.packet_id, verdict) {
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                                warn!(
                                    %err,
                                    packet_id = pkt.packet_id,
                                    verdict,
                                    "failed to send NFQUEUE verdict"
                                );
                            }
                        }
                        ParsedNetlinkMsg::Error { seq, errno } => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            debug!(seq, errno, "received netlink error message from NFQUEUE");
                        }
                        _ => {}
                    }
                }
            }
            Err(err) => {
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    debug!("netlink receive buffer overflowed (ENOBUFS); continuing");
                    continue;
                }
                stats.errors.fetch_add(1, Ordering::Relaxed);
                warn!(%err, "fatal error reading from NFQUEUE netlink socket");
                rule_guard.teardown();
                nfq.unbind();
                return Err(err).context("NFQUEUE netlink recv failed");
            }
        }
    }

    // Remove kernel firewall rules first so no new packets enter the queue
    // while unbinding and closing the netlink socket.
    rule_guard.teardown();
    nfq.unbind();
    info!("Linux NFQUEUE packet desync engine stopped cleanly");
    Ok(())
}

/// Runs the native Linux NFQUEUE packet desync engine until `shutdown_rx`
/// signals `true` or closes.
pub async fn run_nfqueue_engine(
    cfg: PacketEngineConfig,
    stats: Arc<PacketEngineStats>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    tokio::task::spawn_blocking(move || run_nfqueue_blocking(cfg, stats, shutdown_rx))
        .await
        .map_err(|err| anyhow!("NFQUEUE blocking worker task panicked or cancelled: {err}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_packet_nlmsg(
        queue_num: u16,
        packet_id: u32,
        hw_protocol: u16,
        hook: u8,
        mark: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = begin_nfq_msg(NFQNL_MSG_PACKET, 0, 7, 1234, AF_INET_U16 as u8, queue_num);

        // NFQA_PACKET_HDR: 7 bytes packed (__be32 id, __be16 hw_proto, u8 hook)
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&packet_id.to_be_bytes());
        hdr[4..6].copy_from_slice(&hw_protocol.to_be_bytes());
        hdr[6] = hook;
        append_nlattr(&mut buf, NFQA_PACKET_HDR, &hdr);

        if let Some(m) = mark {
            append_nlattr(&mut buf, NFQA_MARK, &m.to_be_bytes());
        }

        // Unknown attribute (e.g. NFQA_IFINDEX_OUTDEV = 6) to verify parser skips it.
        append_nlattr(&mut buf, 6, &2u32.to_be_bytes());

        append_nlattr(&mut buf, NFQA_PAYLOAD, payload);
        finalize_nlmsg(&mut buf);
        buf
    }

    fn build_synthetic_nlmsg_error(orig_seq: u32, err_code: i32) -> Vec<u8> {
        let total_len: u32 = (NLMSG_HDRLEN + 4 + NLMSG_HDRLEN) as u32;
        let mut buf = Vec::with_capacity(total_len as usize);
        buf.extend_from_slice(&total_len.to_ne_bytes());
        buf.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());

        buf.extend_from_slice(&err_code.to_ne_bytes());

        // Original nlmsghdr embedded in nlmsgerr
        buf.extend_from_slice(&(NLMSG_HDRLEN as u32).to_ne_bytes());
        buf.extend_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG).to_ne_bytes());
        buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        buf.extend_from_slice(&orig_seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf
    }

    #[test]
    fn test_build_config_bind_msg_layout() {
        let msg = build_config_bind_msg(NFQUEUE_NUM, 1, 999);
        assert_eq!(msg.len(), 28);
        assert_eq!(u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]), 28);
        assert_eq!(
            u16::from_ne_bytes([msg[4], msg[5]]),
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG
        );
        assert_eq!(
            u16::from_ne_bytes([msg[6], msg[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]), 1);
        assert_eq!(
            u32::from_ne_bytes([msg[12], msg[13], msg[14], msg[15]]),
            999
        );
        assert_eq!(msg[16], AF_UNSPEC_U8);
        assert_eq!(msg[17], NFNETLINK_V0);
        assert_eq!(u16::from_be_bytes([msg[18], msg[19]]), NFQUEUE_NUM);

        // NFQA_CFG_CMD attribute
        assert_eq!(u16::from_ne_bytes([msg[20], msg[21]]), 8);
        assert_eq!(u16::from_ne_bytes([msg[22], msg[23]]), NFQA_CFG_CMD);
        assert_eq!(msg[24], NFQNL_CFG_CMD_BIND);
        assert_eq!(msg[25], 0);
        assert_eq!(u16::from_be_bytes([msg[26], msg[27]]), AF_INET_U16);
    }

    #[test]
    fn test_build_config_params_msg_alignment_and_flags() {
        let msg = build_config_params_msg(NFQUEUE_NUM, 2, 42, 0xffff, Some(4096), true);
        // 20 header + 12 params (4+5+3 pad) + 8 maxlen + 8 flags + 8 mask = 56 bytes
        assert_eq!(msg.len(), 56);
        assert_eq!(u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]), 56);

        // NFQA_CFG_PARAMS at offset 20: nla_len = 9 (excluding 3 pad bytes)
        assert_eq!(u16::from_ne_bytes([msg[20], msg[21]]), 9);
        assert_eq!(u16::from_ne_bytes([msg[22], msg[23]]), NFQA_CFG_PARAMS);
        assert_eq!(
            u32::from_be_bytes([msg[24], msg[25], msg[26], msg[27]]),
            0xffff
        );
        assert_eq!(msg[28], NFQNL_COPY_PACKET);
        assert_eq!(&msg[29..32], &[0, 0, 0]);

        // NFQA_CFG_QUEUE_MAXLEN at offset 32
        assert_eq!(u16::from_ne_bytes([msg[32], msg[33]]), 8);
        assert_eq!(
            u16::from_ne_bytes([msg[34], msg[35]]),
            NFQA_CFG_QUEUE_MAXLEN
        );
        assert_eq!(
            u32::from_be_bytes([msg[36], msg[37], msg[38], msg[39]]),
            4096
        );

        // NFQA_CFG_FLAGS at offset 40 and NFQA_CFG_MASK at offset 48
        assert_eq!(u16::from_ne_bytes([msg[42], msg[43]]), NFQA_CFG_FLAGS);
        assert_eq!(
            u32::from_be_bytes([msg[44], msg[45], msg[46], msg[47]]),
            NFQA_CFG_F_FAIL_OPEN
        );
        assert_eq!(u16::from_ne_bytes([msg[50], msg[51]]), NFQA_CFG_MASK);
        assert_eq!(
            u32::from_be_bytes([msg[52], msg[53], msg[54], msg[55]]),
            NFQA_CFG_F_FAIL_OPEN
        );
    }

    #[test]
    fn test_build_verdict_msg_accept_and_drop() {
        let accept = build_verdict_msg(NFQUEUE_NUM, 0x0102_0304, NF_ACCEPT, 11, 77);
        assert_eq!(accept.len(), 32);
        assert_eq!(
            u32::from_ne_bytes([accept[0], accept[1], accept[2], accept[3]]),
            32
        );
        assert_eq!(
            u16::from_ne_bytes([accept[4], accept[5]]),
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT
        );
        assert_eq!(u16::from_ne_bytes([accept[6], accept[7]]), NLM_F_REQUEST);
        assert_eq!(
            u32::from_ne_bytes([accept[8], accept[9], accept[10], accept[11]]),
            11
        );
        assert_eq!(
            u32::from_ne_bytes([accept[12], accept[13], accept[14], accept[15]]),
            77
        );
        assert_eq!(u16::from_be_bytes([accept[18], accept[19]]), NFQUEUE_NUM);
        assert_eq!(u16::from_ne_bytes([accept[20], accept[21]]), 12);
        assert_eq!(
            u16::from_ne_bytes([accept[22], accept[23]]),
            NFQA_VERDICT_HDR
        );
        assert_eq!(
            u32::from_be_bytes([accept[24], accept[25], accept[26], accept[27]]),
            NF_ACCEPT
        );
        assert_eq!(
            u32::from_be_bytes([accept[28], accept[29], accept[30], accept[31]]),
            0x0102_0304
        );

        let drop_msg = build_verdict_msg(NFQUEUE_NUM, 99, NF_DROP, 12, 77);
        assert_eq!(
            u32::from_be_bytes([drop_msg[24], drop_msg[25], drop_msg[26], drop_msg[27]]),
            NF_DROP
        );
        assert_eq!(
            u32::from_be_bytes([drop_msg[28], drop_msg[29], drop_msg[30], drop_msg[31]]),
            99
        );
    }

    #[test]
    fn test_parse_netlink_packet_and_multi_message_batch() {
        // Odd-length payload (5 bytes) exercises NLA and NLMSG 4-byte padding.
        let sample_payload = [0x45u8, 0x00, 0x00, 0x28, 0xaa];
        let mut wire = build_synthetic_packet_nlmsg(
            NFQUEUE_NUM,
            4242,
            0x0800,
            3, // NF_INET_LOCAL_OUT
            Some(INJECTION_MARK),
            &sample_payload,
        );
        wire.extend_from_slice(&build_synthetic_nlmsg_error(5, 0));
        wire.extend_from_slice(&build_synthetic_nlmsg_error(6, -libc::EBUSY));

        let parsed = parse_netlink_messages(&wire);
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0],
            ParsedNetlinkMsg::Packet(NfqPacket {
                queue_num: NFQUEUE_NUM,
                packet_id: 4242,
                hw_protocol: 0x0800,
                hook: 3,
                mark: INJECTION_MARK,
                payload: &sample_payload,
            })
        );
        assert_eq!(parsed[1], ParsedNetlinkMsg::Ack { seq: 5 });
        assert_eq!(
            parsed[2],
            ParsedNetlinkMsg::Error {
                seq: 6,
                errno: libc::EBUSY
            }
        );
    }

    #[test]
    fn test_parse_netlink_malformed_inputs_safe() {
        assert!(parse_netlink_messages(&[]).is_empty());
        assert!(parse_netlink_messages(&[0u8; 8]).is_empty());
        // Zero nlmsg_len must terminate immediately instead of looping.
        assert!(parse_netlink_messages(&[0u8; 32]).is_empty());
        // Oversized nlmsg_len must not panic.
        let mut bad = [0u8; 20];
        bad[0..4].copy_from_slice(&999u32.to_ne_bytes());
        assert!(parse_netlink_messages(&bad).is_empty());
    }

    #[test]
    fn test_nft_ruleset_and_delete_args() {
        let full = build_nft_ruleset(NFQUEUE_NUM, INJECTION_MARK, true, true);
        assert!(full.contains("table inet vdpi_packet {"));
        assert!(full.contains("chain output {"));
        assert!(full.contains("meta mark & 0x5644 == 0x5644 return"));
        assert!(full.contains("tcp dport { 80, 443 } queue num 5644 bypass"));
        assert!(full.contains("udp dport { 443, 3478, 50000-65535 } queue num 5644 bypass"));

        let tcp_only = build_nft_ruleset(NFQUEUE_NUM, INJECTION_MARK, true, false);
        assert!(tcp_only.contains("tcp dport { 80, 443 }"));
        assert!(!tcp_only.contains("udp dport"));

        let udp_only = build_nft_ruleset(NFQUEUE_NUM, INJECTION_MARK, false, true);
        assert!(!udp_only.contains("tcp dport"));
        assert!(udp_only.contains("udp dport { 443, 3478, 50000-65535 }"));

        assert_eq!(
            build_nft_delete_args(),
            vec![
                "delete".to_string(),
                "table".to_string(),
                "inet".to_string(),
                "vdpi_packet".to_string(),
            ]
        );
    }

    #[test]
    fn test_iptables_rule_args_and_delete_parsing() {
        let specs = build_iptables_rule_specs(NFQUEUE_NUM, INJECTION_MARK, true, true);
        assert_eq!(specs.len(), 5);
        for spec in &specs {
            assert_eq!(spec[0], "OUTPUT");
            assert!(spec
                .windows(4)
                .any(|w| w.iter().map(String::as_str).eq(["-m", "mark", "!", "--mark"])));
            assert!(spec.iter().any(|arg| arg == "0x5644/0x5644"));
            assert!(spec
                .windows(4)
                .any(|w| w.iter().map(String::as_str).eq(["-j", "NFQUEUE", "--queue-num", "5644"])));
            assert!(spec.iter().any(|arg| arg == "--queue-bypass"));
            assert!(spec.iter().any(|arg| arg == IPTABLES_RULE_TAG));
        }

        assert_eq!(
            build_iptables_rule_specs(NFQUEUE_NUM, INJECTION_MARK, true, false).len(),
            2
        );
        assert_eq!(
            build_iptables_rule_specs(NFQUEUE_NUM, INJECTION_MARK, false, true).len(),
            3
        );

        let line = "-A OUTPUT -p tcp -m tcp --dport 443 -m mark ! --mark 0x5644/0x5644 -m comment --comment \"vdpi_packet_nfq\" -j NFQUEUE --queue-num 5644 --queue-bypass";
        let del = parse_iptables_delete_args(line, IPTABLES_RULE_TAG).expect("should match tag");
        assert_eq!(del[0], "-D");
        assert_eq!(del[1], "OUTPUT");
        assert!(del.iter().any(|arg| arg == "vdpi_packet_nfq"));

        let unrelated = "-A OUTPUT -p tcp --dport 22 -j ACCEPT";
        assert!(parse_iptables_delete_args(unrelated, IPTABLES_RULE_TAG).is_none());
    }

    #[test]
    fn test_inspect_ip_packet_v4_and_v6() {
        // Minimal IPv4 + TCP header (24 bytes): dst 1.1.1.1:443
        let mut v4 = vec![0u8; 24];
        v4[0] = 0x45;
        v4[9] = IPPROTO_TCP_U8;
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        v4[22..24].copy_from_slice(&443u16.to_be_bytes());
        let meta = inspect_ip_packet(&v4).expect("valid ipv4");
        assert_eq!(meta.dst_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(meta.proto, IPPROTO_TCP_U8);
        assert_eq!(meta.dst_port, Some(443));

        // Minimal IPv6 + Hop-by-Hop ext hdr (8 bytes) + UDP header (4 bytes): dst [2606:4700::1]:443
        let mut v6 = vec![0u8; 40 + 8 + 4];
        v6[0] = 0x60;
        v6[6] = 0; // Hop-by-Hop extension header
        v6[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
        v6[40] = IPPROTO_UDP_U8; // next_header inside Hop-by-Hop
        v6[41] = 0; // hdr ext len = (0 + 1) * 8 = 8 bytes
        v6[48 + 2..48 + 4].copy_from_slice(&443u16.to_be_bytes());
        let meta6 = inspect_ip_packet(&v6).expect("valid ipv6");
        assert_eq!(
            meta6.dst_ip,
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(meta6.proto, IPPROTO_UDP_U8);
        assert_eq!(meta6.dst_port, Some(443));
    }
}
