// SPDX-License-Identifier: AGPL-3.0-or-later
//! RFC 3720 iSCSI Target Engine & SPC-4 / SBC-3 SCSI Command Processor (`podmesh-iscsi` v2.5.6).
//!
//! Supported Initiators:
//! - Linux `open-iscsi` (`iscsiadm` / `iscsid`)
//! - Microsoft Windows & Hyper-V (`msiscsi.sys` / `iscsicli`)
//! - VMware ESXi Software iSCSI Adapter (`vmkiscsi`)
//! - Citrix XenServer / XCP-ng (`open-iscsi` SR)

#![forbid(unsafe_code)]

use crate::backend::{BackendError, StorageBackend, LOGICAL_BLOCK_SIZE};
use crate::md5::{chap_md5_response, constant_time_eq, decode_iscsi_binary, encode_iscsi_hex};
use std::collections::HashMap;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

// iSCSI Initiator -> Target Opcodes (RFC 3720 Section 10.2.1)
const OP_NOP_OUT: u8 = 0x00;
const OP_SCSI_CMD: u8 = 0x01;
const OP_TASK_MGMT_REQ: u8 = 0x02;
const OP_LOGIN_REQ: u8 = 0x03;
const OP_TEXT_REQ: u8 = 0x04;
const OP_SCSI_DATA_OUT: u8 = 0x05;
const OP_LOGOUT_REQ: u8 = 0x06;

// iSCSI Target -> Initiator Opcodes
const OP_NOP_IN: u8 = 0x20;
const OP_SCSI_RSP: u8 = 0x21;
const OP_TASK_MGMT_RSP: u8 = 0x22;
const OP_LOGIN_RSP: u8 = 0x23;
const OP_TEXT_RSP: u8 = 0x24;
const OP_SCSI_DATA_IN: u8 = 0x25;
const OP_LOGOUT_RSP: u8 = 0x26;
const OP_R2T: u8 = 0x31;

// SCSI SAM Status codes
const SAM_STAT_GOOD: u8 = 0x00;
const SAM_STAT_CHECK_CONDITION: u8 = 0x02;

// SCSI Sense Keys
const SENSE_NO_SENSE: u8 = 0x00;
const SENSE_NOT_READY: u8 = 0x02;
const SENSE_MEDIUM_ERROR: u8 = 0x03;
const SENSE_ILLEGAL_REQUEST: u8 = 0x05;

const MAX_RECV_DATA_SEGMENT_LEN: usize = 262_144; // 256 KiB
const MAX_BURST_LEN: usize = 1_048_576; // 1 MiB
const FIRST_BURST_LEN: usize = 262_144; // 256 KiB

#[derive(Clone, Debug)]
pub struct ChapConfig {
    pub user: String,
    pub secret: Vec<u8>,
    pub mutual_user: Option<String>,
    pub mutual_secret: Option<Vec<u8>>,
}

pub struct TargetContext {
    pub target_iqn: String,
    pub portal_advertise: Option<String>,
    pub backend: StorageBackend,
    pub chap: Option<ChapConfig>,
    pub allow_multi_initiator: bool,
    next_tsih: AtomicU16,
    active_initiator: Mutex<Option<(String, u16)>>,
}

impl TargetContext {
    pub fn new(
        target_iqn: String,
        portal_advertise: Option<String>,
        backend: StorageBackend,
        chap: Option<ChapConfig>,
        allow_multi_initiator: bool,
    ) -> Self {
        Self {
            target_iqn,
            portal_advertise,
            backend,
            chap,
            allow_multi_initiator,
            next_tsih: AtomicU16::new(1),
            active_initiator: Mutex::new(None),
        }
    }

    fn alloc_tsih(&self) -> u16 {
        let v = self.next_tsih.fetch_add(1, Ordering::Relaxed);
        if v == 0 {
            self.next_tsih.fetch_add(1, Ordering::Relaxed)
        } else {
            v
        }
    }
}

#[derive(Debug)]
struct Pdu {
    bhs: [u8; 48],
    data: Vec<u8>,
}

async fn read_pdu(stream: &mut TcpStream) -> Result<Pdu, String> {
    let mut bhs = [0u8; 48];
    stream
        .read_exact(&mut bhs)
        .await
        .map_err(|e| format!("EOF/read error on BHS: {}", e))?;
    let ahs_len = (bhs[4] as usize) * 4;
    if ahs_len > 0 {
        let mut ahs = vec![0u8; ahs_len];
        stream
            .read_exact(&mut ahs)
            .await
            .map_err(|e| format!("AHS read error: {}", e))?;
    }
    let dsl = ((bhs[5] as usize) << 16) | ((bhs[6] as usize) << 8) | (bhs[7] as usize);
    if dsl > 16 * 1024 * 1024 {
        return Err(format!("DataSegmentLength {} exceeds 16 MiB safety cap", dsl));
    }
    let padded = (dsl + 3) & !3;
    let mut raw = vec![0u8; padded];
    if padded > 0 {
        stream
            .read_exact(&mut raw)
            .await
            .map_err(|e| format!("DataSegment read error: {}", e))?;
        raw.truncate(dsl);
    }
    Ok(Pdu { bhs, data: raw })
}

async fn write_pdu(stream: &mut TcpStream, mut bhs: [u8; 48], data: &[u8]) -> Result<(), String> {
    let dsl = data.len();
    bhs[5] = ((dsl >> 16) & 0xff) as u8;
    bhs[6] = ((dsl >> 8) & 0xff) as u8;
    bhs[7] = (dsl & 0xff) as u8;
    stream
        .write_all(&bhs)
        .await
        .map_err(|e| format!("BHS write error: {}", e))?;
    if dsl > 0 {
        stream
            .write_all(data)
            .await
            .map_err(|e| format!("DataSegment write error: {}", e))?;
        let pad = (4 - (dsl % 4)) % 4;
        if pad > 0 {
            let zeroes = [0u8; 3];
            stream
                .write_all(&zeroes[..pad])
                .await
                .map_err(|e| format!("pad write error: {}", e))?;
        }
    }
    Ok(())
}

fn parse_kv_pairs(data: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for part in data.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(part) {
            if let Some((k, v)) = s.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn encode_kv_pairs(pairs: &[(&str, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in pairs {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}

fn os_csprng_bytes(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| e.to_string())?;
        f.read_exact(buf).map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
        static CSPRNG_SEQ: AtomicU64 = AtomicU64::new(1);
        let mut hasher = blake3::Hasher::new();
        // Rust's libstd RandomState::new() draws fresh OS CSPRNG keys via Win32 ProcessPrng / BCryptGenRandom.
        for i in 0..8u64 {
            let rs = RandomState::new();
            let mut h = rs.build_hasher();
            h.write_u64(i ^ CSPRNG_SEQ.fetch_add(1, AtomicOrdering::Relaxed));
            hasher.update(&h.finish().to_le_bytes());
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        hasher.update(&nanos.to_le_bytes());
        hasher.update(&std::process::id().to_le_bytes());
        hasher.finalize_xof().fill(buf);
        Ok(())
    }
}

fn build_fixed_sense(sense_key: u8, asc: u8, ascq: u8) -> [u8; 18] {
    let mut s = [0u8; 18];
    s[0] = 0x70; // Current errors, fixed format
    s[2] = sense_key & 0x0f;
    s[7] = 10; // Additional sense length
    s[12] = asc;
    s[13] = ascq;
    s
}

struct PendingWriteTask {
    cdb: [u8; 16],
    lun_bytes: [u8; 8],
    needed_len: usize,
    buf: Vec<u8>,
    received_bytes: usize,
    r2t_sn: u32,
}

struct SessionState {
    is_discovery: bool,
    initiator_name: String,
    isid: [u8; 6],
    tsih: u16,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_recv_dsl: usize,
    last_sense: [u8; 18],
    next_ttt: u32,
    pending_tasks: HashMap<u32, PendingWriteTask>,
}

impl SessionState {
    fn max_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.wrapping_add(64)
    }

    fn alloc_stat_sn(&mut self) -> u32 {
        let cur = self.stat_sn;
        self.stat_sn = self.stat_sn.wrapping_add(1);
        cur
    }
}

async fn send_login_reject(
    stream: &mut TcpStream,
    isid: [u8; 6],
    itt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    status_class: u8,
    status_detail: u8,
) -> Result<(), String> {
    let mut rsp = [0u8; 48];
    rsp[0] = OP_LOGIN_RSP;
    rsp[2] = 0x00;
    rsp[3] = 0x00;
    rsp[8..14].copy_from_slice(&isid);
    rsp[16..20].copy_from_slice(&itt.to_be_bytes());
    rsp[24..28].copy_from_slice(&stat_sn.to_be_bytes());
    rsp[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());
    rsp[32..36].copy_from_slice(&exp_cmd_sn.wrapping_add(64).to_be_bytes());
    rsp[36] = status_class;
    rsp[37] = status_detail;
    write_pdu(stream, rsp, &[]).await?;
    stream.flush().await.map_err(|e| e.to_string())
}

pub async fn handle_connection(mut stream: TcpStream, ctx: Arc<TargetContext>) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let local_addr = stream.local_addr().ok();

    // =========================================================================
    // Phase 1: RFC 3720 Login Phase (SecurityNegotiation + Operational)
    // =========================================================================
    let mut chap_authenticated = ctx.chap.is_none();
    let mut chap_challenge_issued = false;
    let mut pending_chap_id: u8 = 0;
    let mut pending_chap_challenge = [0u8; 16];
    let mut is_discovery = false;
    let mut target_name_verified = false;
    let mut initiator_name = String::new();
    let mut isid = [0u8; 6];
    let mut stat_sn: u32 = 1;
    let mut exp_cmd_sn: u32 = 0;
    let mut cmd_sn_initialized = false;
    let mut max_recv_dsl = MAX_RECV_DATA_SEGMENT_LEN;
    let tsih: u16;

    loop {
        let pdu = read_pdu(&mut stream).await?;
        let opcode = pdu.bhs[0] & 0x3f;
        if opcode != OP_LOGIN_REQ {
            return Err(format!("expected Login Request (0x03), got 0x{:02x}", opcode));
        }
        let transit = (pdu.bhs[1] & 0x80) != 0;
        let cont = (pdu.bhs[1] & 0x40) != 0;
        if cont {
            return Err("multi-PDU Continue login not supported".to_string());
        }
        let csg = (pdu.bhs[1] >> 2) & 0x03;
        let nsg = pdu.bhs[1] & 0x03;
        isid.copy_from_slice(&pdu.bhs[8..14]);
        let itt = u32::from_be_bytes(pdu.bhs[16..20].try_into().unwrap());
        let cmd_sn = u32::from_be_bytes(pdu.bhs[24..28].try_into().unwrap());
        if !cmd_sn_initialized {
            exp_cmd_sn = cmd_sn;
            cmd_sn_initialized = true;
        }

        let kv = parse_kv_pairs(&pdu.data);
        if let Some(iname) = kv.get("InitiatorName") {
            initiator_name = iname.clone();
        }
        if let Some(stype) = kv.get("SessionType") {
            is_discovery = stype.eq_ignore_ascii_case("Discovery");
        }
        if !is_discovery {
            if let Some(tname) = kv.get("TargetName") {
                if tname != &ctx.target_iqn {
                    // 0x0203 = Target Not Found
                    send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x03)
                        .await?;
                    return Err(format!("unknown TargetName '{}'", tname));
                }
                target_name_verified = true;
            }
        }
        if let Some(mrdsl) = kv.get("MaxRecvDataSegmentLength") {
            if let Ok(v) = mrdsl.parse::<usize>() {
                if v >= 512 {
                    max_recv_dsl = v.min(4 * 1024 * 1024);
                }
            }
        }

        let mut reply_kv: Vec<(&str, String)> = Vec::new();
        let mut resp_transit = false;
        let mut resp_nsg = csg;

        if csg == 0 {
            // SecurityNegotiation stage
            if let Some(ref chap_cfg) = ctx.chap {
                if let Some(auth_methods) = kv.get("AuthMethod") {
                    let supports_chap = auth_methods
                        .split(',')
                        .any(|m| m.trim().eq_ignore_ascii_case("CHAP"));
                    if !supports_chap {
                        send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01)
                            .await?;
                        return Err("initiator refused mandatory CHAP authentication".to_string());
                    }
                    reply_kv.push(("AuthMethod", "CHAP".to_string()));
                    reply_kv.push(("TargetPortalGroupTag", "1".to_string()));
                    resp_transit = false;
                } else if let Some(chap_a) = kv.get("CHAP_A") {
                    let has_md5 = chap_a.split(',').any(|a| a.trim() == "5");
                    if !has_md5 {
                        send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01)
                            .await?;
                        return Err("initiator did not offer CHAP_A=5 (MD5)".to_string());
                    }
                    let mut rnd = [0u8; 17];
                    os_csprng_bytes(&mut rnd)?;
                    pending_chap_id = rnd[0];
                    pending_chap_challenge.copy_from_slice(&rnd[1..17]);
                    chap_challenge_issued = true;
                    reply_kv.push(("CHAP_A", "5".to_string()));
                    reply_kv.push(("CHAP_I", pending_chap_id.to_string()));
                    reply_kv.push(("CHAP_C", encode_iscsi_hex(&pending_chap_challenge)));
                    resp_transit = false;
                } else if let (Some(chap_n), Some(chap_r)) = (kv.get("CHAP_N"), kv.get("CHAP_R")) {
                    if !chap_challenge_issued {
                        send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01)
                            .await?;
                        return Err("initiator sent CHAP_N/CHAP_R before challenge was issued".to_string());
                    }
                    chap_challenge_issued = false;
                    let decoded_r = match decode_iscsi_binary(chap_r) {
                        Ok(b) => b,
                        Err(_) => {
                            send_login_reject(
                                &mut stream,
                                isid,
                                itt,
                                stat_sn,
                                exp_cmd_sn,
                                0x02,
                                0x01,
                            )
                            .await?;
                            return Err("malformed CHAP_R encoding".to_string());
                        }
                    };
                    let expected_r = chap_md5_response(
                        pending_chap_id,
                        &chap_cfg.secret,
                        &pending_chap_challenge,
                    );
                    let user_ok = constant_time_eq(chap_n.as_bytes(), chap_cfg.user.as_bytes());
                    let secret_ok = constant_time_eq(&decoded_r, &expected_r);
                    if !user_ok || !secret_ok {
                        send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01)
                            .await?;
                        return Err(format!("CHAP authentication failed for '{}'", chap_n));
                    }
                    // Optional Mutual CHAP (target authenticates back to initiator)
                    if let (Some(ic_str), Some(cc_str)) = (kv.get("CHAP_I"), kv.get("CHAP_C")) {
                        if let (Some(ref m_user), Some(ref m_secret)) =
                            (&chap_cfg.mutual_user, &chap_cfg.mutual_secret)
                        {
                            let ic = ic_str.parse::<u8>().unwrap_or(0);
                            let cc = decode_iscsi_binary(cc_str).map_err(|e| e.to_string())?;
                            let mr = chap_md5_response(ic, m_secret, &cc);
                            reply_kv.push(("CHAP_N", m_user.clone()));
                            reply_kv.push(("CHAP_R", encode_iscsi_hex(&mr)));
                        }
                    }
                    chap_authenticated = true;
                    if transit {
                        resp_transit = true;
                        resp_nsg = nsg;
                        if nsg == 3 {
                            append_operational_params(&mut reply_kv, is_discovery);
                        }
                    }
                } else {
                    send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01)
                        .await?;
                    return Err("unexpected SecurityNegotiation step while CHAP required".to_string());
                }
            } else {
                // CHAP not required -> accept AuthMethod=None
                reply_kv.push(("AuthMethod", "None".to_string()));
                reply_kv.push(("TargetPortalGroupTag", "1".to_string()));
                if transit {
                    resp_transit = true;
                    resp_nsg = nsg;
                    if nsg == 3 {
                        append_operational_params(&mut reply_kv, is_discovery);
                    }
                }
            }
        } else if csg == 1 {
            // LoginOperationalNegotiation
            if !chap_authenticated {
                // Initiator tried to bypass CSG=0 when CHAP is mandatory!
                send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x01).await?;
                return Err("initiator skipped SecurityNegotiation while CHAP is mandatory".to_string());
            }
            reply_kv.push(("TargetPortalGroupTag", "1".to_string()));
            append_operational_params(&mut reply_kv, is_discovery);
            if transit && nsg == 3 {
                resp_transit = true;
                resp_nsg = 3;
            }
        } else {
            send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x00).await?;
            return Err(format!("invalid CSG {}", csg));
        }

        let entering_ffp = resp_transit && resp_nsg == 3;
        let assigned_tsih = if entering_ffp {
            if initiator_name.trim().is_empty() || (!is_discovery && !target_name_verified) {
                send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x07).await?;
                return Err("missing mandatory InitiatorName or TargetName before Full Feature Phase".to_string());
            }
            let new_tsih = ctx.alloc_tsih();
            if !is_discovery && !ctx.allow_multi_initiator {
                let mut guard = ctx.active_initiator.lock().await;
                if let Some((ref active, _)) = *guard {
                    if active != &initiator_name {
                        send_login_reject(&mut stream, isid, itt, stat_sn, exp_cmd_sn, 0x02, 0x02)
                            .await?;
                        return Err(format!(
                            "single-writer guard rejected concurrent initiator '{}' (active: '{}')",
                            initiator_name, active
                        ));
                    }
                }
                *guard = Some((initiator_name.clone(), new_tsih));
            }
            new_tsih
        } else {
            0
        };

        let mut rsp = [0u8; 48];
        rsp[0] = OP_LOGIN_RSP;
        let mut flags = (csg << 2) | (resp_nsg & 0x03);
        if resp_transit {
            flags |= 0x80;
        }
        rsp[1] = flags;
        rsp[8..14].copy_from_slice(&isid);
        rsp[14..16].copy_from_slice(&assigned_tsih.to_be_bytes());
        rsp[16..20].copy_from_slice(&itt.to_be_bytes());
        let cur_stat_sn = stat_sn;
        stat_sn = stat_sn.wrapping_add(1);
        rsp[24..28].copy_from_slice(&cur_stat_sn.to_be_bytes());
        rsp[28..32].copy_from_slice(&exp_cmd_sn.to_be_bytes());
        rsp[32..36].copy_from_slice(&exp_cmd_sn.wrapping_add(64).to_be_bytes());

        let body = encode_kv_pairs(&reply_kv);
        write_pdu(&mut stream, rsp, &body).await?;
        stream.flush().await.map_err(|e| e.to_string())?;

        if entering_ffp {
            tsih = assigned_tsih;
            break;
        }
    }

    // =========================================================================
    // Phase 2: Full Feature Phase
    // =========================================================================
    let mut sess = SessionState {
        is_discovery,
        initiator_name: initiator_name.clone(),
        isid,
        tsih,
        stat_sn,
        exp_cmd_sn,
        max_recv_dsl,
        last_sense: build_fixed_sense(SENSE_NO_SENSE, 0x00, 0x00),
        next_ttt: 1,
        pending_tasks: HashMap::new(),
    };

    let res = run_full_feature_phase(&mut stream, &ctx, &mut sess, local_addr).await;

    if !sess.is_discovery && !ctx.allow_multi_initiator {
        let mut guard = ctx.active_initiator.lock().await;
        if guard.as_ref().map(|(n, t)| (n.as_str(), *t))
            == Some((sess.initiator_name.as_str(), sess.tsih))
        {
            *guard = None;
        }
    }
    let _ = (sess.isid, sess.tsih);
    res
}

fn append_operational_params(reply_kv: &mut Vec<(&'static str, String)>, is_discovery: bool) {
    reply_kv.push(("HeaderDigest", "None".to_string()));
    reply_kv.push(("DataDigest", "None".to_string()));
    reply_kv.push((
        "MaxRecvDataSegmentLength",
        MAX_RECV_DATA_SEGMENT_LEN.to_string(),
    ));
    reply_kv.push(("DefaultTime2Wait", "2".to_string()));
    reply_kv.push(("DefaultTime2Retain", "0".to_string()));
    reply_kv.push(("ErrorRecoveryLevel", "0".to_string()));
    if !is_discovery {
        reply_kv.push(("InitialR2T", "Yes".to_string()));
        reply_kv.push(("ImmediateData", "Yes".to_string()));
        reply_kv.push(("MaxBurstLength", MAX_BURST_LEN.to_string()));
        reply_kv.push(("FirstBurstLength", FIRST_BURST_LEN.to_string()));
        reply_kv.push(("MaxOutstandingR2T", "1".to_string()));
        reply_kv.push(("DataPDUInOrder", "Yes".to_string()));
        reply_kv.push(("DataSequenceInOrder", "Yes".to_string()));
    }
}

async fn run_full_feature_phase(
    stream: &mut TcpStream,
    ctx: &TargetContext,
    sess: &mut SessionState,
    local_addr: Option<std::net::SocketAddr>,
) -> Result<(), String> {
    loop {
        let pdu = match read_pdu(stream).await {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        let immediate = (pdu.bhs[0] & 0x40) != 0;
        let opcode = pdu.bhs[0] & 0x3f;
        let itt = u32::from_be_bytes(pdu.bhs[16..20].try_into().unwrap());

        if !immediate && opcode != OP_SCSI_DATA_OUT {
            let cmd_sn = u32::from_be_bytes(pdu.bhs[24..28].try_into().unwrap());
            if cmd_sn == sess.exp_cmd_sn {
                sess.exp_cmd_sn = sess.exp_cmd_sn.wrapping_add(1);
            } else if cmd_sn.wrapping_sub(sess.exp_cmd_sn) < 0x8000_0000 {
                sess.exp_cmd_sn = cmd_sn.wrapping_add(1);
            }
        }

        match opcode {
            OP_NOP_OUT => {
                // Only respond if ITT != 0xffffffff
                if itt != 0xffff_ffff {
                    let mut rsp = [0u8; 48];
                    rsp[0] = OP_NOP_IN;
                    rsp[1] = 0x80;
                    rsp[8..16].copy_from_slice(&pdu.bhs[8..16]); // LUN
                    rsp[16..20].copy_from_slice(&itt.to_be_bytes());
                    rsp[20..24].copy_from_slice(&0xffff_ffffu32.to_be_bytes()); // TTT
                    let ssn = sess.alloc_stat_sn();
                    rsp[24..28].copy_from_slice(&ssn.to_be_bytes());
                    rsp[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
                    rsp[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
                    write_pdu(stream, rsp, &pdu.data).await?;
                    stream.flush().await.map_err(|e| e.to_string())?;
                }
            }
            OP_TEXT_REQ => {
                let kv = parse_kv_pairs(&pdu.data);
                let mut reply = Vec::new();
                if kv.contains_key("SendTargets") {
                    let portal = ctx.portal_advertise.clone().unwrap_or_else(|| {
                        local_addr
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| "127.0.0.1:3260".to_string())
                    });
                    reply.extend_from_slice(format!("TargetName={}\0", ctx.target_iqn).as_bytes());
                    reply.extend_from_slice(format!("TargetAddress={},1\0", portal).as_bytes());
                }
                let mut rsp = [0u8; 48];
                rsp[0] = OP_TEXT_RSP;
                rsp[1] = 0x80; // Final
                rsp[16..20].copy_from_slice(&itt.to_be_bytes());
                rsp[20..24].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
                let ssn = sess.alloc_stat_sn();
                rsp[24..28].copy_from_slice(&ssn.to_be_bytes());
                rsp[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
                rsp[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
                write_pdu(stream, rsp, &reply).await?;
                stream.flush().await.map_err(|e| e.to_string())?;
            }
            OP_LOGOUT_REQ => {
                if !sess.is_discovery {
                    let _ = ctx.backend.flush().await;
                }
                let mut rsp = [0u8; 48];
                rsp[0] = OP_LOGOUT_RSP;
                rsp[1] = 0x80;
                rsp[2] = 0x00; // Connection closed successfully
                rsp[16..20].copy_from_slice(&itt.to_be_bytes());
                let ssn = sess.alloc_stat_sn();
                rsp[24..28].copy_from_slice(&ssn.to_be_bytes());
                rsp[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
                rsp[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
                write_pdu(stream, rsp, &[]).await?;
                stream.flush().await.map_err(|e| e.to_string())?;
                return Ok(());
            }
            OP_TASK_MGMT_REQ => {
                let tm_func = pdu.bhs[1] & 0x7f;
                let ref_itt = u32::from_be_bytes(pdu.bhs[20..24].try_into().unwrap());
                match tm_func {
                    1 => {
                        // ABORT TASK: cancel referenced in-flight write task
                        sess.pending_tasks.remove(&ref_itt);
                    }
                    2 | 4 | 5 | 8 => {
                        // ABORT TASK SET / CLEAR TASK SET / LOGICAL UNIT RESET / TARGET WARM RESET
                        sess.pending_tasks.clear();
                    }
                    _ => {}
                }
                let mut rsp = [0u8; 48];
                rsp[0] = OP_TASK_MGMT_RSP;
                rsp[1] = 0x80;
                rsp[2] = 0x00; // Function complete
                rsp[16..20].copy_from_slice(&itt.to_be_bytes());
                let ssn = sess.alloc_stat_sn();
                rsp[24..28].copy_from_slice(&ssn.to_be_bytes());
                rsp[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
                rsp[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
                write_pdu(stream, rsp, &[]).await?;
                stream.flush().await.map_err(|e| e.to_string())?;
            }
            OP_SCSI_CMD => {
                if sess.is_discovery {
                    return Err("SCSI Command forbidden in Discovery session".to_string());
                }
                handle_scsi_command(stream, ctx, sess, pdu).await?;
            }
            OP_SCSI_DATA_OUT => {
                if sess.is_discovery {
                    return Err("Data-Out forbidden in Discovery session".to_string());
                }
                handle_scsi_data_out(stream, ctx, sess, pdu).await?;
            }
            _ => {}
        }
    }
}

async fn send_r2t_pdu(
    stream: &mut TcpStream,
    sess: &mut SessionState,
    itt: u32,
    lun_bytes: [u8; 8],
    r2t_sn: u32,
    offset: usize,
    ask: usize,
) -> Result<(), String> {
    let ttt = sess.next_ttt;
    sess.next_ttt = sess.next_ttt.wrapping_add(1);
    if sess.next_ttt == 0xffff_ffff {
        sess.next_ttt = 1;
    }
    let mut r2t = [0u8; 48];
    r2t[0] = OP_R2T;
    r2t[1] = 0x80;
    r2t[8..16].copy_from_slice(&lun_bytes);
    r2t[16..20].copy_from_slice(&itt.to_be_bytes());
    r2t[20..24].copy_from_slice(&ttt.to_be_bytes());
    r2t[24..28].copy_from_slice(&sess.stat_sn.to_be_bytes()); // R2T carries StatSN without advancing
    r2t[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
    r2t[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
    r2t[36..40].copy_from_slice(&r2t_sn.to_be_bytes());
    r2t[40..44].copy_from_slice(&(offset as u32).to_be_bytes());
    r2t[44..48].copy_from_slice(&(ask as u32).to_be_bytes());
    write_pdu(stream, r2t, &[]).await?;
    stream.flush().await.map_err(|e| e.to_string())
}

async fn start_or_complete_write_task(
    stream: &mut TcpStream,
    ctx: &TargetContext,
    sess: &mut SessionState,
    itt: u32,
    lun_bytes: [u8; 8],
    cdb: [u8; 16],
    needed_len: usize,
    initial_data: Vec<u8>,
    cmd_final: bool,
) -> Result<(), String> {
    if needed_len > 64 * 1024 * 1024 {
        let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
        return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
    }
    if initial_data.len() >= needed_len {
        let mut payload = initial_data;
        payload.truncate(needed_len);
        return execute_write_cdb(stream, ctx, sess, itt, cdb, payload).await;
    }
    if sess.pending_tasks.len() >= 64 {
        return Err("too many concurrent R2T write tasks (>64)".to_string());
    }
    let pending_bytes: usize = sess
        .pending_tasks
        .values()
        .map(|t| t.buf.len())
        .fold(0usize, |acc, n| acc.saturating_add(n));
    if pending_bytes.saturating_add(needed_len) > 128 * 1024 * 1024 {
        let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
        return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
    }
    let mut buf = vec![0u8; needed_len];
    let init_len = initial_data.len();
    buf[..init_len].copy_from_slice(&initial_data);
    let mut r2t_sn = 0u32;
    if cmd_final {
        let ask = (needed_len - init_len).min(MAX_BURST_LEN);
        send_r2t_pdu(stream, sess, itt, lun_bytes, r2t_sn, init_len, ask).await?;
        r2t_sn = 1;
    }
    sess.pending_tasks.insert(
        itt,
        PendingWriteTask {
            cdb,
            lun_bytes,
            needed_len,
            buf,
            received_bytes: init_len,
            r2t_sn,
        },
    );
    Ok(())
}

async fn handle_scsi_data_out(
    stream: &mut TcpStream,
    ctx: &TargetContext,
    sess: &mut SessionState,
    pdu: Pdu,
) -> Result<(), String> {
    let itt = u32::from_be_bytes(pdu.bhs[16..20].try_into().unwrap());
    let dfinal = (pdu.bhs[1] & 0x80) != 0;
    // RFC 3720 Section 10.7: Bytes 36..40 = DataSN, Bytes 40..44 = Buffer Offset!
    let buf_off = u32::from_be_bytes(pdu.bhs[40..44].try_into().unwrap()) as usize;

    let mut completed: Option<PendingWriteTask> = None;
    let mut next_r2t: Option<([u8; 8], u32, usize, usize)> = None;

    if let Some(task) = sess.pending_tasks.get_mut(&itt) {
        let expected_off = task.received_bytes;
        if buf_off != expected_off {
            sess.pending_tasks.remove(&itt);
            return Err(format!(
                "out-of-order or overlapping Data-Out BufferOffset {} (expected {})",
                buf_off, expected_off
            ));
        }
        let end = buf_off.saturating_add(pdu.data.len());
        if end > task.needed_len {
            sess.pending_tasks.remove(&itt);
            return Err("Data-Out exceeded task needed_len".to_string());
        }
        task.buf[buf_off..end].copy_from_slice(&pdu.data);
        task.received_bytes = task.received_bytes.saturating_add(pdu.data.len());
        if task.received_bytes >= task.needed_len {
            completed = sess.pending_tasks.remove(&itt);
        } else if dfinal {
            let offset = task.received_bytes;
            let ask = (task.needed_len - offset).min(MAX_BURST_LEN);
            let sn = task.r2t_sn;
            task.r2t_sn = task.r2t_sn.wrapping_add(1);
            next_r2t = Some((task.lun_bytes, sn, offset, ask));
        }
    }

    if let Some((lun_bytes, sn, offset, ask)) = next_r2t {
        send_r2t_pdu(stream, sess, itt, lun_bytes, sn, offset, ask).await?;
    }
    if let Some(task) = completed {
        execute_write_cdb(stream, ctx, sess, itt, task.cdb, task.buf).await?;
    }
    Ok(())
}

async fn send_scsi_status(
    stream: &mut TcpStream,
    sess: &mut SessionState,
    itt: u32,
    status: u8,
    sense: Option<[u8; 18]>,
    residual: Option<(bool, u32)>,
) -> Result<(), String> {
    let mut rsp = [0u8; 48];
    rsp[0] = OP_SCSI_RSP;
    let mut flags = 0x80u8;
    if let Some((underflow, count)) = residual {
        flags |= if underflow { 0x02 } else { 0x04 };
        rsp[44..48].copy_from_slice(&count.to_be_bytes());
    }
    rsp[1] = flags;
    rsp[2] = 0x00; // Command completed at target
    rsp[3] = status;
    rsp[16..20].copy_from_slice(&itt.to_be_bytes());
    let ssn = sess.alloc_stat_sn();
    rsp[24..28].copy_from_slice(&ssn.to_be_bytes());
    rsp[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
    rsp[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());

    let mut body = Vec::new();
    if let Some(s) = sense {
        sess.last_sense = s;
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(&s);
    }
    write_pdu(stream, rsp, &body).await?;
    stream.flush().await.map_err(|e| e.to_string())
}

async fn send_scsi_data_in(
    stream: &mut TcpStream,
    sess: &mut SessionState,
    itt: u32,
    lun_bytes: [u8; 8],
    data: &[u8],
    exp_xfer_len: usize,
) -> Result<(), String> {
    let send_len = data.len().min(exp_xfer_len);
    let underflow = exp_xfer_len.saturating_sub(send_len) as u32;
    let overflow = data.len().saturating_sub(exp_xfer_len) as u32;

    if send_len == 0 {
        let res = if underflow > 0 {
            Some((true, underflow))
        } else if overflow > 0 {
            Some((false, overflow))
        } else {
            None
        };
        return send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, res).await;
    }

    let max_seg = sess.max_recv_dsl.max(512);
    let mut offset = 0usize;
    let mut data_sn: u32 = 0;

    while offset < send_len {
        let seg_len = (send_len - offset).min(max_seg);
        let is_last = offset + seg_len >= send_len;

        let mut bhs = [0u8; 48];
        bhs[0] = OP_SCSI_DATA_IN;
        let mut flags = 0u8;
        if is_last {
            // Phase Collapse: F=1 (0x80) | S=1 (0x01) GOOD status
            flags |= 0x80 | 0x01;
            if underflow > 0 {
                flags |= 0x02;
                bhs[44..48].copy_from_slice(&underflow.to_be_bytes());
            } else if overflow > 0 {
                flags |= 0x04;
                bhs[44..48].copy_from_slice(&overflow.to_be_bytes());
            }
            bhs[3] = SAM_STAT_GOOD;
            let ssn = sess.alloc_stat_sn();
            bhs[24..28].copy_from_slice(&ssn.to_be_bytes());
        } else {
            bhs[24..28].copy_from_slice(&sess.stat_sn.to_be_bytes());
        }
        bhs[1] = flags;
        bhs[8..16].copy_from_slice(&lun_bytes);
        bhs[16..20].copy_from_slice(&itt.to_be_bytes());
        bhs[20..24].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        bhs[28..32].copy_from_slice(&sess.exp_cmd_sn.to_be_bytes());
        bhs[32..36].copy_from_slice(&sess.max_cmd_sn().to_be_bytes());
        bhs[36..40].copy_from_slice(&data_sn.to_be_bytes());
        bhs[40..44].copy_from_slice(&(offset as u32).to_be_bytes());

        write_pdu(stream, bhs, &data[offset..offset + seg_len]).await?;
        offset += seg_len;
        data_sn = data_sn.wrapping_add(1);
    }
    stream.flush().await.map_err(|e| e.to_string())
}

fn map_backend_err_to_sense(err: &BackendError, is_write: bool) -> [u8; 18] {
    match err {
        BackendError::OutOfRange => build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x21, 0x00), // LBA out of range
        BackendError::Fenced(_) => {
            // MEDIUM_ERROR causes Linux sd / Windows Storport / ESXi to fail I/O immediately (<1 ms)
            // instead of hanging 120s in TCP replacement_timeout!
            if is_write {
                build_fixed_sense(SENSE_MEDIUM_ERROR, 0x0c, 0x00) // Write error
            } else {
                build_fixed_sense(SENSE_MEDIUM_ERROR, 0x11, 0x00) // Unrecovered read error
            }
        }
        BackendError::Io(_) => {
            if is_write {
                build_fixed_sense(SENSE_MEDIUM_ERROR, 0x0c, 0x00)
            } else {
                build_fixed_sense(SENSE_MEDIUM_ERROR, 0x11, 0x00)
            }
        }
    }
}

async fn handle_scsi_command(
    stream: &mut TcpStream,
    ctx: &TargetContext,
    sess: &mut SessionState,
    pdu: Pdu,
) -> Result<(), String> {
    let cmd_final = (pdu.bhs[1] & 0x80) != 0;
    let mut lun_bytes = [0u8; 8];
    lun_bytes.copy_from_slice(&pdu.bhs[8..16]);
    let lun = u16::from_be_bytes([lun_bytes[0], lun_bytes[1]]) & 0x3fff;
    let itt = u32::from_be_bytes(pdu.bhs[16..20].try_into().unwrap());
    let exp_xfer_len = u32::from_be_bytes(pdu.bhs[20..24].try_into().unwrap()) as usize;
    let mut cdb = [0u8; 16];
    cdb.copy_from_slice(&pdu.bhs[32..48]);
    let scsi_op = cdb[0];

    // REPORT LUNS (0xA0) and INQUIRY (0x12) and REQUEST SENSE (0x03) work on any LUN
    if lun != 0 && scsi_op != 0xa0 && scsi_op != 0x12 && scsi_op != 0x03 {
        let sense = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x25, 0x00); // Logical unit not supported
        return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(sense), None)
            .await;
    }

    let total_blocks = ctx.backend.size_bytes() / (LOGICAL_BLOCK_SIZE as u64);

    match scsi_op {
        0x00 => {
            // TEST UNIT READY
            match ctx.backend.check_ready().await {
                Ok(()) => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
                Err(_) => {
                    let sense = build_fixed_sense(SENSE_NOT_READY, 0x04, 0x02);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(sense),
                        None,
                    )
                    .await
                }
            }
        }
        0x03 => {
            // REQUEST SENSE
            let alloc = (cdb[4] as usize).min(18);
            let sense_copy = sess.last_sense;
            send_scsi_data_in(
                stream,
                sess,
                itt,
                lun_bytes,
                &sense_copy[..alloc],
                exp_xfer_len,
            )
            .await
        }
        0x12 => {
            // INQUIRY (SPC-4)
            let evpd = (cdb[1] & 0x01) != 0;
            let page_code = cdb[2];
            let alloc_len = u16::from_be_bytes([cdb[3], cdb[4]]) as usize;

            if lun != 0 {
                // Peripheral qualifier 0b011 (0x7F = LUN not present)
                let mut d = vec![0u8; 36];
                d[0] = 0x7f;
                d[2] = 0x06;
                d[3] = 0x02;
                d[4] = 31;
                let n = d.len().min(alloc_len);
                return send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len)
                    .await;
            }

            if !evpd {
                if page_code != 0 {
                    let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                    return send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await;
                }
                let mut d = vec![0u8; 64];
                d[0] = 0x00; // Direct access block device (SBC-3)
                d[1] = 0x00;
                d[2] = 0x06; // SPC-4
                d[3] = 0x12; // HiSup=1, Response Data Format=2
                d[4] = 59; // Additional length (64 - 5)
                d[7] = 0x02; // CmdQue=1
                d[8..16].copy_from_slice(b"PODMESH ");
                d[16..32].copy_from_slice(b"MeshFS-iSCSI    ");
                d[32..36].copy_from_slice(b"2.54");
                // Version descriptors: SAM-5 (0x00A0), iSCSI (0x0960), SPC-4 (0x0460), SBC-3 (0x04C0)
                d[58..60].copy_from_slice(&0x00a0u16.to_be_bytes());
                d[60..62].copy_from_slice(&0x0960u16.to_be_bytes());
                d[62..64].copy_from_slice(&0x04c0u16.to_be_bytes());
                let n = d.len().min(alloc_len);
                send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
            } else {
                match page_code {
                    0x00 => {
                        // Supported VPD Pages
                        let pages = [0x00u8, 0x80, 0x83, 0xb0, 0xb2];
                        let mut d = vec![0u8; 4 + pages.len()];
                        d[1] = 0x00;
                        d[3] = pages.len() as u8;
                        d[4..].copy_from_slice(&pages);
                        let n = d.len().min(alloc_len);
                        send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
                    }
                    0x80 => {
                        // Unit Serial Number
                        let ser = ctx.backend.serial_16hex().as_bytes();
                        let mut d = vec![0u8; 4 + ser.len()];
                        d[1] = 0x80;
                        d[3] = ser.len() as u8;
                        d[4..].copy_from_slice(ser);
                        let n = d.len().min(alloc_len);
                        send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
                    }
                    0x83 => {
                        // Device Identification (NAA IEEE Registered Extended 16-byte + SCSI Target Name)
                        let naa = ctx.backend.naa_16bytes();
                        let mut desc1 = Vec::with_capacity(20);
                        desc1.push(0x01); // Binary
                        desc1.push(0x03); // NAA
                        desc1.push(0x00);
                        desc1.push(16);
                        desc1.extend_from_slice(&naa);

                        // T10 Vendor ID descriptor
                        let mut t10 = Vec::with_capacity(24);
                        t10.extend_from_slice(b"PODMESH ");
                        t10.extend_from_slice(ctx.backend.serial_16hex().as_bytes());
                        let mut desc2 = Vec::with_capacity(4 + t10.len());
                        desc2.push(0x02); // ASCII
                        desc2.push(0x01); // T10 Vendor ID
                        desc2.push(0x00);
                        desc2.push(t10.len() as u8);
                        desc2.extend_from_slice(&t10);

                        let plen = (desc1.len() + desc2.len()) as u16;
                        let mut d = Vec::with_capacity(4 + plen as usize);
                        d.push(0x00);
                        d.push(0x83);
                        d.extend_from_slice(&plen.to_be_bytes());
                        d.extend_from_slice(&desc1);
                        d.extend_from_slice(&desc2);
                        let n = d.len().min(alloc_len);
                        send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
                    }
                    0xb0 => {
                        // Block Limits VPD (64-byte SBC-3)
                        let mut d = vec![0u8; 64];
                        d[1] = 0xb0;
                        d[2..4].copy_from_slice(&60u16.to_be_bytes());
                        // Optimal transfer length granularity = 128 blocks (64 KiB MeshFS subchunk!)
                        d[6..8].copy_from_slice(&128u16.to_be_bytes());
                        // Maximum transfer length = 8192 blocks (4 MiB MeshFS CAS chunk!)
                        d[8..12].copy_from_slice(&8192u32.to_be_bytes());
                        // Optimal transfer length = 8192 blocks (4 MiB)
                        d[12..16].copy_from_slice(&8192u32.to_be_bytes());
                        // Max UNMAP LBA count = 0x0008_0000 (256 MiB per descriptor)
                        d[20..24].copy_from_slice(&0x0008_0000u32.to_be_bytes());
                        // Max UNMAP block descriptor count = 64
                        d[24..28].copy_from_slice(&64u32.to_be_bytes());
                        // Optimal UNMAP granularity = 128 blocks (64 KiB)
                        d[28..32].copy_from_slice(&128u32.to_be_bytes());
                        let n = d.len().min(alloc_len);
                        send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
                    }
                    0xb2 => {
                        // Logical Block Provisioning VPD (Thin Provisioning LBPU=1, LBPWS=1, LBPRZ=1)
                        let mut d = vec![0u8; 8];
                        d[1] = 0xb2;
                        d[3] = 4;
                        d[5] = 0x80 | 0x40 | 0x04; // LBPU=1, LBPWS=1, LBPRZ=1
                        d[6] = 0x02; // Thin-provisioned (0x02)
                        let n = d.len().min(alloc_len);
                        send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
                    }
                    _ => {
                        let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                        send_scsi_status(
                            stream,
                            sess,
                            itt,
                            SAM_STAT_CHECK_CONDITION,
                            Some(s),
                            None,
                        )
                        .await
                    }
                }
            }
        }
        0xa0 => {
            // REPORT LUNS (LUN 0)
            let alloc_len = u32::from_be_bytes(cdb[6..10].try_into().unwrap()) as usize;
            let mut d = vec![0u8; 16];
            d[0..4].copy_from_slice(&8u32.to_be_bytes()); // LUN list length = 8 bytes (1 LUN)
            let n = d.len().min(alloc_len);
            send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
        }
        0x25 => {
            // READ CAPACITY (10)
            let mut d = [0u8; 8];
            let last_lba = if total_blocks == 0 {
                0
            } else if total_blocks - 1 > u32::MAX as u64 {
                u32::MAX
            } else {
                (total_blocks - 1) as u32
            };
            d[0..4].copy_from_slice(&last_lba.to_be_bytes());
            d[4..8].copy_from_slice(&LOGICAL_BLOCK_SIZE.to_be_bytes());
            send_scsi_data_in(stream, sess, itt, lun_bytes, &d, exp_xfer_len).await
        }
        0x9e => {
            // SERVICE ACTION IN (16) -> 0x10 READ CAPACITY (16)
            let sa = cdb[1] & 0x1f;
            if sa != 0x10 {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(
                    stream,
                    sess,
                    itt,
                    SAM_STAT_CHECK_CONDITION,
                    Some(s),
                    None,
                )
                .await;
            }
            let alloc_len = u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as usize;
            let mut d = [0u8; 32];
            let last_lba = total_blocks.saturating_sub(1);
            d[0..8].copy_from_slice(&last_lba.to_be_bytes());
            d[8..12].copy_from_slice(&LOGICAL_BLOCK_SIZE.to_be_bytes());
            // Physical blocks per logical block exponent = 3 (4096-byte physical alignment)
            d[13] = 0x03;
            // LBPME=1 (0x80) | LBPRZ=1 (0x40) -> thin provisioning enabled
            d[14] = 0xc0;
            let n = d.len().min(alloc_len);
            send_scsi_data_in(stream, sess, itt, lun_bytes, &d[..n], exp_xfer_len).await
        }
        0x1a | 0x5a => {
            // MODE SENSE (6) / MODE SENSE (10)
            let is_10 = scsi_op == 0x5a;
            let dbd = (cdb[1] & 0x08) != 0;
            let page_code = cdb[2] & 0x3f;
            let subpage = cdb[3];
            if subpage != 0 {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(
                    stream,
                    sess,
                    itt,
                    SAM_STAT_CHECK_CONDITION,
                    Some(s),
                    None,
                )
                .await;
            }
            let alloc_len = if is_10 {
                u16::from_be_bytes([cdb[7], cdb[8]]) as usize
            } else {
                cdb[4] as usize
            };

            let mut pages = Vec::new();
            if page_code == 0x08 || page_code == 0x3f {
                // Caching Mode Page (0x08, length 0x12): WCE = 1 (bit 2 = 0x04)
                let mut p = [0u8; 20];
                p[0] = 0x08;
                p[1] = 0x12;
                p[2] = 0x04; // WCE=1 so guest issues SYNCHRONIZE CACHE
                pages.extend_from_slice(&p);
            }
            if page_code == 0x0a || page_code == 0x3f {
                // Control Mode Page (0x0A, length 0x0A)
                let mut p = [0u8; 12];
                p[0] = 0x0a;
                p[1] = 0x0a;
                pages.extend_from_slice(&p);
            }
            if page_code != 0x00 && page_code != 0x08 && page_code != 0x0a && page_code != 0x3f {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(
                    stream,
                    sess,
                    itt,
                    SAM_STAT_CHECK_CONDITION,
                    Some(s),
                    None,
                )
                .await;
            }

            let bd: [u8; 8] = if dbd {
                [0u8; 8]
            } else {
                let mut b = [0u8; 8];
                let blks = total_blocks.min(u32::MAX as u64) as u32;
                b[0..4].copy_from_slice(&blks.to_be_bytes());
                b[5..8].copy_from_slice(&LOGICAL_BLOCK_SIZE.to_be_bytes()[1..4]);
                b
            };
            let bd_slice: &[u8] = if dbd { &[] } else { &bd };

            let mut out = Vec::new();
            if is_10 {
                let mode_data_len = (6 + bd_slice.len() + pages.len()) as u16;
                out.extend_from_slice(&mode_data_len.to_be_bytes());
                out.push(0x00); // Medium type
                out.push(0x10); // DPOFUA=1
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&(bd_slice.len() as u16).to_be_bytes());
                out.extend_from_slice(bd_slice);
                out.extend_from_slice(&pages);
            } else {
                let mode_data_len = (3 + bd_slice.len() + pages.len()) as u8;
                out.push(mode_data_len);
                out.push(0x00);
                out.push(0x10); // DPOFUA=1
                out.push(bd_slice.len() as u8);
                out.extend_from_slice(bd_slice);
                out.extend_from_slice(&pages);
            }
            let n = out.len().min(alloc_len);
            send_scsi_data_in(stream, sess, itt, lun_bytes, &out[..n], exp_xfer_len).await
        }
        0x1b | 0x1e => {
            // START STOP UNIT / PREVENT ALLOW MEDIUM REMOVAL
            send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await
        }
        0x08 | 0x28 | 0x88 => {
            // READ (6) / READ (10) / READ (16)
            let (lba, blocks) = decode_rw_lba_blocks(&cdb);
            let byte_offset = lba
                .checked_mul(LOGICAL_BLOCK_SIZE as u64)
                .ok_or_else(|| "LBA overflow".to_string())?;
            let byte_len = (blocks as usize)
                .checked_mul(LOGICAL_BLOCK_SIZE as usize)
                .ok_or_else(|| "length overflow".to_string())?;
            if byte_len > 64 * 1024 * 1024 {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
            }
            match ctx.backend.read_at(byte_offset, byte_len).await {
                Ok(data) => {
                    send_scsi_data_in(stream, sess, itt, lun_bytes, &data, exp_xfer_len).await
                }
                Err(e) => {
                    let s = map_backend_err_to_sense(&e, false);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await
                }
            }
        }
        0x0a | 0x2a | 0x8a => {
            // WRITE (6) / WRITE (10) / WRITE (16)
            let (_lba, blocks) = decode_rw_lba_blocks(&cdb);
            let byte_len = (blocks as usize)
                .checked_mul(LOGICAL_BLOCK_SIZE as usize)
                .ok_or_else(|| "length overflow".to_string())?;
            if exp_xfer_len != byte_len {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
            }
            start_or_complete_write_task(
                stream, ctx, sess, itt, lun_bytes, cdb, byte_len, pdu.data, cmd_final,
            )
            .await
        }
        0x35 | 0x91 => {
            // SYNCHRONIZE CACHE (10) / (16) — hold active_initiator lock across flush!
            let flush_res = {
                let active_guard = ctx.active_initiator.lock().await;
                if !sess.is_discovery
                    && !ctx.allow_multi_initiator
                    && active_guard.as_ref().map(|(n, t)| (n.as_str(), *t))
                        != Some((sess.initiator_name.as_str(), sess.tsih))
                {
                    let s = build_fixed_sense(SENSE_MEDIUM_ERROR, 0x0c, 0x00);
                    drop(active_guard);
                    let _ = send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
                    return Err("stale iSCSI session superseded by newer TSIH".to_string());
                }
                ctx.backend.flush().await
            };
            match flush_res {
                Ok(()) => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
                Err(e) => {
                    let s = map_backend_err_to_sense(&e, true);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await
                }
            }
        }
        0x42 => {
            // UNMAP (SBC-3)
            let param_len = u16::from_be_bytes([cdb[7], cdb[8]]) as usize;
            if exp_xfer_len != param_len {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
            }
            start_or_complete_write_task(
                stream, ctx, sess, itt, lun_bytes, cdb, param_len, pdu.data, cmd_final,
            )
            .await
        }
        0x41 | 0x93 => {
            // WRITE SAME (10) / WRITE SAME (16)
            let is_16 = scsi_op == 0x93;
            let ndob = is_16 && (cdb[1] & 0x01) != 0;
            let needed = if ndob {
                0
            } else {
                LOGICAL_BLOCK_SIZE as usize
            };
            if exp_xfer_len != needed {
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
            }
            start_or_complete_write_task(
                stream, ctx, sess, itt, lun_bytes, cdb, needed, pdu.data, cmd_final,
            )
            .await
        }
        0x2f | 0x8f => {
            // VERIFY (10) / VERIFY (16)
            send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await
        }
        _ => {
            let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x20, 0x00); // Invalid command operation code
            send_scsi_status(
                stream,
                sess,
                itt,
                SAM_STAT_CHECK_CONDITION,
                Some(s),
                None,
            )
            .await
        }
    }
}

async fn execute_write_cdb(
    stream: &mut TcpStream,
    ctx: &TargetContext,
    sess: &mut SessionState,
    itt: u32,
    cdb: [u8; 16],
    payload: Vec<u8>,
) -> Result<(), String> {
    // Hold `ctx.active_initiator` Mutex across both TSIH verification AND the backend mutation
    // so a concurrent login takeover cannot interleave with an in-flight write!
    let active_guard = ctx.active_initiator.lock().await;
    if !sess.is_discovery
        && !ctx.allow_multi_initiator
        && active_guard.as_ref().map(|(n, t)| (n.as_str(), *t))
            != Some((sess.initiator_name.as_str(), sess.tsih))
    {
        drop(active_guard);
        let s = build_fixed_sense(SENSE_MEDIUM_ERROR, 0x0c, 0x00);
        let _ = send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
        return Err("stale iSCSI session superseded by newer TSIH".to_string());
    }
    let scsi_op = cdb[0];
    match scsi_op {
        0x0a | 0x2a | 0x8a => {
            let (lba, _blocks) = decode_rw_lba_blocks(&cdb);
            let fua = scsi_op != 0x0a && (cdb[1] & 0x08) != 0;
            let byte_offset = lba
                .checked_mul(LOGICAL_BLOCK_SIZE as u64)
                .ok_or_else(|| "LBA overflow".to_string())?;
            let wres = ctx.backend.write_at(byte_offset, &payload, fua).await;
            drop(active_guard);
            match wres {
                Ok(()) => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
                Err(e) => {
                    let s = map_backend_err_to_sense(&e, true);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await
                }
            }
        }
        0x42 => {
            let mut ures = Ok(());
            if payload.len() >= 8 {
                let desc_bytes = (u16::from_be_bytes([payload[2], payload[3]]) as usize)
                    .min(payload.len().saturating_sub(8));
                let mut pos = 8usize;
                while pos + 16 <= 8 + desc_bytes {
                    let ulba = u64::from_be_bytes(payload[pos..pos + 8].try_into().unwrap());
                    let ublks =
                        u32::from_be_bytes(payload[pos + 8..pos + 12].try_into().unwrap()) as u64;
                    let uoff = ulba.saturating_mul(LOGICAL_BLOCK_SIZE as u64);
                    let ulen = ublks.saturating_mul(LOGICAL_BLOCK_SIZE as u64);
                    if let Err(e) = ctx.backend.unmap(uoff, ulen).await {
                        ures = Err(e);
                        break;
                    }
                    pos += 16;
                }
            }
            drop(active_guard);
            match ures {
                Ok(()) => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
                Err(e) => {
                    let s = map_backend_err_to_sense(&e, true);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await
                }
            }
        }
        0x41 | 0x93 => {
            let is_16 = scsi_op == 0x93;
            let unmap_bit = (cdb[1] & 0x08) != 0;
            let (lba, blocks) = if is_16 {
                (
                    u64::from_be_bytes(cdb[2..10].try_into().unwrap()),
                    u32::from_be_bytes(cdb[10..14].try_into().unwrap()) as u64,
                )
            } else {
                (
                    u32::from_be_bytes(cdb[2..6].try_into().unwrap()) as u64,
                    u16::from_be_bytes([cdb[7], cdb[8]]) as u64,
                )
            };
            let is_all_zero = payload.is_empty() || payload.iter().all(|&b| b == 0);
            let off = lba.saturating_mul(LOGICAL_BLOCK_SIZE as u64);
            let len = blocks.saturating_mul(LOGICAL_BLOCK_SIZE as u64);
            let max_ws_bytes = if unmap_bit {
                1024 * 1024 * 1024u64
            } else {
                64 * 1024 * 1024u64
            };
            if len > max_ws_bytes || (!unmap_bit && !is_all_zero && payload.is_empty()) {
                drop(active_guard);
                let s = build_fixed_sense(SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
                return send_scsi_status(stream, sess, itt, SAM_STAT_CHECK_CONDITION, Some(s), None).await;
            }
            let res = if unmap_bit || is_all_zero {
                ctx.backend.write_zeroes(off, len, unmap_bit).await
            } else {
                let mut pattern = Vec::with_capacity(len.min(65536) as usize);
                while pattern.len() < 65536 && (pattern.len() as u64) < len {
                    pattern.extend_from_slice(&payload);
                }
                let mut cur = off;
                let mut rem = len;
                let mut r = Ok(());
                while rem > 0 {
                    let step = rem.min(pattern.len() as u64) as usize;
                    if let Err(e) = ctx.backend.write_at(cur, &pattern[..step], false).await {
                        r = Err(e);
                        break;
                    }
                    cur += step as u64;
                    rem -= step as u64;
                }
                r
            };
            drop(active_guard);
            match res {
                Ok(()) => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
                Err(e) => {
                    let s = map_backend_err_to_sense(&e, true);
                    send_scsi_status(
                        stream,
                        sess,
                        itt,
                        SAM_STAT_CHECK_CONDITION,
                        Some(s),
                        None,
                    )
                    .await
                }
            }
        }
        _ => send_scsi_status(stream, sess, itt, SAM_STAT_GOOD, None, None).await,
    }
}

fn decode_rw_lba_blocks(cdb: &[u8; 16]) -> (u64, u32) {
    match cdb[0] {
        0x08 | 0x0a => {
            let lba = (((cdb[1] & 0x1f) as u64) << 16) | ((cdb[2] as u64) << 8) | (cdb[3] as u64);
            let blocks = if cdb[4] == 0 { 256 } else { cdb[4] as u32 };
            (lba, blocks)
        }
        0x28 | 0x2a => {
            let lba = u32::from_be_bytes(cdb[2..6].try_into().unwrap()) as u64;
            let blocks = u16::from_be_bytes([cdb[7], cdb[8]]) as u32;
            (lba, blocks)
        }
        0x88 | 0x8a => {
            let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
            let blocks = u32::from_be_bytes(cdb[10..14].try_into().unwrap());
            (lba, blocks)
        }
        _ => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_rw_cdb_6_10_16() {
        let mut cdb6 = [0u8; 16];
        cdb6[0] = 0x08;
        cdb6[1] = 0x01;
        cdb6[2] = 0x02;
        cdb6[3] = 0x03;
        cdb6[4] = 0; // 0 means 256 blocks in READ(6)/WRITE(6)
        assert_eq!(decode_rw_lba_blocks(&cdb6), (0x010203, 256));

        let mut cdb10 = [0u8; 16];
        cdb10[0] = 0x2a;
        cdb10[2..6].copy_from_slice(&4096u32.to_be_bytes());
        cdb10[7..9].copy_from_slice(&128u16.to_be_bytes());
        assert_eq!(decode_rw_lba_blocks(&cdb10), (4096, 128));

        let mut cdb16 = [0u8; 16];
        cdb16[0] = 0x88;
        cdb16[2..10].copy_from_slice(&0x1_0000_0000u64.to_be_bytes());
        cdb16[10..14].copy_from_slice(&2048u32.to_be_bytes());
        assert_eq!(decode_rw_lba_blocks(&cdb16), (0x1_0000_0000, 2048));
    }

    #[test]
    fn test_kv_roundtrip() {
        let encoded = encode_kv_pairs(&[
            ("AuthMethod", "CHAP".to_string()),
            ("TargetPortalGroupTag", "1".to_string()),
        ]);
        let parsed = parse_kv_pairs(&encoded);
        assert_eq!(parsed.get("AuthMethod").map(String::as_str), Some("CHAP"));
        assert_eq!(
            parsed.get("TargetPortalGroupTag").map(String::as_str),
            Some("1")
        );
    }
}
