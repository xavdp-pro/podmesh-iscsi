// SPDX-License-Identifier: AGPL-3.0-or-later
//! `podmesh-iscsi` v2.5.4 — Sovereign Userspace RFC 3720 / SBC-3 iSCSI Target Gateway for MeshFS.
//!
//! Exposes any MeshFS `nbd+unix://` crash-consistent volume or `64 KiB`-aligned sparse backing
//! volume over standard TCP iSCSI (`:3260`) with RFC 1994 One-Way / Mutual CHAP authentication,
//! `SendTargets` discovery, Thin-Provisioning `UNMAP`, and deterministic single-writer lease
//! fencing (`< 1 ms` `MEDIUM_ERROR` I/O cutoff on epoch supersession or TTL expiry).

mod backend;
mod iscsi;
mod md5;

use backend::{DirectFileBackend, StorageBackend};
use clap::{Parser, Subcommand};
use iscsi::{handle_connection, ChapConfig, TargetContext};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser, Debug)]
#[command(
    name = "podmesh-iscsi",
    version = "2.5.4",
    about = "Sovereign RFC 3720 / SBC-3 iSCSI Target Gateway for MeshFS Block Volumes"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the RFC 3720 iSCSI Target server
    Serve {
        /// TCP listen address (default loopback/WireGuard safe bind)
        #[arg(long, default_value = "127.0.0.1:3260", env = "MESHFS_ISCSI_LISTEN")]
        listen: String,

        /// Target IQN advertised in SendTargets and validated on Normal Login
        #[arg(
            long,
            default_value = "iqn.2026-11.pro.xavdp.meshfs:lun0",
            env = "MESHFS_ISCSI_IQN"
        )]
        target_iqn: String,

        /// Optional portal `ip:port` advertised in SendTargets (defaults to socket local_addr)
        #[arg(long, env = "MESHFS_ISCSI_PORTAL")]
        portal: Option<String>,

        /// Connect to a live MeshFS `nbd+unix://` Unix Domain Socket (Unix/Linux)
        #[arg(long, env = "MESHFS_ISCSI_NBD_SOCKET")]
        nbd_socket: Option<PathBuf>,

        /// Export name requested via `NBD_OPT_GO` when `--nbd-socket` is used
        #[arg(long, default_value = "default", env = "MESHFS_ISCSI_NBD_EXPORT")]
        nbd_export: String,

        /// Direct sparse block backing file (used on Windows/macOS/Linux when `--nbd-socket` is omitted)
        #[arg(long, env = "MESHFS_ISCSI_BACKING_FILE")]
        backing_file: Option<PathBuf>,

        /// Sparse volume size in MiB when creating a new `--backing-file`
        #[arg(long, env = "MESHFS_ISCSI_SIZE_MB")]
        size_mb: Option<u64>,

        /// Initiator CHAP username (enforces mandatory RFC 1994 CHAP-MD5 when set)
        #[arg(long, env = "MESHFS_ISCSI_CHAP_USER")]
        chap_user: Option<String>,

        /// Initiator CHAP secret (prefer `MESHFS_ISCSI_CHAP_SECRET` or `--chap-secret-file` to avoid argv exposure)
        #[arg(long, env = "MESHFS_ISCSI_CHAP_SECRET")]
        chap_secret: Option<String>,

        /// Path to file containing the initiator CHAP secret
        #[arg(long, env = "MESHFS_ISCSI_CHAP_SECRET_FILE")]
        chap_secret_file: Option<PathBuf>,

        /// Optional Mutual CHAP target username
        #[arg(long, env = "MESHFS_ISCSI_MUTUAL_USER")]
        mutual_user: Option<String>,

        /// Optional Mutual CHAP target secret
        #[arg(long, env = "MESHFS_ISCSI_MUTUAL_SECRET")]
        mutual_secret: Option<String>,

        /// Optional `lease.json` path checked before every SCSI command for sub-millisecond fencing
        #[arg(long, env = "MESHFS_ISCSI_LEASE_FILE")]
        lease_file: Option<PathBuf>,

        /// Expected `holder_id` in `lease.json`
        #[arg(long, env = "MESHFS_ISCSI_EXPECTED_HOLDER")]
        expected_holder: Option<String>,

        /// Expected `fencing_epoch` in `lease.json`
        #[arg(long, env = "MESHFS_ISCSI_EXPECTED_EPOCH")]
        expected_epoch: Option<u64>,

        /// Allow multiple distinct InitiatorNames simultaneously (only for cluster-aware filesystems like VMFS/CSV)
        #[arg(long, default_value_t = false)]
        allow_multi_initiator: bool,
    },

    /// Perform a built-in RFC 3720 Discovery (`SendTargets=All`) health probe against a portal
    Discover {
        /// Target portal `host:port`
        #[arg(default_value = "127.0.0.1:3260")]
        portal: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            listen,
            target_iqn,
            portal,
            nbd_socket,
            nbd_export,
            backing_file,
            size_mb,
            chap_user,
            chap_secret,
            chap_secret_file,
            mutual_user,
            mutual_secret,
            lease_file,
            expected_holder,
            expected_epoch,
            allow_multi_initiator,
        } => {
            let chap = match resolve_chap_config(
                chap_user,
                chap_secret,
                chap_secret_file,
                mutual_user,
                mutual_secret,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(2);
                }
            };

            let backend = if let Some(sock) = nbd_socket {
                #[cfg(unix)]
                {
                    match backend::NbdUnixBackend::connect(
                        &sock,
                        &nbd_export,
                        &target_iqn,
                        lease_file,
                        expected_holder,
                        expected_epoch,
                    )
                    .await
                    {
                        Ok(b) => StorageBackend::NbdUnix(b),
                        Err(e) => {
                            eprintln!("ERROR: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (sock, nbd_export);
                    eprintln!("ERROR: --nbd-socket is only supported on Unix hosts; use --backing-file on Windows");
                    std::process::exit(2);
                }
            } else if let Some(path) = backing_file {
                let sz_bytes = size_mb.map(|m| m.saturating_mul(1024 * 1024));
                match DirectFileBackend::open_or_create(
                    &path,
                    sz_bytes,
                    &target_iqn,
                    lease_file,
                    expected_holder,
                    expected_epoch,
                ) {
                    Ok(b) => StorageBackend::Direct(b),
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                eprintln!("ERROR: specify either --nbd-socket <sock> or --backing-file <path>");
                std::process::exit(2);
            };

            let listener = match TcpListener::bind(&listen).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("ERROR: failed to bind TCP '{}': {}", listen, e);
                    std::process::exit(1);
                }
            };

            println!(
                "podmesh-iscsi v2.5.4 listening on {} | target={} | size={} MiB | serial={} | chap={}",
                listen,
                target_iqn,
                backend.size_bytes() / (1024 * 1024),
                backend.serial_16hex(),
                if chap.is_some() { "REQUIRED" } else { "NONE" }
            );

            let ctx = Arc::new(TargetContext::new(
                target_iqn,
                portal,
                backend,
                chap,
                allow_multi_initiator,
            ));

            loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        let c = Arc::clone(&ctx);
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(stream, c).await {
                                eprintln!("[podmesh-iscsi] session {} closed: {}", peer, e);
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("[podmesh-iscsi] accept error: {}", e);
                    }
                }
            }
        }
        Commands::Discover { portal } => {
            if let Err(e) = run_discovery_probe(&portal).await {
                eprintln!("ERROR: discovery failed against '{}': {}", portal, e);
                std::process::exit(1);
            }
        }
    }
}

fn resolve_chap_config(
    user: Option<String>,
    secret: Option<String>,
    secret_file: Option<PathBuf>,
    mutual_user: Option<String>,
    mutual_secret: Option<String>,
) -> Result<Option<ChapConfig>, String> {
    let resolved_secret = if let Some(path) = secret_file {
        let s = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read --chap-secret-file '{}': {}", path.display(), e))?;
        Some(s.trim().to_string())
    } else {
        secret.map(|s| s.trim().to_string())
    };

    match (user, resolved_secret) {
        (None, None) => Ok(None),
        (Some(u), Some(s)) => {
            if u.trim().is_empty() || s.is_empty() {
                return Err("CHAP user and secret must be non-empty".to_string());
            }
            Ok(Some(ChapConfig {
                user: u.trim().to_string(),
                secret: s.into_bytes(),
                mutual_user: mutual_user.map(|m| m.trim().to_string()).filter(|m| !m.is_empty()),
                mutual_secret: mutual_secret
                    .map(|m| m.trim().as_bytes().to_vec())
                    .filter(|m| !m.is_empty()),
            }))
        }
        _ => Err("both --chap-user and (--chap-secret / --chap-secret-file / MESHFS_ISCSI_CHAP_SECRET) must be provided together".to_string()),
    }
}

async fn run_discovery_probe(portal: &str) -> Result<(), String> {
    let mut s = TcpStream::connect(portal)
        .await
        .map_err(|e| e.to_string())?;
    // Send CSG=1, NSG=3, T=1 Discovery Login Request
    let kv = b"InitiatorName=iqn.2026-11.pro.xavdp:probe\0SessionType=Discovery\0AuthMethod=None\0";
    let mut bhs = [0u8; 48];
    bhs[0] = 0x40 | 0x03; // I=1, Login Req
    bhs[1] = 0x80 | (1 << 2) | 3; // T=1, CSG=1, NSG=3
    let dsl = kv.len();
    bhs[5] = ((dsl >> 16) & 0xff) as u8;
    bhs[6] = ((dsl >> 8) & 0xff) as u8;
    bhs[7] = (dsl & 0xff) as u8;
    bhs[8..14].copy_from_slice(&[0x00, 0x02, 0x3d, 0x00, 0x00, 0x01]);
    bhs[16..20].copy_from_slice(&1u32.to_be_bytes());
    bhs[24..28].copy_from_slice(&1u32.to_be_bytes());
    s.write_all(&bhs).await.map_err(|e| e.to_string())?;
    s.write_all(kv).await.map_err(|e| e.to_string())?;
    let pad = (4 - (dsl % 4)) % 4;
    if pad > 0 {
        s.write_all(&[0u8; 4][..pad])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut rbhs = [0u8; 48];
    s.read_exact(&mut rbhs).await.map_err(|e| e.to_string())?;
    if rbhs[36] != 0 {
        return Err(format!(
            "Discovery login rejected (status=0x{:02x}{:02x} — note: target may require CHAP on discovery)",
            rbhs[36], rbhs[37]
        ));
    }
    let rdsl = ((rbhs[5] as usize) << 16) | ((rbhs[6] as usize) << 8) | (rbhs[7] as usize);
    let rpad = (rdsl + 3) & !3;
    if rpad > 0 {
        let mut rdata = vec![0u8; rpad];
        s.read_exact(&mut rdata).await.map_err(|e| e.to_string())?;
    }

    // Send Text Request SendTargets=All
    let tkv = b"SendTargets=All\0";
    let mut tbhs = [0u8; 48];
    tbhs[0] = 0x04; // Text Req
    tbhs[1] = 0x80; // F=1
    tbhs[7] = tkv.len() as u8;
    tbhs[16..20].copy_from_slice(&2u32.to_be_bytes());
    tbhs[20..24].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
    tbhs[24..28].copy_from_slice(&1u32.to_be_bytes());
    tbhs[28..32].copy_from_slice(&2u32.to_be_bytes());
    s.write_all(&tbhs).await.map_err(|e| e.to_string())?;
    s.write_all(tkv).await.map_err(|e| e.to_string())?;

    let mut trbhs = [0u8; 48];
    s.read_exact(&mut trbhs).await.map_err(|e| e.to_string())?;
    let tdsl = ((trbhs[5] as usize) << 16) | ((trbhs[6] as usize) << 8) | (trbhs[7] as usize);
    let tpad = (tdsl + 3) & !3;
    let mut tdata = vec![0u8; tpad];
    if tpad > 0 {
        s.read_exact(&mut tdata).await.map_err(|e| e.to_string())?;
        tdata.truncate(tdsl);
    }
    for entry in tdata.split(|&b| b == 0) {
        if !entry.is_empty() {
            println!("{}", String::from_utf8_lossy(entry));
        }
    }
    Ok(())
}
