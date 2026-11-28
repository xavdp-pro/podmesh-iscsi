// SPDX-License-Identifier: AGPL-3.0-or-later
//! Block Storage Backends for `podmesh-iscsi`:
//! 1. `NbdUnixBackend`: Connects directly to `meshfs` Fixed Newstyle `nbd+unix://` Unix Domain Socket
//!    (`NBD_OPT_GO`, `NBD_CMD_READ`, `NBD_CMD_WRITE` + `FUA`, `NBD_CMD_FLUSH`, `NBD_CMD_TRIM`,
//!    `NBD_CMD_WRITE_ZEROES`), inheriting `meshfs`'s 4-state `64 KiB` extent journal, `4 MiB` BLAKE3
//!    CAS lazy hydration, and quorum lease self-fencing (`NBD_EIO` -> `BackendError::Fenced`).
//! 2. `DirectFileBackend`: Cross-platform `64 KiB`-aligned sparse block file with Linux `fallocate`
//!    punch-hole `UNMAP` and optional `lease.json` single-writer epoch/TTL fencing guard.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

pub const LOGICAL_BLOCK_SIZE: u32 = 512;
pub const SUBCHUNK_ALIGNMENT: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    Fenced(String),
    OutOfRange,
    Io(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fenced(msg) => write!(f, "FENCED: {}", msg),
            Self::OutOfRange => write!(f, "LBA out of range"),
            Self::Io(msg) => write!(f, "I/O error: {}", msg),
        }
    }
}

/// Compatible with `podmesh-meshfs/src/nbd.rs` `NbdLease` (`lease.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub fencing_epoch: u64,
    pub holder_id: String,
    pub expires_at_ms: u64,
    pub fenced: bool,
}

pub enum StorageBackend {
    Direct(DirectFileBackend),
    #[cfg(unix)]
    NbdUnix(NbdUnixBackend),
}

impl StorageBackend {
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::Direct(b) => b.size_bytes,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.size_bytes,
        }
    }

    pub fn serial_16hex(&self) -> &str {
        match self {
            Self::Direct(b) => &b.serial_16hex,
            #[cfg(unix)]
            Self::NbdUnix(b) => &b.serial_16hex,
        }
    }

    pub fn naa_16bytes(&self) -> [u8; 16] {
        match self {
            Self::Direct(b) => b.naa_id,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.naa_id,
        }
    }

    pub async fn check_ready(&self) -> Result<(), BackendError> {
        match self {
            Self::Direct(b) => b.check_lease(false),
            #[cfg(unix)]
            Self::NbdUnix(b) => b.check_lease(),
        }
    }

    pub async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        match self {
            Self::Direct(b) => b.read_at(offset, len).await,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.read_at(offset, len).await,
        }
    }

    pub async fn write_at(&self, offset: u64, data: &[u8], fua: bool) -> Result<(), BackendError> {
        match self {
            Self::Direct(b) => b.write_at(offset, data, fua).await,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.write_at(offset, data, fua).await,
        }
    }

    pub async fn flush(&self) -> Result<(), BackendError> {
        match self {
            Self::Direct(b) => b.flush().await,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.flush().await,
        }
    }

    pub async fn unmap(&self, offset: u64, len: u64) -> Result<(), BackendError> {
        match self {
            Self::Direct(b) => b.unmap(offset, len).await,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.unmap(offset, len).await,
        }
    }

    pub async fn write_zeroes(&self, offset: u64, len: u64, unmap: bool) -> Result<(), BackendError> {
        match self {
            Self::Direct(b) => b.write_zeroes(offset, len, unmap).await,
            #[cfg(unix)]
            Self::NbdUnix(b) => b.write_zeroes(offset, len, unmap).await,
        }
    }
}

fn derive_device_ids(seed: &str) -> (String, [u8; 16]) {
    let hash = blake3::hash(format!("podmesh-iscsi-v2.5.4:{}", seed).as_bytes());
    let hex = hash.to_hex();
    let serial = hex.as_str()[0..16].to_uppercase();
    let mut naa = [0u8; 16];
    naa.copy_from_slice(&hash.as_bytes()[0..16]);
    // IEEE Registered Extended NAA = 6 (upper nibble of byte 0 = 0x6)
    naa[0] = 0x60 | (naa[0] & 0x0f);
    (serial, naa)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn verify_lease_file(
    lease_path: &Path,
    expected_holder: Option<&str>,
    expected_epoch: Option<u64>,
) -> Result<(), BackendError> {
    let raw = fs::read_to_string(lease_path).map_err(|e| {
        BackendError::Fenced(format!(
            "missing or unreadable lease file '{}': {}",
            lease_path.display(),
            e
        ))
    })?;
    let lease: LeaseRecord = serde_json::from_str(&raw).map_err(|e| {
        BackendError::Fenced(format!(
            "corrupt lease JSON '{}': {}",
            lease_path.display(),
            e
        ))
    })?;
    if lease.fenced {
        return Err(BackendError::Fenced(format!(
            "lease explicitly fenced (epoch={}, holder={})",
            lease.fencing_epoch, lease.holder_id
        )));
    }
    if let Some(holder) = expected_holder {
        if lease.holder_id != holder {
            return Err(BackendError::Fenced(format!(
                "lease holder superseded (expected '{}', found '{}')",
                holder, lease.holder_id
            )));
        }
    }
    if let Some(ep) = expected_epoch {
        if lease.fencing_epoch != ep {
            return Err(BackendError::Fenced(format!(
                "fencing epoch superseded (expected {}, found {})",
                ep, lease.fencing_epoch
            )));
        }
    }
    if lease.expires_at_ms > 0 && now_unix_ms() > lease.expires_at_ms {
        return Err(BackendError::Fenced(format!(
            "writer lease expired at {} ms (now {} ms)",
            lease.expires_at_ms,
            now_unix_ms()
        )));
    }
    Ok(())
}

// =============================================================================
// 1. Direct Sparse File Backend (Linux / Windows / macOS)
// =============================================================================

pub struct DirectFileBackend {
    file: Mutex<File>,
    pub size_bytes: u64,
    pub serial_16hex: String,
    pub naa_id: [u8; 16],
    lease_file: Option<PathBuf>,
    expected_holder: Option<String>,
    expected_epoch: Option<u64>,
}

impl DirectFileBackend {
    pub fn open_or_create(
        path: &Path,
        create_size_bytes: Option<u64>,
        target_iqn: &str,
        lease_file: Option<PathBuf>,
        expected_holder: Option<String>,
        expected_epoch: Option<u64>,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let _existed = path.exists();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("failed to open backing file '{}': {}", path.display(), e))?;

        #[cfg(target_os = "linux")]
        if !_existed {
            // Best-effort FS_NOCOW_FL on fresh 0-byte backing image (Btrfs optimization)
            const FS_IOC_GETFLAGS: libc::c_ulong = 0x80086601;
            const FS_IOC_SETFLAGS: libc::c_ulong = 0x40086602;
            const FS_NOCOW_FL: libc::c_long = 0x00800000;
            // Safe skip: we keep `#![forbid(unsafe_code)]` clean where possible, or rely on meshfs-nbd for ioctl;
            // DirectFileBackend uses pure safe std::fs::File::set_len sparse allocation!
            let _ = (FS_IOC_GETFLAGS, FS_IOC_SETFLAGS, FS_NOCOW_FL);
        }

        let current_len = file.metadata().map_err(|e| e.to_string())?.len();
        let final_size = match (current_len, create_size_bytes) {
            (0, Some(sz)) if sz >= SUBCHUNK_ALIGNMENT => {
                let aligned = (sz / SUBCHUNK_ALIGNMENT) * SUBCHUNK_ALIGNMENT;
                file.set_len(aligned).map_err(|e| e.to_string())?;
                aligned
            }
            (0, _) => {
                return Err(format!(
                    "backing file '{}' is 0 bytes; pass --size-mb to initialize sparse LUN",
                    path.display()
                ));
            }
            (len, Some(sz)) if sz > len => {
                let aligned = (sz / SUBCHUNK_ALIGNMENT) * SUBCHUNK_ALIGNMENT;
                file.set_len(aligned).map_err(|e| e.to_string())?;
                aligned
            }
            (len, _) => len,
        };
        if final_size % (LOGICAL_BLOCK_SIZE as u64) != 0 {
            return Err(format!(
                "backing file size ({}) is not a multiple of 512 bytes",
                final_size
            ));
        }

        let (serial_16hex, naa_id) =
            derive_device_ids(&format!("{}:{}", target_iqn, path.display()));

        Ok(Self {
            file: Mutex::new(file),
            size_bytes: final_size,
            serial_16hex,
            naa_id,
            lease_file,
            expected_holder,
            expected_epoch,
        })
    }

    pub fn check_lease(&self, _is_mutation: bool) -> Result<(), BackendError> {
        if let Some(ref lp) = self.lease_file {
            verify_lease_file(
                lp,
                self.expected_holder.as_deref(),
                self.expected_epoch,
            )?;
        }
        Ok(())
    }

    pub async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        self.check_lease(false)?;
        let end = offset
            .checked_add(len as u64)
            .ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        let mut buf = vec![0u8; len];
        if len == 0 {
            return Ok(buf);
        }
        let mut f = self.file.lock().await;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| BackendError::Io(e.to_string()))?;
        f.read_exact(&mut buf)
            .map_err(|e| BackendError::Io(e.to_string()))?;
        Ok(buf)
    }

    pub async fn write_at(&self, offset: u64, data: &[u8], fua: bool) -> Result<(), BackendError> {
        self.check_lease(true)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut f = self.file.lock().await;
        // Re-verify lease INSIDE the Mutex lock so no queued write can slip past lease expiry!
        self.check_lease(true)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| BackendError::Io(e.to_string()))?;
        f.write_all(data)
            .map_err(|e| BackendError::Io(e.to_string()))?;
        if fua {
            f.sync_data().map_err(|e| BackendError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub async fn flush(&self) -> Result<(), BackendError> {
        let f = self.file.lock().await;
        self.check_lease(true)?;
        f.sync_data().map_err(|e| BackendError::Io(e.to_string()))
    }

    pub async fn unmap(&self, offset: u64, len: u64) -> Result<(), BackendError> {
        let end = offset.checked_add(len).ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        if len == 0 {
            self.check_lease(true)?;
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            let f = self.file.lock().await;
            self.check_lease(true)?;
            let fd = f.as_raw_fd();
            // FALLOC_FL_KEEP_SIZE (0x01) | FALLOC_FL_PUNCH_HOLE (0x02) = 0x03
            let res = punch_hole_linux(fd, offset, len);
            if res.is_ok() {
                return Ok(());
            }
        }
        self.write_zeroes_fallback(offset, len).await
    }

    pub async fn write_zeroes(&self, offset: u64, len: u64, unmap: bool) -> Result<(), BackendError> {
        if unmap {
            return self.unmap(offset, len).await;
        }
        let end = offset.checked_add(len).ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        if len == 0 {
            self.check_lease(true)?;
            return Ok(());
        }
        self.write_zeroes_fallback(offset, len).await
    }

    async fn write_zeroes_fallback(&self, mut offset: u64, mut remaining: u64) -> Result<(), BackendError> {
        let zero_buf = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let slice_budget = remaining.min(4 * 1024 * 1024);
            let mut slice_rem = slice_budget;
            {
                let mut f = self.file.lock().await;
                // Re-verify lease inside each bounded 4 MiB Mutex lock slice!
                self.check_lease(true)?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| BackendError::Io(e.to_string()))?;
                while slice_rem > 0 {
                    let chunk = slice_rem.min(zero_buf.len() as u64) as usize;
                    f.write_all(&zero_buf[..chunk])
                        .map_err(|e| BackendError::Io(e.to_string()))?;
                    offset += chunk as u64;
                    remaining -= chunk as u64;
                    slice_rem -= chunk as u64;
                }
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn punch_hole_linux(fd: std::os::unix::io::RawFd, offset: u64, len: u64) -> Result<(), ()> {
    const MODE: libc::c_int = libc::FALLOC_FL_KEEP_SIZE | libc::FALLOC_FL_PUNCH_HOLE;
    let rc = unsafe { libc::fallocate(fd, MODE, offset as libc::off_t, len as libc::off_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(())
    }
}

// =============================================================================
// 2. MeshFS Fixed-Newstyle NBD Unix Socket Backend (`nbd+unix://`)
// =============================================================================

#[cfg(unix)]
const NBD_MAGIC: u64 = 0x4e42444d41474943;
#[cfg(unix)]
const IHAVEOPT: u64 = 0x49484156454f5054;
#[cfg(unix)]
const NBD_OPT_REPLY_MAGIC: u64 = 0x0003e889045565a9;
#[cfg(unix)]
const NBD_REQUEST_MAGIC: u32 = 0x25609513;
#[cfg(unix)]
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x67446698;
#[cfg(unix)]
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1 << 0;
#[cfg(unix)]
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;
#[cfg(unix)]
const NBD_OPT_GO: u32 = 7;
#[cfg(unix)]
const NBD_REP_ACK: u32 = 1;
#[cfg(unix)]
const NBD_REP_INFO: u32 = 3;
#[cfg(unix)]
const NBD_INFO_EXPORT: u16 = 0;
#[cfg(unix)]
const NBD_CMD_READ: u16 = 0;
#[cfg(unix)]
const NBD_CMD_WRITE: u16 = 1;
#[cfg(unix)]
const NBD_CMD_FLUSH: u16 = 3;
#[cfg(unix)]
const NBD_CMD_TRIM: u16 = 4;
#[cfg(unix)]
const NBD_CMD_WRITE_ZEROES: u16 = 6;
#[cfg(unix)]
const NBD_CMD_FLAG_FUA: u16 = 1 << 0;
#[cfg(unix)]
const NBD_EIO: u32 = 5;

#[cfg(unix)]
pub struct NbdUnixBackend {
    stream: Mutex<Option<UnixStream>>,
    socket_path: PathBuf,
    export_name: String,
    pub size_bytes: u64,
    pub serial_16hex: String,
    pub naa_id: [u8; 16],
    next_handle: AtomicU64,
    lease_file: Option<PathBuf>,
    expected_holder: Option<String>,
    expected_epoch: Option<u64>,
}

#[cfg(unix)]
impl NbdUnixBackend {
    pub async fn connect(
        socket_path: &Path,
        export_name: &str,
        target_iqn: &str,
        lease_file: Option<PathBuf>,
        expected_holder: Option<String>,
        expected_epoch: Option<u64>,
    ) -> Result<Self, String> {
        let (stream, size_bytes) = Self::handshake(socket_path, export_name).await?;
        let (serial_16hex, naa_id) = derive_device_ids(&format!(
            "{}:{}:{}",
            target_iqn,
            socket_path.display(),
            export_name
        ));
        Ok(Self {
            stream: Mutex::new(Some(stream)),
            socket_path: socket_path.to_path_buf(),
            export_name: export_name.to_string(),
            size_bytes,
            serial_16hex,
            naa_id,
            next_handle: AtomicU64::new(1),
            lease_file,
            expected_holder,
            expected_epoch,
        })
    }

    async fn handshake(socket_path: &Path, export_name: &str) -> Result<(UnixStream, u64), String> {
        let mut s = UnixStream::connect(socket_path).await.map_err(|e| {
            format!(
                "failed to connect to MeshFS NBD socket '{}': {}",
                socket_path.display(),
                e
            )
        })?;
        let mut greeting = [0u8; 18];
        s.read_exact(&mut greeting)
            .await
            .map_err(|e| format!("NBD greeting read failed: {}", e))?;
        let magic = u64::from_be_bytes(greeting[0..8].try_into().unwrap());
        let opt_magic = u64::from_be_bytes(greeting[8..16].try_into().unwrap());
        let hs_flags = u16::from_be_bytes(greeting[16..18].try_into().unwrap());
        if magic != NBD_MAGIC || opt_magic != IHAVEOPT {
            return Err("invalid NBD Fixed Newstyle greeting magic".to_string());
        }
        let mut client_flags = NBD_FLAG_C_FIXED_NEWSTYLE;
        if (hs_flags & (1 << 1)) != 0 {
            client_flags |= NBD_FLAG_C_NO_ZEROES;
        }
        s.write_all(&client_flags.to_be_bytes())
            .await
            .map_err(|e| e.to_string())?;

        // Send NBD_OPT_GO: IHAVEOPT (8) + opt (4) + payload_len (4) + name_len (4) + name + info_req_count (2 = 0)
        let exp_bytes = export_name.as_bytes();
        let payload_len = (4 + exp_bytes.len() + 2) as u32;
        let mut opt_pkt = Vec::with_capacity(16 + payload_len as usize);
        opt_pkt.extend_from_slice(&IHAVEOPT.to_be_bytes());
        opt_pkt.extend_from_slice(&NBD_OPT_GO.to_be_bytes());
        opt_pkt.extend_from_slice(&payload_len.to_be_bytes());
        opt_pkt.extend_from_slice(&(exp_bytes.len() as u32).to_be_bytes());
        opt_pkt.extend_from_slice(exp_bytes);
        opt_pkt.extend_from_slice(&0u16.to_be_bytes());
        s.write_all(&opt_pkt).await.map_err(|e| e.to_string())?;
        s.flush().await.map_err(|e| e.to_string())?;

        let mut export_size: Option<u64> = None;
        loop {
            let mut hdr = [0u8; 20];
            s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
            let rmagic = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
            let _ropt = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
            let rtype = u32::from_be_bytes(hdr[12..16].try_into().unwrap());
            let rlen = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as usize;
            if rmagic != NBD_OPT_REPLY_MAGIC {
                return Err("invalid NBD_OPT_REPLY_MAGIC".to_string());
            }
            let mut rbody = vec![0u8; rlen];
            if rlen > 0 {
                s.read_exact(&mut rbody).await.map_err(|e| e.to_string())?;
            }
            if rtype == NBD_REP_INFO && rbody.len() >= 12 {
                let info_type = u16::from_be_bytes(rbody[0..2].try_into().unwrap());
                if info_type == NBD_INFO_EXPORT {
                    export_size = Some(u64::from_be_bytes(rbody[2..10].try_into().unwrap()));
                }
            } else if rtype == NBD_REP_ACK {
                break;
            } else if (rtype & (1 << 31)) != 0 {
                return Err(format!("NBD_OPT_GO rejected with error 0x{:08x}", rtype));
            }
        }
        let sz = export_size.ok_or_else(|| "NBD server did not report export size".to_string())?;
        let _ = &socket_path;
        let _ = &export_name;
        Ok((s, sz))
    }

    pub fn check_lease(&self) -> Result<(), BackendError> {
        if let Some(ref lp) = self.lease_file {
            verify_lease_file(
                lp,
                self.expected_holder.as_deref(),
                self.expected_epoch,
            )?;
        }
        Ok(())
    }

    async fn send_cmd(
        &self,
        cmd_type: u16,
        flags: u16,
        offset: u64,
        len: u32,
        write_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>, BackendError> {
        self.check_lease()?;
        let _ = (&self.socket_path, &self.export_name);
        let mut guard = self.stream.lock().await;
        // Re-verify lease INSIDE the stream Mutex lock right before transmitting!
        self.check_lease()?;
        let s = guard.as_mut().ok_or_else(|| {
            BackendError::Fenced("MeshFS NBD session already severed by fencing guard".to_string())
        })?;

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[4..6].copy_from_slice(&flags.to_be_bytes());
        req[6..8].copy_from_slice(&cmd_type.to_be_bytes());
        req[8..16].copy_from_slice(&handle.to_be_bytes());
        req[16..24].copy_from_slice(&offset.to_be_bytes());
        req[24..28].copy_from_slice(&len.to_be_bytes());

        if let Err(e) = s.write_all(&req).await {
            *guard = None;
            return Err(BackendError::Fenced(format!("NBD write severed: {}", e)));
        }
        if let Some(payload) = write_payload {
            if let Err(e) = s.write_all(payload).await {
                *guard = None;
                return Err(BackendError::Fenced(format!("NBD payload severed: {}", e)));
            }
        }
        if let Err(e) = s.flush().await {
            *guard = None;
            return Err(BackendError::Fenced(format!("NBD flush severed: {}", e)));
        }

        let mut rep = [0u8; 16];
        if let Err(e) = s.read_exact(&mut rep).await {
            *guard = None;
            return Err(BackendError::Fenced(format!(
                "NBD reply socket closed by MeshFS fencing guard: {}",
                e
            )));
        }
        let rmagic = u32::from_be_bytes(rep[0..4].try_into().unwrap());
        let rerr = u32::from_be_bytes(rep[4..8].try_into().unwrap());
        let rhandle = u64::from_be_bytes(rep[8..16].try_into().unwrap());
        if rmagic != NBD_SIMPLE_REPLY_MAGIC || rhandle != handle {
            *guard = None;
            return Err(BackendError::Io("NBD protocol framing mismatch".to_string()));
        }
        if rerr != 0 {
            if rerr == NBD_EIO {
                *guard = None;
                return Err(BackendError::Fenced(
                    "MeshFS NBD returned EIO (lease expired or fenced)".to_string(),
                ));
            }
            return Err(BackendError::Io(format!("NBD errno {}", rerr)));
        }
        if cmd_type == NBD_CMD_READ && len > 0 {
            let mut out = vec![0u8; len as usize];
            if let Err(e) = s.read_exact(&mut out).await {
                *guard = None;
                return Err(BackendError::Fenced(format!("NBD read body severed: {}", e)));
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }

    pub async fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        let end = offset
            .checked_add(len as u64)
            .ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = offset;
        let mut rem = len;
        while rem > 0 {
            let chunk = rem.min(4 * 1024 * 1024);
            let part = self.send_cmd(NBD_CMD_READ, 0, cur, chunk as u32, None).await?;
            out.extend_from_slice(&part);
            cur += chunk as u64;
            rem -= chunk;
        }
        Ok(out)
    }

    pub async fn write_at(&self, offset: u64, data: &[u8], fua: bool) -> Result<(), BackendError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        if data.is_empty() {
            return Ok(());
        }
        let flags = if fua { NBD_CMD_FLAG_FUA } else { 0 };
        let mut cur = offset;
        let mut pos = 0usize;
        while pos < data.len() {
            let chunk = (data.len() - pos).min(4 * 1024 * 1024);
            self.send_cmd(
                NBD_CMD_WRITE,
                flags,
                cur,
                chunk as u32,
                Some(&data[pos..pos + chunk]),
            )
            .await?;
            cur += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    pub async fn flush(&self) -> Result<(), BackendError> {
        self.send_cmd(NBD_CMD_FLUSH, 0, 0, 0, None).await.map(|_| ())
    }

    pub async fn unmap(&self, offset: u64, mut len: u64) -> Result<(), BackendError> {
        let end = offset.checked_add(len).ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        let mut cur = offset;
        while len > 0 {
            let step = len.min(u32::MAX as u64 & !0xffff) as u32;
            self.send_cmd(NBD_CMD_TRIM, 0, cur, step, None).await?;
            cur += step as u64;
            len -= step as u64;
        }
        Ok(())
    }

    pub async fn write_zeroes(&self, offset: u64, mut len: u64, _unmap: bool) -> Result<(), BackendError> {
        let end = offset.checked_add(len).ok_or(BackendError::OutOfRange)?;
        if end > self.size_bytes {
            return Err(BackendError::OutOfRange);
        }
        let mut cur = offset;
        while len > 0 {
            let step = len.min(u32::MAX as u64 & !0xffff) as u32;
            self.send_cmd(NBD_CMD_WRITE_ZEROES, 0, cur, step, None).await?;
            cur += step as u64;
            len -= step as u64;
        }
        Ok(())
    }
}
