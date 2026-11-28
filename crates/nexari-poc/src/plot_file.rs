//! Scoop-major `.plot` file writer, fast sequential scanner, and `PlotReader` implementation.

use crate::plot_math::{compute_effective_deadline, compute_quality, generate_nonce, scoop_index};
use crate::{NONCE_SIZE_BYTES, PlotId, PlotReader, PocError, SCOOP_SIZE_BYTES, SCOOPS_PER_NONCE};
use nexari_primitives::Hash256;
use rayon::ThreadPoolBuilder;
use rayon::prelude::*;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Magic header bytes identifying a `NexPlot v1` file.
pub const PLOT_MAGIC: [u8; 8] = *b"NEXPLOT1";

/// Current `NexPlot` container format version.
pub const PLOT_FORMAT_VERSION: u32 = 1;

/// Fixed byte length of the serialized [`PlotHeader`].
pub const PLOT_HEADER_BYTES: usize = 64;

const WRITE_CHUNK_NONCES: u64 = 256;

/// 64-byte header at the start of every `NexPlot v1` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlotHeader {
    /// Format version (`1`).
    pub version: u32,
    /// Cryptographic `PlotId` bound to this file.
    pub plot_id: PlotId,
    /// First nonce index stored in this file.
    pub start_nonce: u64,
    /// Total contiguous nonces stored in this file.
    pub num_nonces: u64,
    /// Reserved flags (`0`).
    pub flags: u32,
}

impl PlotHeader {
    /// Serializes this header to its canonical 64-byte representation.
    pub fn to_bytes(self) -> [u8; PLOT_HEADER_BYTES] {
        let mut buf = [0u8; PLOT_HEADER_BYTES];
        buf[0..8].copy_from_slice(&PLOT_MAGIC);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..44].copy_from_slice(self.plot_id.0.as_bytes());
        buf[44..52].copy_from_slice(&self.start_nonce.to_le_bytes());
        buf[52..60].copy_from_slice(&self.num_nonces.to_le_bytes());
        buf[60..64].copy_from_slice(&self.flags.to_le_bytes());
        buf
    }

    /// Parses and validates a 64-byte `NexPlot v1` header.
    pub fn from_bytes(buf: &[u8; PLOT_HEADER_BYTES]) -> Result<Self, PocError> {
        if buf[0..8] != PLOT_MAGIC {
            return Err(PocError::InvalidFormat(
                "invalid plot magic bytes".to_owned(),
            ));
        }
        let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if version != PLOT_FORMAT_VERSION {
            return Err(PocError::InvalidFormat(format!(
                "unsupported plot version {version}"
            )));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&buf[12..44]);
        let start_nonce = u64::from_le_bytes(buf[44..52].try_into().expect("8 bytes"));
        let num_nonces = u64::from_le_bytes(buf[52..60].try_into().expect("8 bytes"));
        if num_nonces == 0 {
            return Err(PocError::InvalidFormat(
                "plot num_nonces must be positive".to_owned(),
            ));
        }
        let flags = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
        Ok(Self {
            version,
            plot_id: PlotId(Hash256::from_bytes(id_bytes)),
            start_nonce,
            num_nonces,
            flags,
        })
    }
}

/// Winning nonce candidate discovered while scanning a `.plot` file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanMatch {
    /// Identifier of the matching plot.
    pub plot_id: PlotId,
    /// Winning nonce index.
    pub nonce: u64,
    /// Winning 64-byte scoop payload.
    pub scoop: [u8; SCOOP_SIZE_BYTES],
    /// Raw quality value (`u64_le` of `PocQuality` digest).
    pub quality: u64,
    /// `PoC+` effective deadline in seconds.
    pub effective_deadline: u64,
}

/// Generates and writes a scoop-major `NexPlot v1` file atomically via a temp file.
pub fn write_plot_file(
    path: &Path,
    plot_id: PlotId,
    start_nonce: u64,
    num_nonces: u64,
    threads: Option<usize>,
) -> Result<PlotHeader, PocError> {
    if num_nonces == 0 {
        return Err(PocError::InvalidParameter(
            "num_nonces must be greater than zero".to_owned(),
        ));
    }
    let _end_nonce = start_nonce
        .checked_add(num_nonces)
        .ok_or_else(|| PocError::InvalidParameter("nonce range overflow".to_owned()))?;

    let header = PlotHeader {
        version: PLOT_FORMAT_VERSION,
        plot_id,
        start_nonce,
        num_nonces,
        flags: 0,
    };

    let tmp_path = path.with_extension("plot.tmp");
    if let Some(parent) = tmp_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| PocError::Io(e.to_string()))?;
    }

    let total_size = u64::try_from(PLOT_HEADER_BYTES).expect("64 fits in u64")
        + num_nonces
            .checked_mul(u64::try_from(NONCE_SIZE_BYTES).expect("fits in u64"))
            .ok_or_else(|| PocError::InvalidParameter("plot size overflow".to_owned()))?;

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| PocError::Io(e.to_string()))?;
    file.set_len(total_size)
        .map_err(|e| PocError::Io(e.to_string()))?;
    file.write_all(&header.to_bytes())
        .map_err(|e| PocError::Io(e.to_string()))?;

    let pool = match threads {
        Some(n) if n > 0 => Some(
            ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .map_err(|e| PocError::Io(e.to_string()))?,
        ),
        _ => None,
    };

    let mut written_nonces: u64 = 0;
    while written_nonces < num_nonces {
        let chunk_count = (num_nonces - written_nonces).min(WRITE_CHUNK_NONCES);
        let chunk_start_nonce = start_nonce + written_nonces;
        let nonces: Vec<Box<[u8; NONCE_SIZE_BYTES]>> = if let Some(ref custom_pool) = pool {
            custom_pool.install(|| {
                (0..chunk_count)
                    .into_par_iter()
                    .map(|i| generate_nonce(plot_id, chunk_start_nonce + i))
                    .collect()
            })
        } else {
            (0..chunk_count)
                .into_par_iter()
                .map(|i| generate_nonce(plot_id, chunk_start_nonce + i))
                .collect()
        };

        let chunk_usize = usize::try_from(chunk_count).expect("<= 256 fits in usize");
        let mut scoop_row_buf = vec![0u8; chunk_usize * SCOOP_SIZE_BYTES];
        for s in 0..SCOOPS_PER_NONCE {
            let s_usize = usize::try_from(s).expect("< 4096 fits in usize");
            let src_offset = s_usize * SCOOP_SIZE_BYTES;
            for (idx, nonce_bytes) in nonces.iter().enumerate() {
                let dst_offset = idx * SCOOP_SIZE_BYTES;
                scoop_row_buf[dst_offset..dst_offset + SCOOP_SIZE_BYTES]
                    .copy_from_slice(&nonce_bytes[src_offset..src_offset + SCOOP_SIZE_BYTES]);
            }
            let file_offset = scoop_offset(num_nonces, s, written_nonces)?;
            file.seek(SeekFrom::Start(file_offset))
                .map_err(|e| PocError::Io(e.to_string()))?;
            file.write_all(&scoop_row_buf)
                .map_err(|e| PocError::Io(e.to_string()))?;
        }
        written_nonces += chunk_count;
    }

    file.sync_all().map_err(|e| PocError::Io(e.to_string()))?;
    drop(file);

    if path.exists() {
        fs::remove_file(path).map_err(|e| PocError::Io(e.to_string()))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| PocError::Io(e.to_string()))?;

    Ok(header)
}

fn scoop_offset(num_nonces: u64, scoop: u64, nonce_offset: u64) -> Result<u64, PocError> {
    let header_len = u64::try_from(PLOT_HEADER_BYTES).expect("64 fits in u64");
    let scoop_stride = num_nonces
        .checked_mul(u64::try_from(SCOOP_SIZE_BYTES).expect("64 fits in u64"))
        .ok_or_else(|| PocError::InvalidParameter("plot offset overflow".to_owned()))?;
    let scoop_base = scoop
        .checked_mul(scoop_stride)
        .ok_or_else(|| PocError::InvalidParameter("plot offset overflow".to_owned()))?;
    let local_offset = nonce_offset
        .checked_mul(u64::try_from(SCOOP_SIZE_BYTES).expect("64 fits in u64"))
        .ok_or_else(|| PocError::InvalidParameter("plot offset overflow".to_owned()))?;
    header_len
        .checked_add(scoop_base)
        .and_then(|v| v.checked_add(local_offset))
        .ok_or_else(|| PocError::InvalidParameter("plot offset overflow".to_owned()))
}

/// Opened `NexPlot v1` file handle supporting random scoop reads and sequential round scans.
#[derive(Debug, Clone)]
pub struct PlotFile {
    path: std::path::PathBuf,
    header: PlotHeader,
}

impl PlotFile {
    /// Opens and validates an existing `.plot` file header and size.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PocError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut file = File::open(&path_buf).map_err(|e| PocError::Io(e.to_string()))?;
        let mut hdr_bytes = [0u8; PLOT_HEADER_BYTES];
        file.read_exact(&mut hdr_bytes)
            .map_err(|e| PocError::Io(e.to_string()))?;
        let header = PlotHeader::from_bytes(&hdr_bytes)?;

        let expected_size = u64::try_from(PLOT_HEADER_BYTES).expect("64")
            + header
                .num_nonces
                .checked_mul(u64::try_from(NONCE_SIZE_BYTES).expect("262144"))
                .ok_or_else(|| PocError::InvalidFormat("file size overflow".to_owned()))?;
        let actual_size = file
            .metadata()
            .map_err(|e| PocError::Io(e.to_string()))?
            .len();
        if actual_size != expected_size {
            return Err(PocError::InvalidFormat(format!(
                "expected {expected_size} bytes, found {actual_size}"
            )));
        }

        Ok(Self {
            path: path_buf,
            header,
        })
    }

    /// Returns the parsed [`PlotHeader`].
    pub fn header(&self) -> PlotHeader {
        self.header
    }

    /// Sequentially reads the contiguous scoop row for `generation_signature` and returns the best match.
    pub fn scan_scoop(
        &self,
        generation_signature: &Hash256,
        base_target: u64,
        commitment_bps: u64,
    ) -> Result<ScanMatch, PocError> {
        let scoop_idx = scoop_index(generation_signature);
        let offset = scoop_offset(self.header.num_nonces, u64::from(scoop_idx), 0)?;
        let row_bytes = usize::try_from(self.header.num_nonces)
            .map_err(|_| PocError::InvalidFormat("num_nonces exceeds usize".to_owned()))?
            .checked_mul(SCOOP_SIZE_BYTES)
            .ok_or_else(|| PocError::InvalidFormat("scoop row size overflow".to_owned()))?;

        let mut file = File::open(&self.path).map_err(|e| PocError::Io(e.to_string()))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| PocError::Io(e.to_string()))?;
        let mut row = vec![0u8; row_bytes];
        file.read_exact(&mut row)
            .map_err(|e| PocError::Io(e.to_string()))?;

        let mut best: Option<ScanMatch> = None;
        for (i, chunk) in row.chunks_exact(SCOOP_SIZE_BYTES).enumerate() {
            let mut scoop = [0u8; SCOOP_SIZE_BYTES];
            scoop.copy_from_slice(chunk);
            let quality = compute_quality(generation_signature, &scoop);
            let effective_deadline =
                compute_effective_deadline(quality, base_target, commitment_bps)?;
            let nonce =
                self.header.start_nonce + u64::try_from(i).expect("chunk index fits in u64");

            let candidate = ScanMatch {
                plot_id: self.header.plot_id,
                nonce,
                scoop,
                quality,
                effective_deadline,
            };
            if best
                .as_ref()
                .is_none_or(|b| candidate.effective_deadline < b.effective_deadline)
            {
                best = Some(candidate);
            }
        }

        best.ok_or_else(|| PocError::InvalidFormat("empty plot file".to_owned()))
    }
}

impl PlotReader for PlotFile {
    fn plot_id(&self) -> PlotId {
        self.header.plot_id
    }

    fn read_scoop(&self, nonce: u64, scoop_idx: u16) -> Result<[u8; SCOOP_SIZE_BYTES], PocError> {
        if u64::from(scoop_idx) >= SCOOPS_PER_NONCE {
            return Err(PocError::InvalidScoopIndex(scoop_idx));
        }
        let end_nonce = self.header.start_nonce + self.header.num_nonces;
        if nonce < self.header.start_nonce || nonce >= end_nonce {
            return Err(PocError::NonceOutOfBounds(nonce));
        }

        let offset = scoop_offset(
            self.header.num_nonces,
            u64::from(scoop_idx),
            nonce - self.header.start_nonce,
        )?;
        let mut file = File::open(&self.path).map_err(|e| PocError::Io(e.to_string()))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| PocError::Io(e.to_string()))?;
        let mut scoop = [0u8; SCOOP_SIZE_BYTES];
        file.read_exact(&mut scoop)
            .map_err(|e| PocError::Io(e.to_string()))?;
        Ok(scoop)
    }
}

/// Scans all `.plot` files inside `dir` and returns the lowest-deadline [`ScanMatch`].
pub fn scan_plot_directory(
    dir: &Path,
    generation_signature: &Hash256,
    base_target: u64,
    commitment_bps: u64,
) -> Result<Option<ScanMatch>, PocError> {
    let entries = fs::read_dir(dir).map_err(|e| PocError::Io(e.to_string()))?;
    let mut best: Option<ScanMatch> = None;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| PocError::Io(e.to_string()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plot") {
            continue;
        }
        let plot = PlotFile::open(&path)?;
        let candidate = plot.scan_scoop(generation_signature, base_target, commitment_bps)?;
        if best
            .as_ref()
            .is_none_or(|b| candidate.effective_deadline < b.effective_deadline)
        {
            best = Some(candidate);
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plot_math::{derive_generation_signature, extract_scoop, verify_scoop};
    use tempfile::tempdir;

    #[test]
    fn write_scan_and_verify_plot_file_roundtrip() {
        let dir = tempdir().unwrap();
        let plot_path = dir.path().join("test.plot");
        let plot_id = PlotId::derive(&[9u8; 32], &Hash256::ZERO);

        let hdr = write_plot_file(&plot_path, plot_id, 10, 4, Some(2)).unwrap();
        assert_eq!(hdr.start_nonce, 10);
        assert_eq!(hdr.num_nonces, 4);

        let plot = PlotFile::open(&plot_path).unwrap();
        assert_eq!(plot.header(), hdr);

        let gen_sig = derive_generation_signature(&[0x42; 32], 5);
        let idx = scoop_index(&gen_sig);

        for nonce in 10..14 {
            let disk_scoop = plot.read_scoop(nonce, idx).unwrap();
            let direct_scoop = extract_scoop(&generate_nonce(plot_id, nonce), idx).unwrap();
            assert_eq!(disk_scoop, direct_scoop);
            assert!(verify_scoop(plot_id, nonce, idx, &disk_scoop));
        }

        let matched = scan_plot_directory(dir.path(), &gen_sig, 1_000_000, 10_000)
            .unwrap()
            .expect("match found");
        assert!(verify_scoop(
            matched.plot_id,
            matched.nonce,
            idx,
            &matched.scoop
        ));
    }
}
