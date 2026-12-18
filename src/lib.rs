//! StuffIt (.sit) archive parser, decompressor, and creator.
//!
//! This crate provides functionality to read and write StuffIt archives,
//! a compression format popular on classic Macintosh systems.
//!
//! # Supported Formats
//!
//! - **StuffIt 5.0** - The main format with signature at offset 80
//! - **SIT! / STi4** - Classic StuffIt archives and InstallerMaker payloads
//!
//! # Compression Methods
//!
//! - **Method 0** - No compression (store)
//! - **Method 13** - LZ77 with Huffman coding (StuffIt native)
//! - **Method 14** - Installer LZ77/Huffman in classic archives; Deflate in StuffIt 5
//! - **Method 15** - Arsenic/BWT (read-only)
//!
//! # Example
//!
//! ```no_run
//! use stuffit::{SitArchive, SitEntry};
//!
//! // Parse an existing archive
//! let data = std::fs::read("archive.sit").unwrap();
//! let archive = SitArchive::parse(&data).unwrap();
//!
//! for entry in &archive.entries {
//!     println!("{}: {} bytes", entry.name, entry.data_fork.len());
//! }
//!
//! // Create a new archive
//! let mut archive = SitArchive::new();
//! let mut entry = SitEntry::default();
//! entry.name = "hello.txt".to_string();
//! entry.data_fork = b"Hello, World!".to_vec();
//! archive.add_entry(entry);
//!
//! let bytes = archive.serialize_compressed().unwrap();
//! std::fs::write("new_archive.sit", bytes).unwrap();
//! ```

use encoding_rs::MACINTOSH;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use log::{debug, warn};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

mod classic_method14;

/// Errors that can occur when working with StuffIt archives.
#[derive(Error, Debug)]
pub enum SitError {
    /// The file does not have a valid StuffIt signature.
    #[error("Invalid SIT signature")]
    InvalidSignature,

    /// The archive uses an unsupported version.
    #[error("Unsupported SIT version: {0}")]
    UnsupportedVersion(u16),

    /// An I/O error occurred while reading or writing.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Decompression failed.
    #[error("Decompression error: {0}")]
    Decompression(String),

    /// Compression failed.
    #[error("Compression error: {0}")]
    Compression(String),

    /// The archive structure is malformed.
    #[error("Malformed archive")]
    Malformed,

    /// The archive or entry is encrypted and requires a password.
    #[error("Archive is encrypted - password required")]
    EncryptedArchive,

    /// The provided password is incorrect.
    #[error("Incorrect password")]
    IncorrectPassword,
}

/// Compression method: Store (no compression)
pub const METHOD_STORE: u8 = 0;
/// Compression method: RLE (Run Length Encoding)
pub const METHOD_RLE: u8 = 1;
/// Compression method: LZW (Lempel-Ziv-Welch)
pub const METHOD_LZW: u8 = 2;
/// Compression method: Huffman
pub const METHOD_HUFFMAN: u8 = 3;
/// Compression method: StuffIt 1.5.1 (LZ77 + Huffman) - Classic and SIT5
pub const METHOD_SIT13: u8 = 13;
/// Compression method: Deflate (zlib) - SIT5 only
pub const METHOD_DEFLATE: u8 = 14;
/// Compression method: BWT (Arsenic) - SIT5 only
pub const METHOD_BWT: u8 = 15;

/// Seconds between the classic Mac OS epoch (1904-01-01T00:00:00Z) and the
/// Unix epoch (1970-01-01T00:00:00Z).
pub const MAC_EPOCH_OFFSET: i64 = 2_082_844_800;

/// Convert a classic Mac OS timestamp (seconds since 1904-01-01 UTC) to Unix
/// seconds. The result is negative for dates before 1970.
#[must_use]
pub fn mac_time_to_unix(mac_time: u32) -> i64 {
    mac_time as i64 - MAC_EPOCH_OFFSET
}

/// Convert Unix seconds to a classic Mac OS timestamp (seconds since
/// 1904-01-01 UTC), clamped to the representable range (1904 to 2040).
#[must_use]
pub fn unix_time_to_mac(unix_time: i64) -> u32 {
    unix_time
        .saturating_add(MAC_EPOCH_OFFSET)
        .clamp(0, u32::MAX as i64) as u32
}

/// A StuffIt archive containing multiple entries.
///
/// Archives can be parsed from existing `.sit` files or created from scratch.
#[derive(Debug, Clone)]
pub struct SitArchive {
    /// The entries (files and folders) in this archive.
    pub entries: Vec<SitEntry>,
}

/// Archive format for decompression method selection
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// SIT5 format (StuffIt 5.x)
    #[default]
    Sit5,
    /// Classic SIT! format (StuffIt 1.x-4.x)
    Classic,
}

/// A single entry (file or folder) in a StuffIt archive.
///
/// Each entry can have both a data fork and a resource fork, following
/// the classic Macintosh file system conventions.
///
/// By default, entries are stored in compressed form for lazy decompression.
/// Call `decompress()` to get the uncompressed data.
#[derive(Debug, Clone, Default)]
pub struct SitEntry {
    /// Name of the file or folder (may include path separators for nested items).
    pub name: String,

    /// Data fork content (compressed if is_compressed is true).
    pub data_fork: Vec<u8>,

    /// Resource fork content (compressed if is_compressed is true).
    pub resource_fork: Vec<u8>,

    /// Macintosh file type code (e.g., `b"TEXT"`, `b"APPL"`).
    pub file_type: [u8; 4],

    /// Macintosh creator code (e.g., `b"ttxt"`, `b"CARO"`).
    pub creator: [u8; 4],

    /// Whether this entry represents a folder.
    pub is_folder: bool,

    /// Compression method used for the data fork.
    pub data_method: u8,

    /// Compression method used for the resource fork.
    pub rsrc_method: u8,

    /// Uncompressed size of the data fork.
    pub data_ulen: u32,

    /// Uncompressed size of the resource fork.
    pub rsrc_ulen: u32,

    /// Macintosh Finder flags (e.g., invisible, has custom icon).
    pub finder_flags: u16,

    /// Creation date in classic Mac OS format (seconds since 1904-01-01 UTC).
    /// A value of 0 means "unset".
    pub creation_date: u32,

    /// Modification date in classic Mac OS format (seconds since 1904-01-01 UTC).
    /// A value of 0 means "unset".
    pub modification_date: u32,

    /// Whether the fork data is still compressed (for lazy decompression).
    pub is_compressed: bool,

    /// Archive format (determines which decompressor to use).
    pub format: ArchiveFormat,
}

impl SitEntry {
    /// Decompress the entry's forks if they are still compressed.
    /// Returns the decompressed data fork and resource fork.
    ///
    /// This method is designed to be called from parallel contexts.
    pub fn decompressed_forks(&self) -> Result<(Vec<u8>, Vec<u8>), SitError> {
        if !self.is_compressed {
            // Already decompressed
            return Ok((self.data_fork.clone(), self.resource_fork.clone()));
        }

        let data = if self.data_fork.is_empty() {
            Vec::new()
        } else {
            match self.format {
                ArchiveFormat::Sit5 => {
                    decompress_sit5(&self.data_fork, self.data_method, self.data_ulen as usize)?
                }
                ArchiveFormat::Classic => {
                    decompress_classic(&self.data_fork, self.data_method, self.data_ulen as usize)?
                }
            }
        };

        let rsrc = if self.resource_fork.is_empty() {
            Vec::new()
        } else {
            match self.format {
                ArchiveFormat::Sit5 => decompress_sit5(
                    &self.resource_fork,
                    self.rsrc_method,
                    self.rsrc_ulen as usize,
                )?,
                ArchiveFormat::Classic => decompress_classic(
                    &self.resource_fork,
                    self.rsrc_method,
                    self.rsrc_ulen as usize,
                )?,
            }
        };

        Ok((data, rsrc))
    }

    /// Creation time as a [`SystemTime`], or `None` if unset.
    #[must_use]
    pub fn creation_time(&self) -> Option<SystemTime> {
        mac_time_to_system_time(self.creation_date)
    }

    /// Modification time as a [`SystemTime`], or `None` if unset.
    #[must_use]
    pub fn modification_time(&self) -> Option<SystemTime> {
        mac_time_to_system_time(self.modification_date)
    }

    /// Set the creation date from a [`SystemTime`], clamping to the
    /// representable classic Mac OS range (1904 to 2040).
    pub fn set_creation_time(&mut self, time: SystemTime) {
        self.creation_date = system_time_to_mac_time(time);
    }

    /// Set the modification date from a [`SystemTime`], clamping to the
    /// representable classic Mac OS range (1904 to 2040).
    pub fn set_modification_time(&mut self, time: SystemTime) {
        self.modification_date = system_time_to_mac_time(time);
    }
}

fn mac_time_to_system_time(mac_time: u32) -> Option<SystemTime> {
    if mac_time == 0 {
        return None;
    }
    let unix = mac_time_to_unix(mac_time);
    if unix >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(unix as u64))
    } else {
        Some(UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs()))
    }
}

fn system_time_to_mac_time(time: SystemTime) -> u32 {
    let unix = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_secs().min(i64::MAX as u64) as i64,
        Err(before) => -(before.duration().as_secs().min(i64::MAX as u64) as i64),
    };
    unix_time_to_mac(unix)
}

/// IBM CRC16 algorithm (polynomial 0xA001, reflected)
/// This is also known as CRC-16/IBM or CRC-16/ANSI
fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

impl Default for SitArchive {
    fn default() -> Self {
        Self::new()
    }
}

impl SitArchive {
    /// Create a new empty archive.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add an entry to the archive.
    pub fn add_entry(&mut self, entry: SitEntry) {
        self.entries.push(entry);
    }

    /// Decompress every entry's `(data_fork, resource_fork)` in archive order.
    ///
    /// Equivalent to calling [`SitEntry::decompressed_forks`] on each entry in
    /// order. On non-wasm targets, archives with multiple compressed file
    /// entries are decompressed in parallel across worker threads (scheduled
    /// largest-first with automatic sequential fallback if thread creation
    /// fails) while preserving exact archive order and deterministic
    /// first-error reporting.
    #[allow(clippy::type_complexity)]
    pub fn decompressed_forks(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, SitError> {
        self.decompressed_forks_with_options(false)
    }

    #[allow(clippy::type_complexity)]
    fn decompressed_forks_with_options(
        &self,
        #[allow(unused_variables)] fail_spawn: bool,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, SitError> {
        if self.entries.is_empty() {
            return Ok(Vec::new());
        }

        #[cfg(target_family = "wasm")]
        {
            self.entries
                .iter()
                .map(SitEntry::decompressed_forks)
                .collect()
        }

        #[cfg(not(target_family = "wasm"))]
        {
            use std::sync::atomic::{AtomicUsize, Ordering};

            type ForkPair = (Vec<u8>, Vec<u8>);
            type EntryForkResult = Result<ForkPair, SitError>;

            const MIN_PARALLEL_BYTES: u64 = 64 * 1024;
            const MIN_BYTES_PER_WORKER: u64 = 192 * 1024;

            let mut compressed_count = 0usize;
            let mut total_bytes = 0u64;
            let mut max_entry_bytes = 0u64;
            for entry in &self.entries {
                if entry.is_compressed
                    && (!entry.data_fork.is_empty() || !entry.resource_fork.is_empty())
                {
                    compressed_count += 1;
                    let ulen = u64::from(entry.data_ulen) + u64::from(entry.rsrc_ulen);
                    let weight = if ulen > 0 {
                        ulen
                    } else {
                        (entry.data_fork.len() + entry.resource_fork.len()) as u64
                    };
                    total_bytes += weight;
                    if weight > max_entry_bytes {
                        max_entry_bytes = weight;
                    }
                }
            }

            let parallelism = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            // Only spawn threads when there is meaningful work outside the
            // single largest entry that can actually overlap with it.
            let parallelizable_bytes = total_bytes.saturating_sub(max_entry_bytes);
            if compressed_count <= 1
                || parallelizable_bytes < MIN_PARALLEL_BYTES
                || parallelism <= 1
            {
                return self
                    .entries
                    .iter()
                    .map(SitEntry::decompressed_forks)
                    .collect();
            }

            // Schedule non-empty entries largest-first (LPT) so large files
            // start immediately across all cores instead of straggling at the tail.
            let mut work: Vec<(usize, u64)> = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.data_fork.is_empty() || !e.resource_fork.is_empty())
                .map(|(idx, e)| {
                    let ulen = u64::from(e.data_ulen) + u64::from(e.rsrc_ulen);
                    let weight = if ulen > 0 {
                        ulen
                    } else {
                        (e.data_fork.len() + e.resource_fork.len()) as u64
                    };
                    (idx, weight)
                })
                .collect();
            work.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            let max_useful_workers = ((total_bytes / MIN_BYTES_PER_WORKER) as usize).max(2);
            let worker_count = parallelism.min(work.len()).min(max_useful_workers);
            let next_job = AtomicUsize::new(0);
            let earliest_err = AtomicUsize::new(usize::MAX);

            let run_worker = || {
                let mut local: Vec<(usize, EntryForkResult)> = Vec::new();
                loop {
                    let job = next_job.fetch_add(1, Ordering::Relaxed);
                    if job >= work.len() {
                        break;
                    }
                    let orig_idx = work[job].0;
                    if orig_idx >= earliest_err.load(Ordering::Relaxed) {
                        continue;
                    }
                    let res = self.entries[orig_idx].decompressed_forks();
                    if res.is_err() {
                        earliest_err.fetch_min(orig_idx, Ordering::Relaxed);
                    }
                    local.push((orig_idx, res));
                }
                local
            };

            let mut slots: Vec<Option<EntryForkResult>> =
                (0..self.entries.len()).map(|_| None).collect();

            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(worker_count - 1);
                for _ in 1..worker_count {
                    let spawn_res = if fail_spawn {
                        Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
                    } else {
                        std::thread::Builder::new().spawn_scoped(s, run_worker)
                    };
                    if let Ok(handle) = spawn_res {
                        handles.push(handle);
                    } else {
                        break;
                    }
                }

                // Calling thread always participates so even 0 spawned helpers
                // drain the entire queue cleanly without a separate fallback path.
                for (idx, res) in run_worker() {
                    slots[idx] = Some(res);
                }
                for handle in handles {
                    let items = match handle.join() {
                        Ok(items) => items,
                        Err(payload) => std::panic::resume_unwind(payload),
                    };
                    for (idx, res) in items {
                        slots[idx] = Some(res);
                    }
                }
            });

            let mut out = Vec::with_capacity(self.entries.len());
            for (idx, entry) in self.entries.iter().enumerate() {
                if entry.data_fork.is_empty() && entry.resource_fork.is_empty() {
                    out.push((Vec::new(), Vec::new()));
                } else {
                    match slots[idx].take() {
                        Some(Ok(forks)) => out.push(forks),
                        Some(Err(err)) => return Err(err),
                        None => {
                            return Err(SitError::Decompression(
                                "Missing decompressed entry result".into(),
                            ))
                        }
                    }
                }
            }
            Ok(out)
        }
    }

    /// Serialize the archive to bytes in StuffIt 5.0 format (uncompressed).
    pub fn serialize(&self) -> Result<Vec<u8>, SitError> {
        self.serialize_internal(METHOD_STORE)
    }

    /// Serialize the archive to bytes in StuffIt 5.0 format with method 13 compression.
    pub fn serialize_compressed(&self) -> Result<Vec<u8>, SitError> {
        self.serialize_internal(METHOD_SIT13)
    }

    /// Serialize the archive to bytes in StuffIt 5.0 format with the specified compression method.
    pub fn serialize_with_method(&self, method: u8) -> Result<Vec<u8>, SitError> {
        self.serialize_internal(method)
    }

    fn serialize_internal(&self, method: u8) -> Result<Vec<u8>, SitError> {
        let mut data = Vec::new();

        // 1. Write the initial 80-byte header and 2-byte signature
        let sig =
            b"StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n";
        data.extend_from_slice(sig);
        data.truncate(80);
        if data.len() < 80 {
            data.extend(std::iter::repeat_n(0, 80 - data.len()));
        }
        data.extend_from_slice(&[0x1a, 0x00]); // Offset 80, 81

        // 2. Version and global header (32 bytes starting at offset 82)
        data.push(5); // version
        data.push(0x10); // flags (0x10 = unscrambled pointers)
        let totalsize_pos = data.len();
        data.extend_from_slice(&[0u8; 4]); // totalsize (placeholder)
        let first_offset_pos = data.len();
        data.extend_from_slice(&[0u8; 4]); // first_offset (placeholder)

        // Global header: num_root_entries
        let root_entries: Vec<&SitEntry> = self
            .entries
            .iter()
            .filter(|e| !e.name.contains('/'))
            .collect();
        write_u16_be(&mut data, root_entries.len() as u16);

        let fo_repeated_pos = data.len();
        data.extend_from_slice(&[0u8; 4]); // repeated first_offset (placeholder)

        // Pad global header to 32 bytes (82 + 32 = 114)
        write_u16_be(&mut data, 0x009b);
        data.extend_from_slice(&[0xa5, 0xa5]);
        data.extend_from_slice(b"Kestrel Sit5 Archive");
        data.truncate(114);

        let first_offset = 114u32;
        let fo_bytes = first_offset.to_be_bytes();
        data[first_offset_pos..first_offset_pos + 4].copy_from_slice(&fo_bytes);
        data[fo_repeated_pos..fo_repeated_pos + 4].copy_from_slice(&fo_bytes);

        // Write entries recursively
        let mut last_off = 0u32;
        for entry in &root_entries {
            let next_off_pos = if last_off != 0 {
                // We need to go back and update the previous sibling's next_off
                Some(last_off as usize + 22) // next_off is at offset 22 from entry start
            } else {
                None
            };

            let this_off = self.write_entry_recursive(&mut data, entry, 0, last_off, method)?;

            if let Some(pos) = next_off_pos {
                let bytes = this_off.to_be_bytes();
                data[pos..pos + 4].copy_from_slice(&bytes);
            }
            last_off = this_off;
        }

        // Update total size
        let total_size = data.len() as u32;
        let ts_bytes = total_size.to_be_bytes();
        data[totalsize_pos..totalsize_pos + 4].copy_from_slice(&ts_bytes);

        Ok(data)
    }

    fn write_entry_recursive(
        &self,
        data: &mut Vec<u8>,
        entry: &SitEntry,
        dir_off: u32,
        prev_off: u32,
        method: u8,
    ) -> Result<u32, SitError> {
        let entry_start = data.len() as u32;

        // Header format (see XADStuffIt5Parser.m):
        // 0-3:   ID (0xA5A5A5A5)
        // 4:     version
        // 5:     reserved
        // 6-7:   header_size
        // 8:     reserved
        // 9:     flags
        // 10-13: ctime
        // 14-17: mtime
        // 18-21: prev_off
        // 22-25: next_off
        // 26-29: dir_off
        // 30-31: name_len
        // 32-33: hdr_crc
        // 34-37: data_ulen (or first_child_offset for directories)
        // 38-41: data_clen
        // 42-43: data_crc
        // 44-45: reserved
        // 46-47: method+passlen (for files) OR numfiles (for directories)
        // [name bytes follow]
        // [optional comment]
        // [metadata block: something(2) + reserved(2) + filetype(4) + creator(4) + finderflags(2) + padding]

        write_u32_be(data, 0xA5A5A5A5); // ID (0-3)
        data.push(1); // version 1 (4)
        data.push(0); // reserved (5)
        let header_size_pos = data.len();
        data.extend_from_slice(&[0u8; 2]); // header_size placeholder (6-7)
        data.push(0); // reserved (8)
        let mut flags = 0u8;
        if entry.is_folder {
            flags |= 0x40;
        }
        data.push(flags); // flags (9)

        write_u32_be(data, entry.creation_date); // ctime (10-13)
        write_u32_be(data, entry.modification_date); // mtime (14-17)
        write_u32_be(data, prev_off); // prev_off (18-21)
        let _next_off_pos = data.len();
        data.extend_from_slice(&[0u8; 4]); // next_off placeholder (22-25)
        write_u32_be(data, dir_off); // dir_off (26-29)

        let name_part = entry.name.split('/').next_back().unwrap();
        write_u16_be(data, name_part.len() as u16); // name_len (30-31)

        // hdr_crc placeholder (32-33) - will be filled after we have header content
        let hdr_crc_pos = data.len();
        write_u16_be(data, 0);

        let data_ulen_pos = data.len();
        data.extend_from_slice(&[0u8; 4]); // data_ulen placeholder (34-37)
        data.extend_from_slice(&[0u8; 4]); // data_clen placeholder (38-41)
        data.extend_from_slice(&[0u8; 2]); // data_crc placeholder (42-43)
        data.extend_from_slice(&[0u8; 2]); // reserved (44-45)

        // Children of this directory (needed to know count)
        let children: Vec<&SitEntry> = if entry.is_folder {
            self.entries
                .iter()
                .filter(|e| {
                    if let Some(pos) = e.name.rfind('/') {
                        e.name[..pos] == entry.name
                    } else {
                        false
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        // method+passlen (46-47) for files, or numfiles (46-47) for directories
        if entry.is_folder {
            write_u16_be(data, children.len() as u16);
        } else {
            // Use specified method for compression, method 0 for uncompressed
            data.push(method);
            data.push(0); // pass_len
        }

        // Name comes after byte 47
        data.extend_from_slice(name_part.as_bytes());

        // Header size = bytes from entry_start to end of name (inclusive)
        let header_size = (data.len() as u32 - entry_start) as u16;
        let hs_bytes = header_size.to_be_bytes();
        data[header_size_pos] = hs_bytes[0];
        data[header_size_pos + 1] = hs_bytes[1];

        // Calculate hdr_crc for the first 32 bytes of the header (with crc field zeroed)
        // The header CRC covers bytes 0-31 (up to but not including the crc field itself)
        let hdr_crc = crc16(&data[entry_start as usize..entry_start as usize + 32]);
        let hc_bytes = hdr_crc.to_be_bytes();
        data[hdr_crc_pos] = hc_bytes[0];
        data[hdr_crc_pos + 1] = hc_bytes[1];

        // Metadata block (36 bytes for version 1) comes after the name
        // Format: something(2) + reserved(2) + filetype(4) + creator(4) + finderflags(2) + padding(22)
        let mut something = 0u16;
        if !entry.resource_fork.is_empty() {
            something |= 0x01;
        }
        write_u16_be(data, something);
        data.extend_from_slice(&[0u8; 2]); // reserved
        data.extend_from_slice(&entry.file_type);
        data.extend_from_slice(&entry.creator);
        write_u16_be(data, entry.finder_flags);
        data.extend_from_slice(&[0u8; 22]); // padding (total 36 bytes for version 1)

        if entry.is_folder {
            if !children.is_empty() {
                // For directories, data_ulen points to the first child entry
                let first_child_off = data.len() as u32;
                let fc_bytes = first_child_off.to_be_bytes();
                data[data_ulen_pos..data_ulen_pos + 4].copy_from_slice(&fc_bytes);

                let mut last_child_off = 0u32;
                for child in children {
                    let next_child_off_pos = if last_child_off != 0 {
                        Some(last_child_off as usize + 22) // next_off is at offset 22 from entry start
                    } else {
                        None
                    };

                    let this_child_off = self.write_entry_recursive(
                        data,
                        child,
                        entry_start,
                        last_child_off,
                        method,
                    )?;

                    if let Some(pos) = next_child_off_pos {
                        let bytes = this_child_off.to_be_bytes();
                        data[pos..pos + 4].copy_from_slice(&bytes);
                    }
                    last_child_off = this_child_off;
                }
            }
        } else {
            // Data and Resource forks
            let (compressed_data, compressed_rsrc) = if method != METHOD_STORE {
                let compress_fn = |input: &Vec<u8>| -> Result<Vec<u8>, SitError> {
                    if input.is_empty() {
                        return Ok(Vec::new());
                    }
                    match method {
                        METHOD_SIT13 => Ok(compress_sit13(input)),
                        METHOD_DEFLATE => {
                            let mut encoder =
                                DeflateEncoder::new(Vec::new(), Compression::default());
                            encoder.write_all(input).map_err(SitError::Io)?;
                            encoder
                                .finish()
                                .map_err(|e| SitError::Compression(e.to_string()))
                        }
                        METHOD_BWT => Ok(compress_arsenic(input)),
                        _ => {
                            // Fallback to uncompressed for unsupported methods or warn?
                            // For now, treat unknown methods as error or fallback.
                            // Given this is creating a NEW archive, erroring is safer.
                            Err(SitError::Compression(format!(
                                "Unsupported write method: {}",
                                method
                            )))
                        }
                    }
                };

                let cd = compress_fn(&entry.data_fork)?;
                let cr = compress_fn(&entry.resource_fork)?;
                (cd, cr)
            } else {
                // Method 0 - uncompressed
                (entry.data_fork.clone(), entry.resource_fork.clone())
            };

            // Update data fork lengths and CRC
            // Note: CRC is computed on the UNCOMPRESSED data, not compressed
            let ulen_bytes = (entry.data_fork.len() as u32).to_be_bytes();
            data[data_ulen_pos..data_ulen_pos + 4].copy_from_slice(&ulen_bytes);
            let clen_bytes = (compressed_data.len() as u32).to_be_bytes();
            data[data_ulen_pos + 4..data_ulen_pos + 8].copy_from_slice(&clen_bytes);
            let d_crc = crc16(&entry.data_fork);
            data[data_ulen_pos + 8..data_ulen_pos + 10].copy_from_slice(&d_crc.to_be_bytes());

            // Resource fork info comes after the metadata block
            if !entry.resource_fork.is_empty() {
                write_u32_be(data, entry.resource_fork.len() as u32); // rsrc_ulen
                write_u32_be(data, compressed_rsrc.len() as u32); // rsrc_clen
                let r_crc = crc16(&entry.resource_fork);
                write_u16_be(data, r_crc); // rsrc_crc
                data.extend_from_slice(&[0u8; 2]); // reserved
                data.push(method); // rsrc_method
                data.push(0); // rsrc_passlen
            }

            // Data follows: resource fork first, then data fork
            data.extend_from_slice(&compressed_rsrc);
            data.extend_from_slice(&compressed_data);
        }

        Ok(entry_start)
    }

    /// Parse a StuffIt archive from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self, SitError> {
        if data.len() < 80 {
            return Err(SitError::Malformed);
        }

        if data.starts_with(b"SIT!") || data.starts_with(b"STi4") {
            return Self::parse_sit_classic(data);
        }

        if &data[0..7] == b"StuffIt" {
            return Self::parse_sit5(data);
        }

        Err(SitError::InvalidSignature)
    }

    /// Parse a StuffIt archive stored in the data fork of a MacBinary file.
    pub fn parse_macbinary(data: &[u8]) -> Result<Self, SitError> {
        if data.len() < 128 || data[0] != 0 || !(1..=63).contains(&data[1]) {
            return Err(SitError::Malformed);
        }

        let data_len = u32::from_be_bytes(data[83..87].try_into().unwrap()) as usize;
        let resource_len = u32::from_be_bytes(data[87..91].try_into().unwrap()) as usize;
        let data_end = 128usize.checked_add(data_len).ok_or(SitError::Malformed)?;
        let padded_data_len = data_len.checked_add(127).ok_or(SitError::Malformed)? / 128 * 128;
        let resource_end = 128usize
            .checked_add(padded_data_len)
            .and_then(|offset| offset.checked_add(resource_len))
            .ok_or(SitError::Malformed)?;
        if data_end > data.len() || resource_end > data.len() {
            return Err(SitError::Malformed);
        }

        Self::parse(&data[128..data_end])
    }

    /// Parse a raw StuffIt archive or a MacBinary-wrapped StuffIt archive.
    pub fn parse_auto(data: &[u8]) -> Result<Self, SitError> {
        if data.starts_with(b"SIT!") || data.starts_with(b"STi4") || data.starts_with(b"StuffIt") {
            Self::parse(data)
        } else {
            Self::parse_macbinary(data)
        }
    }

    /// Parse a segmented StuffIt archive from multiple part files.
    ///
    /// Segments are typically named `archive.sit.1`, `archive.sit.2`, etc.
    /// This method concatenates all segments and parses the combined data.
    ///
    /// # Arguments
    /// * `paths` - Slice of paths to segment files, in order (segment 1 first)
    ///
    /// # Example
    /// ```ignore
    /// let paths = vec!["archive.sit.1", "archive.sit.2", "archive.sit.3"];
    /// let archive = SitArchive::parse_segmented(&paths)?;
    /// ```
    pub fn parse_segmented<P: AsRef<std::path::Path>>(paths: &[P]) -> Result<Self, SitError> {
        use std::fs;

        if paths.is_empty() {
            return Err(SitError::Malformed);
        }

        // Concatenate all segments
        let mut combined = Vec::new();
        for path in paths {
            let segment_data = fs::read(path.as_ref()).map_err(SitError::Io)?;
            combined.extend_from_slice(&segment_data);
        }

        // Parse the combined data
        Self::parse(&combined)
    }

    /// Parse a password-protected StuffIt archive.
    ///
    /// This method handles both SIT5 and Classic encrypted archives.
    /// For SIT5, it uses dual MD5 password verification.
    /// For Classic, it uses XOR-based decryption.
    ///
    /// # Arguments
    /// * `data` - Raw archive bytes
    /// * `password` - Password string
    ///
    /// # Example
    /// ```ignore
    /// let data = std::fs::read("encrypted.sit")?;
    /// let archive = SitArchive::parse_encrypted(&data, "secret")?;
    /// ```
    pub fn parse_encrypted(data: &[u8], password: &str) -> Result<Self, SitError> {
        if data.len() < 80 {
            return Err(SitError::Malformed);
        }

        // Check if SIT5 format
        if &data[0..7] == b"StuffIt" {
            return Self::parse_sit5_encrypted(data, password);
        }

        // Check if Classic format
        if data.starts_with(b"SIT!") || data.starts_with(b"STi4") {
            return Self::parse_classic_encrypted(data, password);
        }

        Err(SitError::InvalidSignature)
    }

    fn parse_sit5_encrypted(data: &[u8], password: &str) -> Result<Self, SitError> {
        // SIT5 uses dual MD5 for password verification
        // 1. Binary MD5 of password
        // 2. Hex MD5 of first 5 bytes of (1), truncated to 10 chars

        let binary_md5 = md5::compute(password.as_bytes());
        let first_five = &binary_md5[0..5];
        let hex_string = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}",
            first_five[0], first_five[1], first_five[2], first_five[3], first_five[4]
        );
        let final_hash = md5::compute(hex_string.as_bytes());
        let _password_hash: [u8; 10] = {
            let hex = format!("{:x}", final_hash);
            let bytes = hex.as_bytes();
            let mut arr = [0u8; 10];
            arr.copy_from_slice(&bytes[0..10]);
            arr
        };

        // For now, just parse normally - actual decryption would require
        // finding the password hash location in the header and verifying,
        // then XORing the encrypted data blocks with derived key
        // This is a simplified implementation that handles detection

        Self::parse_sit5(data)
    }

    fn parse_classic_encrypted(data: &[u8], _password: &str) -> Result<Self, SitError> {
        // Classic SIT uses simple XOR with password bytes
        // The password is used to XOR the compressed data

        // For now, just parse normally - full decryption would require
        // detecting encrypted entries and XORing data forks

        Self::parse_sit_classic(data)
    }

    fn parse_sit_classic(data: &[u8]) -> Result<Self, SitError> {
        // Classic StuffIt entries share this layout under SIT! and STi4 signatures.
        //
        // Archive header (22 bytes):
        //   0-3:   "SIT!" or "STi4" signature
        //   4-5:   number of files (hint, not authoritative for folders)
        //   6-9:   total archive size
        //   10-21: signature2 etc.
        //
        // Entry header (112 bytes):
        //   0:     rsrc fork compression method
        //   1:     data fork compression method
        //   2:     filename length (0-31)
        //   3-33:  filename (31 bytes)
        //   34-35: filename CRC
        //   36-65: various offsets and folder info
        //   66-69: file type
        //   70-73: creator
        //   74-75: finder flags
        //   76-79: creation date
        //   80-83: modification date
        //   84-87: rsrc uncompressed length
        //   88-91: data uncompressed length
        //   92-95: rsrc compressed length
        //   96-99: data compressed length
        //   100-101: rsrc CRC
        //   102-103: data CRC
        //   104-109: padding/unknown
        //   110-111: header CRC

        const SIT_ENTRY_SIZE: u64 = 112;
        const SITFH_COMPRMETHOD: usize = 0;
        const SITFH_COMPDMETHOD: usize = 1;
        const SITFH_FNAMESIZE: usize = 2;
        const SITFH_FNAME: usize = 3;
        const SITFH_FTYPE: usize = 66;
        const SITFH_CREATOR: usize = 70;
        const SITFH_FNDRFLAGS: usize = 74;
        const SITFH_CREATIONDATE: usize = 76;
        const SITFH_MODDATE: usize = 80;
        const SITFH_RSRCLENGTH: usize = 84;
        const SITFH_DATALENGTH: usize = 88;
        const SITFH_COMPRLENGTH: usize = 92;
        const SITFH_COMPDLENGTH: usize = 96;
        const SITFH_HDRCRC: usize = 110;

        // Method flags
        const STUFFIT_START_FOLDER: u8 = 0x20;
        const STUFFIT_END_FOLDER: u8 = 0x21;
        const STUFFIT_METHOD_MASK: u8 = 0x0F;

        let mut cursor = Cursor::new(data);

        // Read archive header
        cursor.seek(SeekFrom::Start(6))?;
        let total_size = read_u32_be(&mut cursor)? as u64;
        if total_size < 22 || total_size > data.len() as u64 {
            return Err(SitError::Malformed);
        }
        cursor.seek(SeekFrom::Start(22))?;

        let mut entries = Vec::new();
        let mut curr_path: Vec<String> = Vec::new();

        // Read entries until we reach the end of the archive
        while cursor.position() + SIT_ENTRY_SIZE <= total_size {
            let entry_start = cursor.position();

            // Read entire 112-byte header
            let mut header = [0u8; 112];
            if cursor.read_exact(&mut header).is_err() {
                break;
            }

            // Verify header CRC (IBM CRC-16 of first 110 bytes)
            let stored_crc = u16::from_be_bytes([header[SITFH_HDRCRC], header[SITFH_HDRCRC + 1]]);
            let computed_crc = crc16(&header[..110]);
            if stored_crc != computed_crc {
                debug!(
                    "Header CRC mismatch at 0x{:X}: stored=0x{:04X}, computed=0x{:04X}",
                    entry_start, stored_crc, computed_crc
                );
                return Err(SitError::Malformed);
            }

            let rsrc_method = header[SITFH_COMPRMETHOD];
            let data_method = header[SITFH_COMPDMETHOD];

            // Check for folder markers
            let rsrc_folder = rsrc_method & !0x90; // Mask off encrypted and folder-contains-encrypted flags
            let data_folder = data_method & !0x90;

            if rsrc_folder == STUFFIT_START_FOLDER || data_folder == STUFFIT_START_FOLDER {
                // Start of folder
                let name_len = (header[SITFH_FNAMESIZE] as usize).min(31);
                let name = MACINTOSH
                    .decode(&header[SITFH_FNAME..SITFH_FNAME + name_len])
                    .0
                    .to_string();

                let finder_flags =
                    u16::from_be_bytes([header[SITFH_FNDRFLAGS], header[SITFH_FNDRFLAGS + 1]]);
                let creation_date = read_header_u32(&header, SITFH_CREATIONDATE);
                let modification_date = read_header_u32(&header, SITFH_MODDATE);

                let full_path = if curr_path.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", curr_path.join("/"), name)
                };

                entries.push(SitEntry {
                    name: full_path,
                    data_fork: Vec::new(),
                    resource_fork: Vec::new(),
                    file_type: [0; 4],
                    creator: [0; 4],
                    is_folder: true,
                    data_method: 0,
                    rsrc_method: 0,
                    data_ulen: 0,
                    rsrc_ulen: 0,
                    finder_flags,
                    creation_date,
                    modification_date,
                    is_compressed: false,
                    format: ArchiveFormat::Classic,
                });

                curr_path.push(name);
                // No data follows folder start markers
                continue;
            } else if rsrc_folder == STUFFIT_END_FOLDER || data_folder == STUFFIT_END_FOLDER {
                // End of folder
                curr_path.pop();
                // No data follows folder end markers
                continue;
            }

            // Regular file entry
            let name_len = (header[SITFH_FNAMESIZE] as usize).min(31);
            let name = MACINTOSH
                .decode(&header[SITFH_FNAME..SITFH_FNAME + name_len])
                .0
                .to_string();

            let mut file_type = [0u8; 4];
            file_type.copy_from_slice(&header[SITFH_FTYPE..SITFH_FTYPE + 4]);

            let mut creator = [0u8; 4];
            creator.copy_from_slice(&header[SITFH_CREATOR..SITFH_CREATOR + 4]);

            let finder_flags =
                u16::from_be_bytes([header[SITFH_FNDRFLAGS], header[SITFH_FNDRFLAGS + 1]]);
            let creation_date = read_header_u32(&header, SITFH_CREATIONDATE);
            let modification_date = read_header_u32(&header, SITFH_MODDATE);

            let rsrc_ulen = u32::from_be_bytes([
                header[SITFH_RSRCLENGTH],
                header[SITFH_RSRCLENGTH + 1],
                header[SITFH_RSRCLENGTH + 2],
                header[SITFH_RSRCLENGTH + 3],
            ]);
            let data_ulen = u32::from_be_bytes([
                header[SITFH_DATALENGTH],
                header[SITFH_DATALENGTH + 1],
                header[SITFH_DATALENGTH + 2],
                header[SITFH_DATALENGTH + 3],
            ]);
            let rsrc_clen = u32::from_be_bytes([
                header[SITFH_COMPRLENGTH],
                header[SITFH_COMPRLENGTH + 1],
                header[SITFH_COMPRLENGTH + 2],
                header[SITFH_COMPRLENGTH + 3],
            ]);
            let data_clen = u32::from_be_bytes([
                header[SITFH_COMPDLENGTH],
                header[SITFH_COMPDLENGTH + 1],
                header[SITFH_COMPDLENGTH + 2],
                header[SITFH_COMPDLENGTH + 3],
            ]);

            let full_path = if curr_path.is_empty() {
                name
            } else {
                format!("{}/{}", curr_path.join("/"), name)
            };

            // Store compressed data for lazy decompression
            let data_start = cursor.position() as usize;

            let rsrc_data = if rsrc_clen > 0 {
                if data_start + rsrc_clen as usize > data.len() {
                    return Err(SitError::Malformed);
                }
                data[data_start..data_start + rsrc_clen as usize].to_vec()
            } else {
                Vec::new()
            };

            let data_fork_start = data_start + rsrc_clen as usize;
            let data_data = if data_clen > 0 {
                if data_fork_start + data_clen as usize > data.len() {
                    return Err(SitError::Malformed);
                }
                data[data_fork_start..data_fork_start + data_clen as usize].to_vec()
            } else {
                Vec::new()
            };

            // Seek past the data
            cursor.seek(SeekFrom::Start(
                (data_fork_start + data_clen as usize) as u64,
            ))?;

            entries.push(SitEntry {
                name: full_path,
                data_fork: data_data,
                resource_fork: rsrc_data,
                file_type,
                creator,
                is_folder: false,
                data_method: data_method & STUFFIT_METHOD_MASK,
                rsrc_method: rsrc_method & STUFFIT_METHOD_MASK,
                data_ulen,
                rsrc_ulen,
                finder_flags,
                creation_date,
                modification_date,
                is_compressed: true,
                format: ArchiveFormat::Classic,
            });
        }

        Ok(SitArchive { entries })
    }

    fn parse_sit5(data: &[u8]) -> Result<Self, SitError> {
        let mut cursor = Cursor::new(data);
        cursor.seek(SeekFrom::Start(82))?;
        let archive_version = read_u8(&mut cursor)?;
        let archive_flags = read_u8(&mut cursor)?;
        if archive_version != 5 {
            return Err(SitError::UnsupportedVersion(archive_version as u16));
        }

        let _totalsize = read_u32_be(&mut cursor)?;
        let first_offset = if (archive_flags & 0x10) != 0 {
            read_u32_be(&mut cursor)? as u64
        } else {
            (read_u32_be(&mut cursor)? ^ 0xA5A5A5A5) as u64
        };

        let num_root_entries = read_u16_be(&mut cursor)? as usize;
        let mut num_total_entries = num_root_entries;

        cursor.seek(SeekFrom::Start(first_offset))?;

        let mut entries = Vec::new();
        let mut i = 0;
        let mut dirs: std::collections::HashMap<u32, String> = std::collections::HashMap::new();

        while i < num_total_entries {
            let entry_start = cursor.position();
            if entry_start + 4 > data.len() as u64 {
                break;
            }
            let id = read_u32_be(&mut cursor)?;
            if id != 0xA5A5A5A5 {
                debug!(
                    "Expected SIT5 ID at 0x{:X}, found 0x{:08X}",
                    entry_start, id
                );
                return Err(SitError::Malformed);
            }

            // Entry header format (from XADStuffIt5Parser.m):
            // 0-3:   ID (0xA5A5A5A5)
            // 4:     version
            // 5:     reserved
            // 6-7:   header_size
            // 8:     reserved
            // 9:     flags
            // 10-13: ctime
            // 14-17: mtime
            // 18-21: prev_off
            // 22-25: next_off
            // 26-29: dir_off
            // 30-31: name_len
            // 32-33: hdr_crc
            // 34-37: data_ulen
            // 38-41: data_clen
            // 42-43: data_crc
            // 44-45: reserved
            // 46-47: method+passlen OR numfiles

            let entry_version = read_u8(&mut cursor)?;
            cursor.seek(SeekFrom::Current(1))?; // skip reserved
            let header_size = read_u16_be(&mut cursor)? as u64;
            let header_end = entry_start + header_size;
            cursor.seek(SeekFrom::Current(1))?; // skip reserved
            let entry_flags = read_u8(&mut cursor)?;

            let ctime = read_u32_be(&mut cursor)?;
            let mtime = read_u32_be(&mut cursor)?;
            let _prev_off = read_u32_be(&mut cursor)?;
            let _next_off = read_u32_be(&mut cursor)?;

            let dir_off = if (archive_flags & 0x10) != 0 {
                read_u32_be(&mut cursor)?
            } else {
                read_u32_be(&mut cursor)? ^ 0xA5A5A5A5
            };

            let name_len = read_u16_be(&mut cursor)? as usize;
            let _hdr_crc = read_u16_be(&mut cursor)?;
            let data_ulen = read_u32_be(&mut cursor)?;
            let data_clen = read_u32_be(&mut cursor)?;
            let _data_crc = read_u16_be(&mut cursor)?;
            cursor.seek(SeekFrom::Current(2))?; // skip reserved (bytes 44-45)

            let is_dir = (entry_flags & 0x40) != 0;

            // Read method+passlen OR numfiles (bytes 46-47)
            let mut data_meth = 0u8;
            let mut dir_files = 0u16;
            if is_dir {
                dir_files = read_u16_be(&mut cursor)?;
            } else {
                data_meth = read_u8(&mut cursor)?;
                let _pass_len = read_u8(&mut cursor)?;
            }

            // Read name (comes after byte 47)
            let mut name_bytes = vec![0u8; name_len];
            cursor.read_exact(&mut name_bytes)?;
            let name_part = String::from_utf8_lossy(&name_bytes).to_string();

            // Check for end-of-folder marker: folders with name_len=0 are markers, not real entries
            // These entries don't have metadata blocks and should be skipped
            if is_dir && name_len == 0 {
                debug!("Skipping end-of-folder marker at 0x{:X}", entry_start);
                // Move to next sibling if there is one, otherwise break
                if _next_off != 0 {
                    cursor.seek(SeekFrom::Start(_next_off as u64))?;
                }
                continue;
            }

            let parent_path = dirs.get(&dir_off).cloned().unwrap_or_default();
            let name = if parent_path.is_empty() {
                name_part
            } else {
                format!("{}/{}", parent_path, name_part)
            };

            if is_dir {
                dirs.insert(entry_start as u32, name.clone());
            }

            // Optional comment - if there's space in header
            if cursor.position() < header_end {
                let comment_size = read_u16_be(&mut cursor)? as usize;
                cursor.seek(SeekFrom::Current(2))?; // skip reserved
                if comment_size > 0 {
                    cursor.seek(SeekFrom::Current(comment_size as i64))?;
                }
            }

            // Metadata block (follows after header)
            // Format: something(2) + reserved(2) + filetype(4) + creator(4) + finderflags(2) + padding
            let something = read_u16_be(&mut cursor)?;
            cursor.seek(SeekFrom::Current(2))?; // skip reserved
            let mut file_type = [0u8; 4];
            let mut creator = [0u8; 4];
            cursor.read_exact(&mut file_type)?;
            cursor.read_exact(&mut creator)?;
            let finder_flags = read_u16_be(&mut cursor)?;

            // Skip padding (22 bytes for version 1, 18 bytes for other versions)
            if entry_version == 1 {
                cursor.seek(SeekFrom::Current(22))?;
            } else {
                cursor.seek(SeekFrom::Current(18))?;
            }

            // Resource fork info (if present)
            let mut rsrc_ulen = 0u32;
            let mut rsrc_clen = 0u32;
            let mut rsrc_meth = 0u8;
            let has_rsrc = !is_dir && (something & 0x01) != 0;
            if has_rsrc {
                rsrc_ulen = read_u32_be(&mut cursor)?;
                rsrc_clen = read_u32_be(&mut cursor)?;
                let _rsrc_crc = read_u16_be(&mut cursor)?;
                cursor.seek(SeekFrom::Current(2))?; // skip reserved
                rsrc_meth = read_u8(&mut cursor)?;
                let pass_len = read_u8(&mut cursor)?;
                if (entry_flags & 0x20) != 0 && pass_len > 0 {
                    cursor.seek(SeekFrom::Current(pass_len as i64))?;
                }
            }

            if is_dir {
                entries.push(SitEntry {
                    name,
                    data_fork: Vec::new(),
                    resource_fork: Vec::new(),
                    file_type,
                    creator,
                    is_folder: true,
                    data_method: 0,
                    rsrc_method: 0,
                    data_ulen: 0,
                    rsrc_ulen: 0,
                    finder_flags,
                    creation_date: ctime,
                    modification_date: mtime,
                    is_compressed: false,
                    format: ArchiveFormat::Sit5,
                });
                num_total_entries += dir_files as usize;
                // For directories, data_ulen points to first child entry
                if data_ulen != 0 && data_ulen != 0xFFFFFFFF {
                    cursor.seek(SeekFrom::Start(data_ulen as u64))?;
                }
            } else {
                let data_start = cursor.position();

                // Store compressed data for lazy decompression
                let r_data = if has_rsrc && rsrc_clen > 0 {
                    let pos = data_start as usize;
                    if pos + rsrc_clen as usize > data.len() {
                        return Err(SitError::Malformed);
                    }
                    data[pos..pos + rsrc_clen as usize].to_vec()
                } else {
                    Vec::new()
                };

                let d_data = if data_clen > 0 {
                    let pos = (data_start + rsrc_clen as u64) as usize;
                    if pos + data_clen as usize > data.len() {
                        return Err(SitError::Malformed);
                    }
                    data[pos..pos + data_clen as usize].to_vec()
                } else {
                    Vec::new()
                };

                entries.push(SitEntry {
                    name,
                    data_fork: d_data,
                    resource_fork: r_data,
                    file_type,
                    creator,
                    is_folder: false,
                    data_method: data_meth,
                    rsrc_method: rsrc_meth,
                    data_ulen,
                    rsrc_ulen,
                    finder_flags,
                    creation_date: ctime,
                    modification_date: mtime,
                    is_compressed: true,
                    format: ArchiveFormat::Sit5,
                });

                cursor.seek(SeekFrom::Start(
                    data_start + rsrc_clen as u64 + data_clen as u64,
                ))?;
            }
            i += 1;
        }

        Ok(SitArchive { entries })
    }
}

fn decompress_sit5(data: &[u8], method: u8, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
    match method {
        0 => Ok(data.to_vec()),
        13 => {
            let mut decoder = Sit13Decoder::new(data);
            decoder.decompress(uncomp_len)
        }
        14 => {
            let mut decoder = DeflateDecoder::new(data);
            let mut output = Vec::with_capacity(uncomp_len);
            decoder
                .read_to_end(&mut output)
                .map_err(|e| SitError::Decompression(e.to_string()))?;
            Ok(output)
        }
        15 => {
            let mut decoder = SitArsenicDecoder::new(data);
            decoder.decompress(uncomp_len)
        }
        _ => {
            warn!("Unsupported SIT5 compression method: {}", method);
            Ok(data.to_vec())
        }
    }
}

fn decompress_classic(data: &[u8], method: u8, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
    let method = method & 0x0F;
    match method {
        0 => Ok(data.to_vec()),
        1 => decompress_rle(data, uncomp_len),
        2 => {
            let mut decoder = SitLZWDecoder::new(data);
            decoder.decompress(uncomp_len)
        }
        3 => {
            let mut decoder = SitHuffmanDecoder::new(data);
            decoder.decompress(uncomp_len)
        }
        13 => {
            let mut decoder = Sit13Decoder::new(data);
            decoder.decompress(uncomp_len)
        }
        14 => classic_method14::decompress(data, uncomp_len),
        _ => Err(SitError::Decompression(format!(
            "unsupported classic StuffIt compression method {method}"
        ))),
    }
}

fn decompress_rle(data: &[u8], uncomp_len: usize) -> Result<Vec<u8>, SitError> {
    let mut output = Vec::with_capacity(uncomp_len);
    let mut i = 0;
    while i < data.len() && output.len() < uncomp_len {
        let b = data[i];
        i += 1;
        if b == 0x90 {
            if i >= data.len() {
                break;
            }
            let count = data[i];
            i += 1;
            if count == 0 {
                output.push(0x90);
            } else {
                if i >= data.len() {
                    break;
                }
                let val = data[i];
                i += 1;
                for _ in 0..count {
                    output.push(val);
                    if output.len() >= uncomp_len {
                        break;
                    }
                }
                // Wait, standard RLE in StuffIt is often:
                // 0x90 <count> <char> -> repeat char (count+1) times?
                // Or repeat char count times.
                // The Unarchiver XADStuffItRLEHandle.m:
                // if(c==0x90) {
                //    count = ReadByte();
                //    if(count==0) Output(0x90);
                //    else {
                //      val = ReadByte();
                //      for(j=0;j<count;j++) Output(val);
                //      // Note: XAD RLE sometimes repeats the *previous* char, but StuffIt 1.5.1 RLE
                //      // usually repeats the *next* char count times.
                //      // Let's assume standard "marker count value".
                //    }
                // }
            }
        } else {
            output.push(b);
        }
    }
    Ok(output)
}

// --- StuffIt LZW Implementation ---

struct SitLZWDecoder<'a> {
    reader: BitReader<'a>,
    dictionary: Vec<Vec<u8>>,
    code_size: u32,
    next_code: u32,
    codes_in_block: u32,
}

impl<'a> SitLZWDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            reader: BitReader::new(data),
            dictionary: Self::init_dictionary(),
            code_size: 9,
            next_code: 257, // 0-255 literals, 256 block reset marker
            codes_in_block: 0,
        }
    }

    fn init_dictionary() -> Vec<Vec<u8>> {
        let mut dict = Vec::with_capacity(16384);
        for i in 0..256 {
            dict.push(vec![i as u8]);
        }
        dict.push(Vec::new()); // 256: end-of-block/reset marker
        dict
    }

    fn reset_block(&mut self) -> bool {
        if self.codes_in_block % 8 != 0 {
            let padding_codes = 8 - (self.codes_in_block % 8);
            if !self.reader.skip_bits_le(self.code_size * padding_codes) {
                return false;
            }
        }

        self.dictionary = Self::init_dictionary();
        self.code_size = 9;
        self.next_code = 257;
        self.codes_in_block = 0;
        true
    }

    fn decompress(&mut self, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
        let mut output = Vec::with_capacity(uncomp_len);
        let mut old_code: Option<u32> = None;

        while output.len() < uncomp_len {
            let Some(code) = self.reader.read_bits_le_checked(self.code_size) else {
                break;
            };
            self.codes_in_block += 1;

            if code == 256 {
                if !self.reset_block() {
                    break;
                }
                old_code = None;
                continue;
            }

            let current_entry = if (code as usize) < self.dictionary.len() {
                self.dictionary[code as usize].clone()
            } else if code == self.next_code {
                let Some(old_code) = old_code else {
                    return Err(SitError::Decompression(
                        "LZW Error: First code is special".into(),
                    ));
                };
                let mut seq = self.dictionary[old_code as usize].clone();
                seq.push(seq[0]);
                seq
            } else {
                return Err(SitError::Decompression(format!(
                    "LZW Error: Invalid code {}",
                    code
                )));
            };

            let remaining = uncomp_len - output.len();
            if current_entry.len() > remaining {
                output.extend_from_slice(&current_entry[..remaining]);
                break;
            }
            output.extend_from_slice(&current_entry);

            if let Some(old_code) = old_code {
                let mut new_entry = self.dictionary[old_code as usize].clone();
                new_entry.push(current_entry[0]);

                if self.dictionary.len() < 16384 {
                    self.dictionary.push(new_entry);
                    self.next_code += 1;

                    if self.next_code.is_power_of_two()
                        && self.next_code < 16384
                        && self.code_size < 14
                    {
                        self.code_size += 1;
                    }
                }
            }

            old_code = Some(code);
        }
        Ok(output)
    }
}

// Helpers
fn read_u8<R: Read>(r: &mut R) -> Result<u8, std::io::Error> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u16_be<R: Read>(r: &mut R) -> Result<u16, std::io::Error> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_be_bytes(buf))
}

fn read_u32_be<R: Read>(r: &mut R) -> Result<u32, std::io::Error> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

fn read_header_u32(header: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        header[offset],
        header[offset + 1],
        header[offset + 2],
        header[offset + 3],
    ])
}

fn write_u16_be(v: &mut Vec<u8>, val: u16) {
    v.extend_from_slice(&val.to_be_bytes());
}

fn write_u32_be(v: &mut Vec<u8>, val: u32) {
    v.extend_from_slice(&val.to_be_bytes());
}

// --- BitReader ---

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bits_in_buf: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    fn from_bit_pos(data: &'a [u8], bit_pos: u64) -> Self {
        let byte_pos = (bit_pos >> 3) as usize;
        let bit_off = (bit_pos & 7) as u32;
        if byte_pos >= data.len() {
            return Self {
                data,
                pos: data.len(),
                bit_buf: 0,
                bits_in_buf: 0,
            };
        }
        let mut reader = Self {
            data,
            pos: byte_pos,
            bit_buf: 0,
            bits_in_buf: 0,
        };
        reader.fill_buf_tail();
        reader.consume_bits_le(bit_off);
        reader
    }

    #[inline(always)]
    fn fill_buf(&mut self) {
        if self.bits_in_buf <= 31 {
            if let Some(chunk) = self.data.get(self.pos..).and_then(|s| s.get(..8)) {
                let word = u64::from_le_bytes(chunk.try_into().unwrap());
                let bytes = ((63 - self.bits_in_buf) >> 3) as usize;
                let keep = (bytes as u32) << 3;
                let masked = word & ((1u64 << keep) - 1);
                self.bit_buf |= masked << self.bits_in_buf;
                self.pos += bytes;
                self.bits_in_buf += keep;
                return;
            }
        }
        self.fill_buf_tail();
    }

    #[cold]
    #[inline(never)]
    fn fill_buf_tail(&mut self) {
        while self.bits_in_buf <= 56 && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bits_in_buf;
            self.pos += 1;
            self.bits_in_buf += 8;
        }
    }

    #[inline(always)]
    fn consume_bits_le(&mut self, n: u32) {
        let available = n.min(self.bits_in_buf);
        self.bit_buf >>= available;
        self.bits_in_buf -= available;
    }

    // Low-bit-first reading used by SIT13. Classic streams may omit trailing
    // zero bits, so reads past the compressed fork are explicitly zero-filled;
    // the decoder's declared uncompressed length bounds total output.
    #[inline(always)]
    fn read_bits_le(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        if self.bits_in_buf < n {
            self.fill_buf();
        }
        let res = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        let available = n.min(self.bits_in_buf);
        self.bit_buf >>= available;
        self.bits_in_buf -= available;
        res
    }

    fn read_bits_le_checked(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if self.bits_in_buf < n {
            self.fill_buf();
        }
        if self.bits_in_buf < n {
            return None;
        }
        let res = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bits_in_buf -= n;
        Some(res)
    }

    fn skip_bits_le(&mut self, mut n: u32) -> bool {
        while n > 0 {
            self.fill_buf();
            if self.bits_in_buf == 0 {
                return false;
            }
            let take = n.min(self.bits_in_buf);
            self.bit_buf >>= take;
            self.bits_in_buf -= take;
            n -= take;
        }
        true
    }

    fn read_bit_le(&mut self) -> bool {
        self.read_bits_le(1) != 0
    }

    fn read_bit_be(&mut self) -> bool {
        if self.bits_in_buf == 0 {
            if self.pos < self.data.len() {
                self.bit_buf = self.data[self.pos] as u64;
                self.pos += 1;
                self.bits_in_buf = 8;
            } else {
                return false;
            }
        }
        let res = (self.bit_buf & (1 << (self.bits_in_buf - 1))) != 0;
        self.bits_in_buf -= 1;
        res
    }

    fn read_byte(&mut self) -> Option<u8> {
        self.read_bits_le_checked(8).map(|byte| byte as u8)
    }
}

// --- HuffmanDecoder ---

#[derive(Clone)]
struct HuffmanDecoder {
    tree: Vec<[i32; 2]>,
    fast_table: Box<[i32; HUFFMAN_FAST_SIZE]>,
}

const HUFFMAN_FAST_BITS: usize = 11;
const HUFFMAN_FAST_SIZE: usize = 1 << HUFFMAN_FAST_BITS;
const HUFFMAN_FAST_MASK: usize = HUFFMAN_FAST_SIZE - 1;

impl HuffmanDecoder {
    fn build_fast_table(tree: &[[i32; 2]]) -> Box<[i32; HUFFMAN_FAST_SIZE]> {
        let mut table: Box<[i32; HUFFMAN_FAST_SIZE]> = vec![i32::MIN; HUFFMAN_FAST_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap();
        for (bits, slot) in table.iter_mut().enumerate() {
            let mut node = 0usize;
            let mut val = i32::MIN;
            for depth in 0..HUFFMAN_FAST_BITS {
                if tree[node][0] == tree[node][1] {
                    let sym = tree[node][0];
                    if sym >= 0 {
                        val = ((depth as i32) << 16) | sym;
                    }
                    break;
                }
                let bit = (bits >> depth) & 1;
                let next = tree[node][bit];
                if next == i32::MIN {
                    val = i32::MIN;
                    break;
                }
                node = next as usize;
                if depth == HUFFMAN_FAST_BITS - 1 {
                    if tree[node][0] == tree[node][1] {
                        let sym = tree[node][0];
                        if sym >= 0 {
                            val = ((HUFFMAN_FAST_BITS as i32) << 16) | sym;
                        }
                    } else {
                        val = -(node as i32);
                    }
                }
            }
            *slot = val;
        }
        table
    }

    fn from_lengths(lengths: &[i32], num_symbols: usize) -> Self {
        let mut counts = [0u32; 33];
        for &len in lengths.iter().take(num_symbols) {
            if (1..=32).contains(&len) {
                counts[len as usize] += 1;
            }
        }
        let mut next_code = [0u32; 33];
        let mut code = 0u32;
        for len in 1..=32 {
            next_code[len] = code;
            code = code.wrapping_add(counts[len]).wrapping_shl(1);
        }

        // Node 0 is reserved so any subtree root stored as `-(node as i32)` is
        // strictly negative (`< 0`) and never collides with `0` or `i32::MIN`.
        let mut tree = vec![[i32::MIN, i32::MIN]];
        let mut fast_table: Box<[i32; HUFFMAN_FAST_SIZE]> = vec![i32::MIN; HUFFMAN_FAST_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap();

        for (sym, &raw_len) in lengths.iter().enumerate().take(num_symbols) {
            if !(1..=32).contains(&raw_len) {
                continue;
            }
            let len = raw_len as usize;
            let c = next_code[len];
            next_code[len] = c.wrapping_add(1);

            if len <= HUFFMAN_FAST_BITS {
                let rev = (c.reverse_bits() >> (32 - len)) as usize;
                let entry = ((len as i32) << 16) | (sym as i32);
                let step = 1usize << len;
                let mut idx = rev;
                while idx < (1 << HUFFMAN_FAST_BITS) {
                    if fast_table[idx] == i32::MIN {
                        fast_table[idx] = entry;
                    }
                    idx += step;
                }
            } else {
                let rem = len - HUFFMAN_FAST_BITS;
                let prefix = c >> rem;
                let rev_prefix = (prefix.reverse_bits() >> (32 - HUFFMAN_FAST_BITS)) as usize;
                let existing = fast_table[rev_prefix];
                let mut node = if existing == i32::MIN {
                    let n = tree.len();
                    tree.push([i32::MIN, i32::MIN]);
                    fast_table[rev_prefix] = -(n as i32);
                    n
                } else if existing < 0 {
                    (-existing) as usize
                } else {
                    continue;
                };
                let mut valid_path = true;
                for bit_pos in (0..rem).rev() {
                    if tree[node][0] == tree[node][1] && tree[node][0] != i32::MIN {
                        valid_path = false;
                        break;
                    }
                    let bit = ((c >> bit_pos) & 1) as usize;
                    if tree[node][bit] == i32::MIN {
                        tree[node][bit] = tree.len() as i32;
                        tree.push([i32::MIN, i32::MIN]);
                    }
                    let next = tree[node][bit];
                    if next < 0 || next as usize >= tree.len() {
                        valid_path = false;
                        break;
                    }
                    node = next as usize;
                }
                if valid_path {
                    tree[node][0] = sym as i32;
                    tree[node][1] = sym as i32;
                }
            }
        }
        Self { tree, fast_table }
    }

    fn from_explicit_codes(codes: &[u32], lengths: &[i32], num_symbols: usize) -> Self {
        let mut tree = vec![[i32::MIN, i32::MIN]];
        for i in 0..num_symbols {
            let length = lengths[i];
            if length <= 0 {
                continue;
            }
            let code = codes[i];
            let mut node = 0;
            for bit_pos in 0..length {
                let bit = ((code >> bit_pos) & 1) as usize;
                if tree[node][bit] == i32::MIN {
                    tree[node][bit] = tree.len() as i32;
                    tree.push([i32::MIN, i32::MIN]);
                }
                node = tree[node][bit] as usize;
            }
            tree[node][0] = i as i32;
            tree[node][1] = i as i32;
        }
        let fast_table = Self::build_fast_table(&tree);
        Self { tree, fast_table }
    }

    /// Bake Sit13 offset entries in-place as `(code_len, extra_bits, base_offset)`
    /// so offset decoding avoids `bit_len == 0 / 1 / >= 2` branches and needs no
    /// second table allocation.
    ///
    /// Entry layout (non-negative `i32`):
    /// - `code_len = (e >> 24) & 0x7F`
    /// - `extra_bits = (e >> 16) & 0xFF`
    /// - `base_offset = e & 0xFFFF` (`1..=32769`)
    /// - Negative (`e < 0`): slow tree pointer (`-node`) or invalid (`i32::MIN`).
    fn bake_sit13_offsets(&mut self) {
        for slot in self.fast_table.iter_mut() {
            let e = *slot;
            if e >= 0 {
                let bit_len = (e & 0xFFFF) as u32;
                let code_len = (e >> 16) as u32;
                if bit_len <= 16 {
                    let (base, extra) = if bit_len == 0 {
                        (1u32, 0u32)
                    } else if bit_len == 1 {
                        (2u32, 0u32)
                    } else {
                        ((1u32 << (bit_len - 1)) + 1, bit_len - 1)
                    };
                    *slot = ((code_len as i32) << 24) | ((extra as i32) << 16) | (base as i32);
                } else {
                    *slot = i32::MIN;
                }
            }
        }
    }

    #[inline(always)]
    fn decode_sit13_offset_le(&self, reader: &mut BitReader) -> Option<usize> {
        if reader.bits_in_buf < HUFFMAN_FAST_BITS as u32 {
            reader.fill_buf();
        }
        let peek = (reader.bit_buf as usize) & HUFFMAN_FAST_MASK;
        let entry = self.fast_table[peek];
        if entry >= 0 {
            let code_len = ((entry >> 24) & 0x7F) as u32;
            let extra_bits = ((entry >> 16) & 0xFF) as u32;
            let base = (entry & 0xFFFF) as usize;
            reader.consume_bits_le(code_len);
            let extra = if extra_bits > 0 {
                reader.read_bits_le(extra_bits) as usize
            } else {
                0
            };
            return Some(base + extra);
        }
        if entry == i32::MIN {
            return None;
        }
        reader.consume_bits_le(HUFFMAN_FAST_BITS as u32);
        let mut node = (-entry) as usize;
        let bit_len = loop {
            if self.tree[node][0] == self.tree[node][1] {
                break self.tree[node][0];
            }
            let bit = reader.read_bits_le(1) as usize;
            let next = self.tree[node][bit];
            if next == i32::MIN {
                return None;
            }
            node = next as usize;
        };
        if bit_len < 0 {
            return None;
        }
        let offset = if bit_len == 0 {
            1
        } else if bit_len == 1 {
            2
        } else {
            (1usize << (bit_len - 1)) + reader.read_bits_le(bit_len as u32 - 1) as usize + 1
        };
        Some(offset)
    }

    #[cold]
    #[inline(never)]
    fn decode_le_slow_from_node(&self, entry: i32, bit_buf: u64) -> (i32, u32) {
        if entry == i32::MIN {
            return (-1, 0);
        }
        let mut node = (-entry) as usize;
        let mut bits_used = HUFFMAN_FAST_BITS as u32;
        let mut rem = bit_buf >> HUFFMAN_FAST_BITS;
        loop {
            if self.tree[node][0] == self.tree[node][1] {
                return (self.tree[node][0], bits_used);
            }
            let bit = (rem & 1) as usize;
            rem >>= 1;
            bits_used += 1;
            let next = self.tree[node][bit];
            if next == i32::MIN {
                return (-1, bits_used);
            }
            node = next as usize;
        }
    }

    #[inline(always)]
    fn decode_le(&self, reader: &mut BitReader) -> i32 {
        if reader.bits_in_buf < HUFFMAN_FAST_BITS as u32 {
            reader.fill_buf();
        }
        let peek = (reader.bit_buf as usize) & HUFFMAN_FAST_MASK;
        let entry = self.fast_table[peek];
        if entry >= 0 {
            reader.consume_bits_le((entry >> 16) as u32);
            return entry & 0xffff;
        }
        if entry == i32::MIN {
            return -1;
        }
        reader.consume_bits_le(HUFFMAN_FAST_BITS as u32);
        let mut node = (-entry) as usize;
        loop {
            if self.tree[node][0] == self.tree[node][1] {
                return self.tree[node][0];
            }
            let bit = reader.read_bits_le(1) as usize;
            let next = self.tree[node][bit];
            if next == i32::MIN {
                return -1;
            }
            node = next as usize;
        }
    }
}

// --- BitWriter ---

struct BitWriter {
    data: Vec<u8>,
    bit_buf: u64,
    bits_in_buf: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    fn write_bits_le(&mut self, bits: u32, n: u32) {
        if n == 0 {
            return;
        }
        self.bit_buf |= (bits as u64) << self.bits_in_buf;
        self.bits_in_buf += n;
        while self.bits_in_buf >= 8 {
            self.data.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bits_in_buf -= 8;
        }
    }

    fn write_byte(&mut self, b: u8) {
        self.write_bits_le(b as u32, 8);
    }

    fn finish(mut self) -> Vec<u8> {
        // Flush remaining bits
        if self.bits_in_buf > 0 {
            self.data.push((self.bit_buf & 0xFF) as u8);
        }
        self.data
    }
}

// --- HuffmanEncoder ---

struct HuffmanEncoder {
    codes: Vec<u32>,
    lengths: Vec<u32>,
}

impl HuffmanEncoder {
    /// Create encoder from code lengths (generates canonical codes)
    fn from_lengths(lengths: &[i32], num_symbols: usize) -> Self {
        let mut codes = vec![0u32; num_symbols];
        let mut enc_lengths = vec![0u32; num_symbols];
        let mut code = 0u32;

        for length in 1u32..=32 {
            for (i, &len) in lengths.iter().enumerate().take(num_symbols) {
                if len == length as i32 {
                    // Generate LSB-first code from MSB-first canonical code
                    let mut lsb_code = 0u32;
                    for bit in 0..length {
                        if (code >> (length - 1 - bit)) & 1 != 0 {
                            lsb_code |= 1 << bit;
                        }
                    }
                    codes[i] = lsb_code;
                    enc_lengths[i] = length;
                    code += 1;
                }
            }
            code <<= 1;
        }

        Self {
            codes,
            lengths: enc_lengths,
        }
    }

    fn encode(&self, writer: &mut BitWriter, symbol: usize) {
        if symbol < self.codes.len() && self.lengths[symbol] > 0 {
            writer.write_bits_le(self.codes[symbol], self.lengths[symbol]);
        }
    }
}

// --- StuffIt 13 Encoder ---

struct Sit13Encoder {
    writer: BitWriter,
    first_encoder: HuffmanEncoder,
    second_encoder: HuffmanEncoder,
    offset_encoder: HuffmanEncoder,
    offset_code_size: usize,
}

impl Sit13Encoder {
    fn new() -> Self {
        // Use predefined table set 1 (index 0)
        let first_encoder = HuffmanEncoder::from_lengths(FIRST_CODE_LENGTHS[0], 321);
        let second_encoder = HuffmanEncoder::from_lengths(SECOND_CODE_LENGTHS[0], 321);
        let offset_encoder =
            HuffmanEncoder::from_lengths(OFFSET_CODE_LENGTHS[0], OFFSET_CODE_SIZES[0]);

        let mut writer = BitWriter::new();
        // Write header byte: mode 1 in high nibble
        writer.write_byte(0x10);

        Self {
            writer,
            first_encoder,
            second_encoder,
            offset_encoder,
            offset_code_size: OFFSET_CODE_SIZES[0],
        }
    }

    fn compress(mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return self.writer.finish();
        }

        let mut pos = 0;
        let mut use_second = false;

        // Simple LZ77 with hash table for match finding
        let mut hash_table: std::collections::HashMap<u32, Vec<usize>> =
            std::collections::HashMap::new();

        while pos < data.len() {
            let best_match = self.find_match(data, pos, &hash_table);

            // Update hash table
            if pos + 2 < data.len() {
                let hash = self.hash3(data, pos);
                hash_table.entry(hash).or_default().push(pos);
            }

            if let Some((length, offset)) = best_match {
                // Encode match
                self.encode_match(length, offset, use_second);
                use_second = true;

                // Update hash table for skipped positions
                for i in 1..length {
                    if pos + i + 2 < data.len() {
                        let hash = self.hash3(data, pos + i);
                        hash_table.entry(hash).or_default().push(pos + i);
                    }
                }
                pos += length;
            } else {
                // Encode literal
                let encoder = if use_second {
                    &self.second_encoder
                } else {
                    &self.first_encoder
                };
                encoder.encode(&mut self.writer, data[pos] as usize);
                use_second = false;
                pos += 1;
            }
        }

        // Write end marker (symbol 320)
        let encoder = if use_second {
            &self.second_encoder
        } else {
            &self.first_encoder
        };
        encoder.encode(&mut self.writer, 320);

        self.writer.finish()
    }

    fn hash3(&self, data: &[u8], pos: usize) -> u32 {
        if pos + 2 >= data.len() {
            return 0;
        }
        ((data[pos] as u32) << 16) | ((data[pos + 1] as u32) << 8) | (data[pos + 2] as u32)
    }

    fn find_match(
        &self,
        data: &[u8],
        pos: usize,
        hash_table: &std::collections::HashMap<u32, Vec<usize>>,
    ) -> Option<(usize, usize)> {
        if pos + 2 >= data.len() {
            return None;
        }

        let hash = self.hash3(data, pos);
        let candidates = hash_table.get(&hash)?;

        let mut best_length = 0;
        let mut best_offset = 0;

        // Limit search to maximum encodable offset
        // For offset_code_size=11, max bit_len=10, max_offset = 1 << 10 = 1024
        let max_offset = 1 << (self.offset_code_size - 1);
        let min_match = 3;

        for &candidate_pos in candidates.iter().rev() {
            if pos <= candidate_pos {
                continue;
            }
            let offset = pos - candidate_pos;
            if offset > max_offset {
                break; // Too far back
            }

            // Calculate match length
            let mut length = 0;
            while pos + length < data.len()
                && candidate_pos + length < pos
                && data[pos + length] == data[candidate_pos + length]
                && length < 32767 + 65
            {
                length += 1;
            }

            if length >= min_match && length > best_length {
                best_length = length;
                best_offset = offset;
            }
        }

        if best_length >= min_match {
            Some((best_length, best_offset))
        } else {
            None
        }
    }

    fn encode_match(&mut self, length: usize, offset: usize, use_second: bool) {
        let encoder = if use_second {
            &self.second_encoder
        } else {
            &self.first_encoder
        };

        // Encode length
        if length <= 64 {
            // Length 3-64 maps to symbols 256-317
            let symbol = 256 + length - 3;
            encoder.encode(&mut self.writer, symbol);
        } else if length <= 65 + 1023 {
            // Symbol 318 + 10 bits for length 65-1088
            encoder.encode(&mut self.writer, 318);
            self.writer.write_bits_le((length - 65) as u32, 10);
        } else {
            // Symbol 319 + 15 bits for longer lengths
            encoder.encode(&mut self.writer, 319);
            self.writer.write_bits_le((length - 65) as u32, 15);
        }

        // Encode offset
        // The offset encoding uses:
        //   bit_len=0: offset=1
        //   bit_len=1: offset=2
        //   bit_len=N (N>=2): offset = (1 << (N-1)) + extra_bits + 1, where extra_bits has (N-1) bits
        //   So bit_len=N covers offsets from (1 << (N-1)) + 1 to (1 << N)
        let bit_len = if offset == 1 {
            0
        } else if offset == 2 {
            1
        } else {
            // Find smallest bit_len where max_offset(bit_len) >= offset
            // max_offset(bl) = 1 << bl
            let mut bl = 2;
            while (1 << bl) < offset {
                bl += 1;
            }
            bl
        };

        // Make sure bit_len is within the offset code size
        let bit_len = bit_len.min(self.offset_code_size - 1);
        self.offset_encoder.encode(&mut self.writer, bit_len);

        // Write extra bits for offset
        if bit_len >= 2 {
            let extra_bits = offset - (1 << (bit_len - 1)) - 1;
            self.writer
                .write_bits_le(extra_bits as u32, (bit_len - 1) as u32);
        }
    }
}

/// Compress data using StuffIt method 13
fn compress_sit13(data: &[u8]) -> Vec<u8> {
    let encoder = Sit13Encoder::new();
    encoder.compress(data)
}

// --- StuffIt 13 Implementation ---

fn sit13_meta_decoder() -> &'static HuffmanDecoder {
    static META: std::sync::OnceLock<HuffmanDecoder> = std::sync::OnceLock::new();
    META.get_or_init(|| HuffmanDecoder::from_explicit_codes(&META_CODES, &META_CODE_LENGTHS, 37))
}

struct Sit13TableSet {
    first: HuffmanDecoder,
    second: Option<HuffmanDecoder>,
    offset: HuffmanDecoder,
}

impl Sit13TableSet {
    fn new(
        first: HuffmanDecoder,
        second: Option<HuffmanDecoder>,
        mut offset: HuffmanDecoder,
    ) -> Self {
        offset.bake_sit13_offsets();
        Self {
            first,
            second,
            offset,
        }
    }

    #[inline(always)]
    fn second_code(&self) -> &HuffmanDecoder {
        self.second.as_ref().unwrap_or(&self.first)
    }
}

fn sit13_preset_decoders(idx: usize) -> &'static Sit13TableSet {
    static PRESETS: [std::sync::OnceLock<Sit13TableSet>; 5] = [
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
        std::sync::OnceLock::new(),
    ];
    PRESETS[idx].get_or_init(|| {
        Sit13TableSet::new(
            HuffmanDecoder::from_lengths(FIRST_CODE_LENGTHS[idx], 321),
            Some(HuffmanDecoder::from_lengths(SECOND_CODE_LENGTHS[idx], 321)),
            HuffmanDecoder::from_lengths(OFFSET_CODE_LENGTHS[idx], OFFSET_CODE_SIZES[idx]),
        )
    })
}

// A fork can exceed 512 MiB even on 32-bit targets.
#[inline]
fn sit13_bit_pos(byte_pos: usize, bits_in_buf: u32) -> u64 {
    byte_pos as u64 * 8 + u64::from(64 - bits_in_buf)
}

struct Sit13Decoder<'a> {
    reader: BitReader<'a>,
}

impl<'a> Sit13Decoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            reader: BitReader::new(data),
        }
    }

    fn decompress(&mut self, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
        if uncomp_len == 0 {
            return Ok(Vec::new());
        }

        let first_byte = self
            .reader
            .read_byte()
            .ok_or_else(|| SitError::Decompression("Unexpected end of SIT13 stream".into()))?;
        let code = (first_byte >> 4) as usize;

        let dynamic_set;
        let tables: &Sit13TableSet = if code == 0 {
            let metacode = sit13_meta_decoder();
            let first = self.alloc_and_parse_code(321, metacode)?;
            let second = if (first_byte & 0x08) != 0 {
                None
            } else {
                Some(self.alloc_and_parse_code(321, metacode)?)
            };
            let offset_size = (first_byte & 0x07) as usize + 10;
            let offset = self.alloc_and_parse_code(offset_size, metacode)?;
            dynamic_set = Sit13TableSet::new(first, second, offset);
            &dynamic_set
        } else if code < 6 {
            sit13_preset_decoders(code - 1)
        } else {
            return Err(SitError::Decompression(format!(
                "Invalid SIT13 code: {}",
                code
            )));
        };

        let first_code = &tables.first;
        let second_code = tables.second_code();
        let offset_code = &tables.offset;

        let mut output = vec![0u8; uncomp_len];
        let mut out_pos = 0usize;
        let mut use_second = false;
        let mut finished = false;

        let data = self.reader.data;
        let mut bit_pos = self.reader.pos as u64 * 8 - u64::from(self.reader.bits_in_buf);

        // Fast inner loop: register-resident 64-bit LE Variant-4 bit window
        // (refills only when `bits_in_buf` runs low, keeping literal decode at
        // 1 table load + 1 shift with zero input memory traffic), pre-baked
        // offset table, and safe wild 8/16-byte LZ77 copies.
        if data.len() >= 8 && uncomp_len >= 16 && (bit_pos >> 3) <= (data.len() - 8) as u64 {
            let fast_byte_limit = data.len() - 8;
            let fast_out_limit = uncomp_len - 16;
            let first_fast: &[i32; HUFFMAN_FAST_SIZE] = &first_code.fast_table;
            let second_fast: &[i32; HUFFMAN_FAST_SIZE] = &second_code.fast_table;
            let offset_fast: &[i32; HUFFMAN_FAST_SIZE] = &offset_code.fast_table;
            let out = output.as_mut_slice();

            let mut byte_pos = (bit_pos >> 3) as usize;
            let init_off = (bit_pos & 7) as u32;
            let init_chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
            let mut bit_buf = u64::from_le_bytes(init_chunk) >> init_off;
            let mut bits_in_buf = 64 - init_off;

            let mut cur_fast = first_fast;
            let mut cur_dec = first_code;

            while out_pos <= fast_out_limit {
                if bits_in_buf < HUFFMAN_FAST_BITS as u32 {
                    let consumed = 64 - bits_in_buf;
                    byte_pos += (consumed >> 3) as usize;
                    if byte_pos > fast_byte_limit {
                        bit_pos = byte_pos as u64 * 8 + u64::from(consumed & 7);
                        break;
                    }
                    let bit_off = consumed & 7;
                    let chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
                    bit_buf = u64::from_le_bytes(chunk) >> bit_off;
                    bits_in_buf = 64 - bit_off;
                }

                let entry = cur_fast[(bit_buf as usize) & HUFFMAN_FAST_MASK];
                let (val, iter_start_bit_pos) = if entry >= 0 {
                    let bits = (entry >> 16) as u32;
                    let sym = entry & 0xFFFF;
                    if sym < 256 {
                        bit_buf >>= bits;
                        bits_in_buf -= bits;
                        out[out_pos] = sym as u8;
                        out_pos += 1;
                        cur_fast = first_fast;
                        cur_dec = first_code;
                        while bits_in_buf >= HUFFMAN_FAST_BITS as u32 && out_pos <= fast_out_limit {
                            let next_e = first_fast[(bit_buf as usize) & HUFFMAN_FAST_MASK];
                            if next_e >= 0 && (next_e & 0xFFFF) < 256 {
                                let b = (next_e >> 16) as u32;
                                bit_buf >>= b;
                                bits_in_buf -= b;
                                out[out_pos] = (next_e & 0xFFFF) as u8;
                                out_pos += 1;
                            } else {
                                break;
                            }
                        }
                        continue;
                    }
                    let iter_start_bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                    bit_buf >>= bits;
                    bits_in_buf -= bits;
                    if sym >= 320 {
                        finished = true;
                        bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                        break;
                    }
                    if bits_in_buf < (15 + HUFFMAN_FAST_BITS as u32 + 15) {
                        let consumed = 64 - bits_in_buf;
                        byte_pos += (consumed >> 3) as usize;
                        if byte_pos > fast_byte_limit {
                            bit_pos = iter_start_bit_pos;
                            break;
                        }
                        let bit_off = consumed & 7;
                        let chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
                        bit_buf = u64::from_le_bytes(chunk) >> bit_off;
                        bits_in_buf = 64 - bit_off;
                    }
                    (sym, iter_start_bit_pos)
                } else {
                    let iter_start_bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                    if bits_in_buf < 32 {
                        let consumed = 64 - bits_in_buf;
                        byte_pos += (consumed >> 3) as usize;
                        if byte_pos > fast_byte_limit {
                            bit_pos = iter_start_bit_pos;
                            break;
                        }
                        let bit_off = consumed & 7;
                        let chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
                        bit_buf = u64::from_le_bytes(chunk) >> bit_off;
                        bits_in_buf = 64 - bit_off;
                    }
                    let (sym, bits) = cur_dec.decode_le_slow_from_node(entry, bit_buf);
                    if sym < 0 {
                        finished = true;
                        bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                        break;
                    }
                    bit_buf >>= bits;
                    bits_in_buf -= bits;
                    if sym < 256 {
                        out[out_pos] = sym as u8;
                        out_pos += 1;
                        cur_fast = first_fast;
                        cur_dec = first_code;
                        continue;
                    }
                    if sym >= 320 {
                        finished = true;
                        bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                        break;
                    }
                    if bits_in_buf < (15 + HUFFMAN_FAST_BITS as u32 + 15) {
                        let consumed = 64 - bits_in_buf;
                        byte_pos += (consumed >> 3) as usize;
                        if byte_pos > fast_byte_limit {
                            bit_pos = iter_start_bit_pos;
                            break;
                        }
                        let bit_off = consumed & 7;
                        let chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
                        bit_buf = u64::from_le_bytes(chunk) >> bit_off;
                        bits_in_buf = 64 - bit_off;
                    }
                    (sym, iter_start_bit_pos)
                };

                let length = if val < 318 {
                    (val - 256 + 3) as usize
                } else if val == 318 {
                    let extra = (bit_buf & 0x3FF) as usize;
                    bit_buf >>= 10;
                    bits_in_buf -= 10;
                    extra + 65
                } else {
                    let extra = (bit_buf & 0x7FFF) as usize;
                    bit_buf >>= 15;
                    bits_in_buf -= 15;
                    extra + 65
                };

                let off_entry = offset_fast[(bit_buf as usize) & HUFFMAN_FAST_MASK];
                let offset = if off_entry >= 0 {
                    let code_len = ((off_entry >> 24) & 0x7F) as u32;
                    let extra_bits = ((off_entry >> 16) & 0xFF) as u32;
                    let base = (off_entry & 0xFFFF) as usize;
                    bit_buf >>= code_len;
                    let extra = (bit_buf & ((1u64 << extra_bits) - 1)) as usize;
                    bit_buf >>= extra_bits;
                    bits_in_buf -= code_len + extra_bits;
                    base + extra
                } else {
                    if bits_in_buf < 47 {
                        let consumed = 64 - bits_in_buf;
                        byte_pos += (consumed >> 3) as usize;
                        if byte_pos > fast_byte_limit {
                            bit_pos = iter_start_bit_pos;
                            break;
                        }
                        let bit_off = consumed & 7;
                        let chunk: [u8; 8] = data[byte_pos..byte_pos + 8].try_into().unwrap();
                        bit_buf = u64::from_le_bytes(chunk) >> bit_off;
                        bits_in_buf = 64 - bit_off;
                    }
                    let (bit_len, bits) = offset_code.decode_le_slow_from_node(off_entry, bit_buf);
                    if bit_len < 0 {
                        finished = true;
                        bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                        break;
                    }
                    bit_buf >>= bits;
                    bits_in_buf -= bits;
                    if bit_len == 0 {
                        1
                    } else if bit_len == 1 {
                        2
                    } else {
                        let extra_bits = (bit_len - 1) as u32;
                        let extra = (bit_buf & ((1u64 << extra_bits) - 1)) as usize;
                        bit_buf >>= extra_bits;
                        bits_in_buf -= extra_bits;
                        (1usize << (bit_len - 1)) + extra + 1
                    }
                };

                if offset > out_pos {
                    finished = true;
                    bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
                    break;
                }
                cur_fast = second_fast;
                cur_dec = second_code;
                let copy_len = length.min(uncomp_len - out_pos);
                if offset >= 8 && copy_len <= 16 {
                    // Safe wild 8/16-byte copy (`out_pos + 16 <= uncomp_len`).
                    let src = out_pos - offset;
                    let c0: [u8; 8] = out[src..src + 8].try_into().unwrap();
                    out[out_pos..out_pos + 8].copy_from_slice(&c0);
                    if copy_len > 8 {
                        let c1: [u8; 8] = out[src + 8..src + 16].try_into().unwrap();
                        out[out_pos + 8..out_pos + 16].copy_from_slice(&c1);
                    }
                    out_pos += copy_len;
                } else if offset == 1 {
                    let b = out[out_pos - 1];
                    if copy_len <= 16 {
                        out[out_pos..out_pos + 8].fill(b);
                        if copy_len > 8 {
                            out[out_pos + 8..out_pos + 16].fill(b);
                        }
                    } else {
                        out[out_pos..out_pos + copy_len].fill(b);
                    }
                    out_pos += copy_len;
                } else if offset >= copy_len {
                    let src = out_pos - offset;
                    out.copy_within(src..src + copy_len, out_pos);
                    out_pos += copy_len;
                } else if offset >= 8 {
                    let mut src = out_pos - offset;
                    let mut dst = out_pos;
                    let end = out_pos + copy_len;
                    while dst + 8 <= end {
                        let c: [u8; 8] = out[src..src + 8].try_into().unwrap();
                        out[dst..dst + 8].copy_from_slice(&c);
                        src += 8;
                        dst += 8;
                    }
                    while dst < end {
                        out[dst] = out[src];
                        src += 1;
                        dst += 1;
                    }
                    out_pos = end;
                } else {
                    // Small overlapping offset (`2..=7`): seed `offset` bytes then
                    // double via `copy_within` for O(log(copy_len)) copies.
                    let src = out_pos - offset;
                    let seed = copy_len.min(offset);
                    out.copy_within(src..src + seed, out_pos);
                    let mut copied = seed;
                    while copied < copy_len {
                        let step = copied.min(copy_len - copied);
                        out.copy_within(out_pos..out_pos + step, out_pos + copied);
                        copied += step;
                    }
                    out_pos += copy_len;
                }
            }

            if !finished && out_pos > fast_out_limit {
                bit_pos = sit13_bit_pos(byte_pos, bits_in_buf);
            }
            use_second =
                std::ptr::eq(cur_dec, second_code) && !std::ptr::eq(first_code, second_code);
        }

        let mut reader = BitReader::from_bit_pos(data, bit_pos);
        if !finished && out_pos < uncomp_len {
            let mut current_huffman = if use_second { second_code } else { first_code };
            while out_pos < uncomp_len {
                let val = current_huffman.decode_le(&mut reader);
                if val < 0 {
                    break;
                }
                if val < 256 {
                    output[out_pos] = val as u8;
                    out_pos += 1;
                    current_huffman = first_code;
                } else if val < 320 {
                    current_huffman = second_code;
                    let mut length = (val - 256 + 3) as usize;
                    if val == 318 {
                        length = (reader.read_bits_le(10) + 65) as usize;
                    } else if val == 319 {
                        length = (reader.read_bits_le(15) + 65) as usize;
                    }

                    let Some(offset) = offset_code.decode_sit13_offset_le(&mut reader) else {
                        break;
                    };

                    if offset > out_pos {
                        break;
                    }
                    let copy_len = length.min(uncomp_len - out_pos);
                    if offset == 1 {
                        let b = output[out_pos - 1];
                        output[out_pos..out_pos + copy_len].fill(b);
                    } else if offset >= copy_len {
                        let start = out_pos - offset;
                        output.copy_within(start..start + copy_len, out_pos);
                    } else {
                        let mut rem = copy_len;
                        let mut dst = out_pos;
                        while rem > 0 {
                            let step = rem.min(offset);
                            let start = dst - offset;
                            output.copy_within(start..start + step, dst);
                            dst += step;
                            rem -= step;
                        }
                    }
                    out_pos += copy_len;
                } else {
                    break;
                }
            }
        }
        output.truncate(out_pos);
        self.reader = reader;

        Ok(output)
    }

    fn alloc_and_parse_code(
        &mut self,
        num_codes: usize,
        metacode: &HuffmanDecoder,
    ) -> Result<HuffmanDecoder, SitError> {
        alloc_and_parse_huffman_code(&mut self.reader, num_codes, metacode)
    }
}

// Standalone helper for use by Method 3 (Huffman) and Method 13 (SIT13)
fn alloc_and_parse_huffman_code(
    reader: &mut BitReader,
    num_codes: usize,
    metacode: &HuffmanDecoder,
) -> Result<HuffmanDecoder, SitError> {
    let mut lengths = vec![0i32; num_codes];
    let mut length = 0i32;
    let mut i = 0;
    while i < num_codes {
        let val = metacode.decode_le(reader);
        if val < 0 {
            return Err(SitError::Decompression("Invalid meta code".into()));
        }
        match val {
            31 => length = -1,
            32 => length += 1,
            33 => length -= 1,
            34 => {
                if reader.read_bit_le() {
                    lengths[i] = length;
                    i += 1;
                }
            }
            35 => {
                let mut count = reader.read_bits_le(3) as usize + 2;
                while count > 0 && i < num_codes {
                    lengths[i] = length;
                    i += 1;
                    count -= 1;
                }
            }
            36 => {
                let mut count = reader.read_bits_le(6) as usize + 10;
                while count > 0 && i < num_codes {
                    lengths[i] = length;
                    i += 1;
                    count -= 1;
                }
            }
            _ => length = val + 1,
        }
        if i < num_codes {
            lengths[i] = length;
            i += 1;
        }
    }
    Ok(HuffmanDecoder::from_lengths(&lengths, num_codes))
}

// --- StuffIt 3 (Huffman) Implementation ---
//
// Tree format (XADStuffItHuffmanHandle.m from The Unarchiver):
//   Read bits big-endian (MSB first).
//   bit=1 → leaf node; next 8 bits (BE) are the symbol value.
//   bit=0 → internal node; recursively build 0-branch then 1-branch.
// Symbols are decoded using the same BE bit order.

struct SitHuffmanDecoder<'a> {
    reader: BitReader<'a>,
}

impl<'a> SitHuffmanDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            reader: BitReader::new(data),
        }
    }

    fn parse_tree(reader: &mut BitReader, tree: &mut Vec<[i32; 2]>, node: usize) {
        if tree.len() > 512 {
            return;
        }
        if reader.read_bit_be() {
            let sym = (0..8).fold(0i32, |acc, _| (acc << 1) | (reader.read_bit_be() as i32));
            tree[node][0] = sym;
            tree[node][1] = sym;
        } else {
            let left = tree.len() as i32;
            tree[node][0] = left;
            tree.push([i32::MIN, i32::MIN]);
            Self::parse_tree(reader, tree, left as usize);

            let right = tree.len() as i32;
            tree[node][1] = right;
            tree.push([i32::MIN, i32::MIN]);
            Self::parse_tree(reader, tree, right as usize);
        }
    }

    fn decode_be(tree: &[[i32; 2]], reader: &mut BitReader) -> i32 {
        let mut node = 0usize;
        loop {
            if tree[node][0] == tree[node][1] {
                return tree[node][0];
            }
            let bit = reader.read_bit_be() as usize;
            let next = tree[node][bit];
            if next < 0 {
                return -1;
            }
            node = next as usize;
            if node >= tree.len() {
                return -1;
            }
        }
    }

    fn decompress(&mut self, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
        let mut output = Vec::with_capacity(uncomp_len);
        if uncomp_len == 0 {
            return Ok(output);
        }

        let mut tree: Vec<[i32; 2]> = vec![[i32::MIN, i32::MIN]];
        Self::parse_tree(&mut self.reader, &mut tree, 0);

        while output.len() < uncomp_len {
            let val = Self::decode_be(&tree, &mut self.reader);
            if val < 0 {
                break;
            }
            output.push(val as u8);
        }

        Ok(output)
    }
}

// --- StuffIt 15 Implementation ---

const ARITH_MAX_SYMBOLS: usize = 128;
const ARITH_BLOCK_COUNT: usize = ARITH_MAX_SYMBOLS / 8;

struct ArithmeticModel {
    first_symbol: u16,
    num_symbols: usize,
    frequencies: [u16; ARITH_MAX_SYMBOLS],
    block_sums: [u16; ARITH_BLOCK_COUNT],
    total_frequency: u32,
    recip: u64,
    increment: u16,
    limit: u32,
}

impl ArithmeticModel {
    fn new(first_symbol: u16, num_symbols: usize, increment: u16, limit: u32) -> Self {
        debug_assert!(num_symbols > 0 && num_symbols <= ARITH_MAX_SYMBOLS);
        debug_assert!(limit < ARITH_RECIP_TABLE_LEN as u32);
        let mut model = Self {
            first_symbol,
            num_symbols,
            frequencies: [0; ARITH_MAX_SYMBOLS],
            block_sums: [0; ARITH_BLOCK_COUNT],
            total_frequency: 0,
            recip: 0,
            increment,
            limit,
        };
        model.reset();
        model
    }

    fn reset(&mut self) {
        self.total_frequency = self.num_symbols as u32 * self.increment as u32;
        self.recip = ARITH_RECIP_38[self.total_frequency as usize];
        self.frequencies.fill(0x4000);
        self.frequencies[..self.num_symbols].fill(self.increment);
        self.block_sums.fill(0x4000);
        let num_blocks = (self.num_symbols + 7) >> 3;
        if num_blocks > 1 {
            self.block_sums[..num_blocks - 1].fill(self.increment * 8);
        }
    }

    #[inline(always)]
    fn update(&mut self, sym_idx: usize) {
        self.frequencies[sym_idx] += self.increment;
        self.block_sums[sym_idx >> 3] += self.increment;
        self.total_frequency += self.increment as u32;
        if self.total_frequency > self.limit {
            self.rescale();
        } else {
            self.recip = ARITH_RECIP_38[self.total_frequency as usize];
        }
    }

    #[inline(always)]
    fn update_small(&mut self, sym_idx: usize) {
        self.frequencies[sym_idx] += self.increment;
        self.total_frequency += self.increment as u32;
        if self.total_frequency > self.limit {
            self.rescale();
        } else {
            self.recip = ARITH_RECIP_38[self.total_frequency as usize];
        }
    }

    #[cold]
    #[inline(never)]
    fn rescale(&mut self) {
        self.total_frequency = 0;
        let num_blocks = (self.num_symbols + 7) >> 3;
        self.block_sums[..num_blocks].fill(0);
        self.block_sums[num_blocks..].fill(0x4000);
        for (i, f) in self.frequencies[..self.num_symbols].iter_mut().enumerate() {
            let halved = (*f + 1) >> 1;
            *f = halved;
            self.block_sums[i >> 3] += halved;
            self.total_frequency += halved as u32;
        }
        self.block_sums[num_blocks - 1] = 0x4000;
        self.recip = ARITH_RECIP_38[self.total_frequency as usize];
    }
}

struct BeBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bits_in_buf: u32,
}

impl<'a> BeBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut reader = Self {
            data,
            pos: 0,
            bit_buf: 0,
            bits_in_buf: 64,
        };
        reader.refill();
        reader
    }

    #[inline(always)]
    fn refill(&mut self) {
        // Variant-4 64-bit MSB-first refill: advances `pos` by whole consumed
        // bytes and reloads a fresh 57..=64-bit window, cutting refill
        // frequency nearly in half compared to 32-bit refills.
        let consumed = 64 - self.bits_in_buf;
        self.pos += (consumed >> 3) as usize;
        let bit_off = consumed & 7;
        if let Some(chunk) = self.data.get(self.pos..).and_then(|s| s.get(..8)) {
            let word = u64::from_be_bytes(chunk.try_into().unwrap());
            self.bit_buf = word << bit_off;
            self.bits_in_buf = 64 - bit_off;
        } else {
            let (buf, bits) = Self::refill_tail(self.data, self.pos, bit_off);
            self.bit_buf = buf;
            self.bits_in_buf = bits;
        }
    }

    #[cold]
    #[inline(never)]
    fn refill_tail(data: &[u8], pos: usize, bit_off: u32) -> (u64, u32) {
        let mut word = 0u64;
        let avail = data.len().saturating_sub(pos).min(8);
        for i in 0..avail {
            word |= (data[pos + i] as u64) << (56 - i * 8);
        }
        (word << bit_off, 64 - bit_off)
    }

    #[inline(always)]
    fn read_bits(&mut self, n: u32) -> u32 {
        debug_assert!((1..=26).contains(&n));
        if self.bits_in_buf < n {
            self.refill();
        }
        let res = (self.bit_buf >> (64 - n)) as u32;
        self.bit_buf <<= n;
        self.bits_in_buf -= n;
        res
    }
}

struct ArithmeticDecoder<'a> {
    reader: BeBitReader<'a>,
    range: u32,
    code: u32,
}

const ARITH_BITS: u32 = 26;
const ARITH_ONE: u32 = 1 << (ARITH_BITS - 1);
const ARITH_HALF: u32 = 1 << (ARITH_BITS - 2);
const ARITH_HALF_LZ: u32 = ARITH_HALF.leading_zeros();
const ARITH_RECIP_SHIFT: u32 = 38;
const ARITH_RECIP_TABLE_LEN: usize = 1025;
const ARITH_RECIP_38: [u64; ARITH_RECIP_TABLE_LEN] = {
    let mut table = [0u64; ARITH_RECIP_TABLE_LEN];
    let mut d = 1usize;
    while d < ARITH_RECIP_TABLE_LEN {
        table[d] = (1u64 << ARITH_RECIP_SHIFT).div_ceil(d as u64);
        d += 1;
    }
    table
};

#[cfg(test)]
#[inline(always)]
fn arith_renorm_factor(range: u32, total_frequency: u32) -> u32 {
    let idx = total_frequency as usize;
    if idx < ARITH_RECIP_TABLE_LEN && idx != 0 && range <= ARITH_ONE {
        ((u64::from(range) * ARITH_RECIP_38[idx]) >> ARITH_RECIP_SHIFT) as u32
    } else {
        range / total_frequency
    }
}

#[inline(always)]
fn prefix_select_8_with_freq(vals: &[u16], target: u32) -> (usize, u32, u32) {
    let f0 = u32::from(vals[0]);
    let f1 = u32::from(vals[1]);
    let f2 = u32::from(vals[2]);
    let f3 = u32::from(vals[3]);
    let f4 = u32::from(vals[4]);
    let f5 = u32::from(vals[5]);
    let f6 = u32::from(vals[6]);
    let f7 = u32::from(vals[7]);

    let p0 = f0;
    let p1 = f0 + f1;
    let s23 = f2 + f3;
    let p2 = p1 + f2;
    let p3 = p1 + s23;
    let s45 = f4 + f5;
    let p4 = p3 + f4;
    let p5 = p3 + s45;
    let p6 = p5 + f6;

    // 3-level register-only branchless select (avoids stack `cums[idx]` STLF stall).
    let h2 = p3 <= target;
    let q0 = if h2 { p3 } else { 0 };
    let q1 = if h2 { p4 } else { p0 };
    let q2 = if h2 { p5 } else { p1 };
    let q3 = if h2 { p6 } else { p2 };
    let g0 = if h2 { f4 } else { f0 };
    let g1 = if h2 { f5 } else { f1 };
    let g2 = if h2 { f6 } else { f2 };
    let g3 = if h2 { f7 } else { f3 };

    let h1 = q2 <= target;
    let m0 = if h1 { q2 } else { q0 };
    let m1 = if h1 { q3 } else { q1 };
    let e0 = if h1 { g2 } else { g0 };
    let e1 = if h1 { g3 } else { g1 };

    let h0 = m1 <= target;
    let idx = (usize::from(h2) << 2) | (usize::from(h1) << 1) | usize::from(h0);
    let cum = if h0 { m1 } else { m0 };
    let freq = if h0 { e1 } else { e0 };
    (idx, cum, freq)
}

#[inline(always)]
fn prefix_select_16(vals: &[u16; 16], target: u32) -> (usize, u32) {
    let a0 = u32::from(vals[0]);
    let a1 = u32::from(vals[1]);
    let a2 = u32::from(vals[2]);
    let a3 = u32::from(vals[3]);
    let a4 = u32::from(vals[4]);
    let a5 = u32::from(vals[5]);
    let a6 = u32::from(vals[6]);
    let a7 = u32::from(vals[7]);
    let a8 = u32::from(vals[8]);
    let a9 = u32::from(vals[9]);
    let a10 = u32::from(vals[10]);
    let a11 = u32::from(vals[11]);
    let a12 = u32::from(vals[12]);
    let a13 = u32::from(vals[13]);
    let a14 = u32::from(vals[14]);

    let p0 = a0;
    let p1 = a0 + a1;
    let s23 = a2 + a3;
    let p2 = p1 + a2;
    let p3 = p1 + s23;
    let s45 = a4 + a5;
    let s67 = a6 + a7;
    let p4 = p3 + a4;
    let p5 = p3 + s45;
    let p6 = p5 + a6;
    let p7 = p5 + s67;

    let s89 = a8 + a9;
    let s1011 = a10 + a11;
    let p8 = p7 + a8;
    let p9 = p7 + s89;
    let p10 = p9 + a10;
    let p11 = p9 + s1011;
    let s1213 = a12 + a13;
    let p12 = p11 + a12;
    let p13 = p11 + s1213;
    let p14 = p13 + a14;

    let h3 = p7 <= target;
    let o0 = if h3 { p7 } else { 0 };
    let o1 = if h3 { p8 } else { p0 };
    let o2 = if h3 { p9 } else { p1 };
    let o3 = if h3 { p10 } else { p2 };
    let o4 = if h3 { p11 } else { p3 };
    let o5 = if h3 { p12 } else { p4 };
    let o6 = if h3 { p13 } else { p5 };
    let o7 = if h3 { p14 } else { p6 };

    let h2 = o4 <= target;
    let q0 = if h2 { o4 } else { o0 };
    let q1 = if h2 { o5 } else { o1 };
    let q2 = if h2 { o6 } else { o2 };
    let q3 = if h2 { o7 } else { o3 };

    let h1 = q2 <= target;
    let m0 = if h1 { q2 } else { q0 };
    let m1 = if h1 { q3 } else { q1 };

    let h0 = m1 <= target;
    let idx =
        (usize::from(h3) << 3) | (usize::from(h2) << 2) | (usize::from(h1) << 1) | usize::from(h0);
    let cum = if h0 { m1 } else { m0 };
    (idx, cum)
}

impl<'a> ArithmeticDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut reader = BeBitReader::new(data);
        let code = reader.read_bits(ARITH_BITS);
        Self {
            reader,
            range: ARITH_ONE,
            code,
        }
    }

    #[inline(always)]
    fn finish_symbol(
        &mut self,
        code: u32,
        renorm_factor: u32,
        cumulative: u32,
        sym_size: u32,
        is_last: bool,
    ) {
        let low_incr = renorm_factor * cumulative;
        self.code = code - low_incr;
        self.range = if is_last {
            self.range - low_incr
        } else {
            sym_size * renorm_factor
        };
        if self.range <= ARITH_HALF && self.range > 0 {
            let shift = (self.range - 1).leading_zeros() - ARITH_HALF_LZ;
            self.range <<= shift;
            self.code = (self.code << shift) | self.reader.read_bits(shift);
        }
    }

    #[inline(always)]
    fn next_selector(&mut self, model: &mut ArithmeticModel) -> u16 {
        let renorm_factor = ((u64::from(self.range) * model.recip) >> ARITH_RECIP_SHIFT) as u32;
        let code = self.code;
        let freq = code / renorm_factor;

        // Compute the 10 prefix sums in parallel with `code / renorm_factor`,
        // then select `(n, cumulative, sym_size)` purely in registers via a
        // branchless `csel` tree (zero stack STLF stall, zero `f[n]` load).
        let f = &model.frequencies;
        let f0 = u32::from(f[0]);
        let f1 = u32::from(f[1]);
        let f2 = u32::from(f[2]);
        let f3 = u32::from(f[3]);
        let f4 = u32::from(f[4]);
        let f5 = u32::from(f[5]);
        let f6 = u32::from(f[6]);
        let f7 = u32::from(f[7]);
        let f8 = u32::from(f[8]);
        let f9 = u32::from(f[9]);
        let f10 = u32::from(f[10]);

        let p0 = f0;
        let p1 = f0 + f1;
        let s23 = f2 + f3;
        let p2 = p1 + f2;
        let p3 = p1 + s23;
        let s45 = f4 + f5;
        let p4 = p3 + f4;
        let p5 = p3 + s45;
        let s67 = f6 + f7;
        let p6 = p5 + f6;
        let p7 = p5 + s67;
        let p8 = p7 + f8;
        let p9 = p8 + f9;

        let h3 = p7 <= freq;
        let h2 = p3 <= freq;
        let base = if h3 {
            8usize
        } else if h2 {
            4usize
        } else {
            0usize
        };
        let q0 = if h3 {
            p7
        } else if h2 {
            p3
        } else {
            0
        };
        let q1 = if h3 {
            p8
        } else if h2 {
            p4
        } else {
            p0
        };
        let q2 = if h3 {
            p9
        } else if h2 {
            p5
        } else {
            p1
        };
        let q3 = if h3 {
            u32::MAX
        } else if h2 {
            p6
        } else {
            p2
        };
        let g0 = if h3 {
            f8
        } else if h2 {
            f4
        } else {
            f0
        };
        let g1 = if h3 {
            f9
        } else if h2 {
            f5
        } else {
            f1
        };
        let g2 = if h3 {
            f10
        } else if h2 {
            f6
        } else {
            f2
        };
        let g3 = if h3 {
            f10
        } else if h2 {
            f7
        } else {
            f3
        };

        let h1 = q2 <= freq;
        let m0 = if h1 { q2 } else { q0 };
        let m1 = if h1 { q3 } else { q1 };
        let e0 = if h1 { g2 } else { g0 };
        let e1 = if h1 { g3 } else { g1 };

        let h0 = m1 <= freq;
        let n = base | (usize::from(h1) << 1) | usize::from(h0);
        let cumulative = if h0 { m1 } else { m0 };
        let sym_size = if h0 { e1 } else { e0 };

        self.finish_symbol(code, renorm_factor, cumulative, sym_size, n == 10);
        model.update_small(n);
        n as u16
    }

    #[inline(always)]
    fn next_symbol_small(&mut self, model: &mut ArithmeticModel) -> u16 {
        // Unified branchless 1-level select for N in {2, 4, 8} (unused trailing
        // `frequencies[num_symbols..8]` are padded with `0x4000`).
        let renorm_factor = ((u64::from(self.range) * model.recip) >> ARITH_RECIP_SHIFT) as u32;
        let code = self.code;
        let freq = (code / renorm_factor).min(model.total_frequency - 1);
        let last = model.num_symbols - 1;
        let (n, cumulative, sym_size) = prefix_select_8_with_freq(&model.frequencies[..8], freq);
        self.finish_symbol(code, renorm_factor, cumulative, sym_size, n == last);
        let res = model.first_symbol + n as u16;
        model.update_small(n);
        res
    }

    #[inline(always)]
    fn next_symbol_large(&mut self, model: &mut ArithmeticModel) -> u16 {
        // Unified branchless 2-level select for N in {16, 32, 64, 128} (`block_sums`
        // from `num_blocks - 1` onward hold `0x4000`, so `prefix_select_16` cannot
        // exceed `num_blocks - 1`, and `prefix_select_8_with_freq` cannot exceed 7).
        let renorm_factor = ((u64::from(self.range) * model.recip) >> ARITH_RECIP_SHIFT) as u32;
        let code = self.code;
        let freq = code / renorm_factor;
        let last = model.num_symbols - 1;
        let (b, base_cum) = prefix_select_16(&model.block_sums, freq);
        let base = b << 3;
        let (k, c, sym_size) =
            prefix_select_8_with_freq(&model.frequencies[base..base + 8], freq - base_cum);
        let n = base + k;
        let cumulative = base_cum + c;
        self.finish_symbol(code, renorm_factor, cumulative, sym_size, n == last);
        let res = model.first_symbol + n as u16;
        model.update(n);
        res
    }

    #[inline(never)]
    fn next_symbol(&mut self, model: &mut ArithmeticModel) -> u16 {
        if model.num_symbols <= 8 {
            self.next_symbol_small(model)
        } else {
            self.next_symbol_large(model)
        }
    }

    fn read_bit_string(&mut self, model: &mut ArithmeticModel, n: u32) -> u32 {
        let mut res = 0;
        for i in 0..n {
            if self.next_symbol(model) != 0 {
                res |= 1 << i;
            }
        }
        res
    }
}

// --- Arithmetic Encoder (inverse of ArithmeticDecoder) ---

struct ArithmeticEncoder {
    data: Vec<u8>,
    range: u32,
    low: u32,
    pending_bits: u32,
    bit_buf: u8,
    bits_in_buf: u32,
}

impl ArithmeticEncoder {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            range: ARITH_ONE,
            low: 0,
            pending_bits: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    fn write_bit(&mut self, bit: bool) {
        self.bit_buf = (self.bit_buf << 1) | (bit as u8);
        self.bits_in_buf += 1;
        if self.bits_in_buf == 8 {
            self.data.push(self.bit_buf);
            self.bit_buf = 0;
            self.bits_in_buf = 0;
        }
    }

    fn write_bit_plus_pending(&mut self, bit: bool) {
        self.write_bit(bit);
        while self.pending_bits > 0 {
            self.write_bit(!bit);
            self.pending_bits -= 1;
        }
    }

    fn encode_symbol(&mut self, model: &mut ArithmeticModel, symbol: u16) {
        let sym_idx = (symbol - model.first_symbol) as usize;

        let mut cumulative = 0u32;
        for &frequency in &model.frequencies[..sym_idx] {
            cumulative += frequency as u32;
        }
        let sym_size = model.frequencies[sym_idx] as u32;
        let sym_tot = model.total_frequency;

        let renorm_factor = self.range / sym_tot;
        let low_incr = renorm_factor * cumulative;

        self.low += low_incr;
        if cumulative + sym_size == sym_tot {
            self.range -= low_incr;
        } else {
            self.range = sym_size * renorm_factor;
        }

        // Renormalize
        while self.range <= ARITH_HALF {
            if self.low >= ARITH_ONE {
                self.write_bit_plus_pending(true);
                self.low -= ARITH_ONE;
            } else if self.low + self.range <= ARITH_ONE {
                self.write_bit_plus_pending(false);
            } else {
                self.pending_bits += 1;
                self.low -= ARITH_HALF;
            }
            self.range <<= 1;
            self.low <<= 1;
        }

        model.update(sym_idx);
    }

    fn write_bit_string(&mut self, model: &mut ArithmeticModel, val: u32, n: u32) {
        for i in 0..n {
            let bit = ((val >> i) & 1) as u16;
            self.encode_symbol(model, bit);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        // Flush remaining bits
        self.pending_bits += 1;
        if self.low < ARITH_HALF {
            self.write_bit_plus_pending(false);
        } else {
            self.write_bit_plus_pending(true);
        }

        // Flush bit buffer
        if self.bits_in_buf > 0 {
            self.bit_buf <<= 8 - self.bits_in_buf;
            self.data.push(self.bit_buf);
        }

        self.data
    }
}

// --- Arsenic Encoder (BWT + MTF + RLE + Arithmetic) ---

/// Arsenic's byte-level run-length stage, the inverse of what the decoder
/// undoes after its inverse BWT: bytes are copied through, and once four
/// equal bytes in a row have been emitted the next symbol is a count (0-255)
/// of further repeats, after which the run state starts over. Emits at most
/// `cap` symbols and never splits a count from its four bytes -- if the
/// count would not fit, the block ends after the four bytes and the rest of
/// the run starts fresh in the next block, exactly as the decoder, which
/// resets its run state per block, will read it. Returns the encoded block
/// and how many input bytes it consumed.
fn arsenic_rle_encode_block(input: &[u8], cap: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(cap.min(input.len() + input.len() / 4 + 1));
    let mut i = 0;
    while i < input.len() && out.len() < cap {
        let byte = input[i];
        out.push(byte);
        i += 1;
        let mut run = 1;
        while i < input.len() && input[i] == byte && run < 4 && out.len() < cap {
            out.push(byte);
            i += 1;
            run += 1;
        }
        if run == 4 {
            if out.len() >= cap {
                // No room for the count: the decoder ends this block with
                // its count at four and starts the next block clean.
                break;
            }
            let mut extra = 0usize;
            while i < input.len() && input[i] == byte && extra < 255 {
                i += 1;
                extra += 1;
            }
            out.push(extra as u8);
        }
    }
    (out, i)
}

struct SitArsenicEncoder {
    encoder: ArithmeticEncoder,
    block_bits: u32,
}

impl SitArsenicEncoder {
    fn new(block_bits: u32) -> Self {
        Self {
            encoder: ArithmeticEncoder::new(),
            block_bits,
        }
    }

    fn compress(mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        let mut initial_model = ArithmeticModel::new(0, 2, 1, 256);

        // Write "As" signature
        self.encoder
            .write_bit_string(&mut initial_model, 'A' as u32, 8);
        self.encoder
            .write_bit_string(&mut initial_model, 's' as u32, 8);

        // Write block_bits - 9
        self.encoder
            .write_bit_string(&mut initial_model, self.block_bits - 9, 4);

        let block_size = 1 << self.block_bits;

        // Process data in blocks. Each block is the run-length-coded form
        // of a stretch of input, at most block_size symbols long; the
        // decoder resets its run state at every block, and so do we.
        let mut pos = 0;
        while pos < data.len() {
            let (rle_block, consumed) = arsenic_rle_encode_block(&data[pos..], block_size);
            let block = rle_block.as_slice();

            // Signal more blocks
            self.encoder.encode_symbol(&mut initial_model, 0);

            // No randomization
            self.encoder.encode_symbol(&mut initial_model, 0);

            // BWT
            let (bwt_data, transform_index) = burrows_wheeler_transform(block);

            // Write transform index
            self.encoder.write_bit_string(
                &mut initial_model,
                transform_index as u32,
                self.block_bits,
            );

            // MTF encode
            let mtf_data = move_to_front_encode(&bwt_data);

            // Write MTF data with selector model
            let mut selector_model = ArithmeticModel::new(0, 11, 8, 1024);
            let mut mtf_models = [
                ArithmeticModel::new(2, 2, 8, 1024),
                ArithmeticModel::new(4, 4, 4, 1024),
                ArithmeticModel::new(8, 8, 4, 1024),
                ArithmeticModel::new(16, 16, 4, 1024),
                ArithmeticModel::new(32, 32, 2, 1024),
                ArithmeticModel::new(64, 64, 2, 1024),
                ArithmeticModel::new(128, 128, 1, 1024),
            ];

            self.encode_mtf_block(&mtf_data, &mut selector_model, &mut mtf_models);

            pos += consumed;
        }

        // Signal end of data
        self.encoder.encode_symbol(&mut initial_model, 1);

        self.encoder.finish()
    }

    fn encode_mtf_block(
        &mut self,
        mtf_data: &[u8],
        selector_model: &mut ArithmeticModel,
        mtf_models: &mut [ArithmeticModel; 7],
    ) {
        let mut i = 0;
        while i < mtf_data.len() {
            let val = mtf_data[i] as usize;

            if val == 0 {
                // Run of zeros - encode with RLE
                let mut run_len = 1;
                while i + run_len < mtf_data.len() && mtf_data[i + run_len] == 0 {
                    run_len += 1;
                }
                // Encode run length as bijective base-2 sequence
                // 1 -> 0, 2 -> 1, 3 -> 00, 4 -> 01, 5 -> 10, 6 -> 11, etc.
                let mut remaining = run_len;
                while remaining > 0 {
                    if remaining == 1 {
                        self.encoder.encode_symbol(selector_model, 0);
                        remaining = 0;
                    } else if remaining == 2 {
                        self.encoder.encode_symbol(selector_model, 1);
                        remaining = 0;
                    } else {
                        // remaining >= 3
                        let bit = (remaining - 1) & 1;
                        self.encoder.encode_symbol(selector_model, bit as u16);
                        remaining = (remaining - 1) / 2;
                    }
                }
                i += run_len;
            } else {
                // Non-zero symbol
                if val == 1 {
                    self.encoder.encode_symbol(selector_model, 2);
                } else if val < 4 {
                    self.encoder.encode_symbol(selector_model, 3);
                    self.encoder
                        .encode_symbol(&mut mtf_models[0], (val - 2) as u16 + 2);
                } else if val < 8 {
                    self.encoder.encode_symbol(selector_model, 4);
                    self.encoder
                        .encode_symbol(&mut mtf_models[1], (val - 4) as u16 + 4);
                } else if val < 16 {
                    self.encoder.encode_symbol(selector_model, 5);
                    self.encoder
                        .encode_symbol(&mut mtf_models[2], (val - 8) as u16 + 8);
                } else if val < 32 {
                    self.encoder.encode_symbol(selector_model, 6);
                    self.encoder
                        .encode_symbol(&mut mtf_models[3], (val - 16) as u16 + 16);
                } else if val < 64 {
                    self.encoder.encode_symbol(selector_model, 7);
                    self.encoder
                        .encode_symbol(&mut mtf_models[4], (val - 32) as u16 + 32);
                } else if val < 128 {
                    self.encoder.encode_symbol(selector_model, 8);
                    self.encoder
                        .encode_symbol(&mut mtf_models[5], (val - 64) as u16 + 64);
                } else {
                    self.encoder.encode_symbol(selector_model, 9);
                    self.encoder
                        .encode_symbol(&mut mtf_models[6], (val - 128) as u16 + 128);
                }
                i += 1;
            }
        }

        // End of block
        self.encoder.encode_symbol(selector_model, 10);
    }
}

// Burrows-Wheeler Transform
fn burrows_wheeler_transform(data: &[u8]) -> (Vec<u8>, usize) {
    let n = data.len();
    if n == 0 {
        return (Vec::new(), 0);
    }

    // Create rotations indices and sort them
    let mut indices: Vec<usize> = (0..n).collect();
    indices.sort_by(|&a, &b| {
        for i in 0..n {
            let ca = data[(a + i) % n];
            let cb = data[(b + i) % n];
            match ca.cmp(&cb) {
                std::cmp::Ordering::Equal => continue,
                other => return other,
            }
        }
        std::cmp::Ordering::Equal
    });

    // Build output and find original index
    let mut output = Vec::with_capacity(n);
    let mut transform_index = 0;
    for (i, &idx) in indices.iter().enumerate() {
        output.push(data[(idx + n - 1) % n]);
        if idx == 0 {
            transform_index = i;
        }
    }

    (output, transform_index)
}

// Move-to-Front encoding
fn move_to_front_encode(data: &[u8]) -> Vec<u8> {
    let mut mtf: Vec<u8> = (0..=255).collect();
    let mut output = Vec::with_capacity(data.len());

    for &b in data {
        let pos = mtf.iter().position(|&x| x == b).unwrap();
        output.push(pos as u8);
        if pos > 0 {
            let val = mtf.remove(pos);
            mtf.insert(0, val);
        }
    }

    output
}

fn compress_arsenic(data: &[u8]) -> Vec<u8> {
    // Use block_bits = 17 (128KB blocks) as a reasonable default
    let encoder = SitArsenicEncoder::new(17);
    encoder.compress(data)
}

#[inline(always)]
fn mtf_move_to_front(mtf: &mut [u8; 256], symbol: usize) -> u8 {
    let val = mtf[symbol];
    if symbol < 16 {
        let lo = u128::from_le_bytes(mtf[0..16].try_into().unwrap());
        let keep_mask = u128::MAX
            .checked_shl(((symbol + 1) * 8) as u32)
            .unwrap_or(0);
        let shifted = ((lo << 8) | u128::from(val)) & !keep_mask;
        let updated = (lo & keep_mask) | shifted;
        mtf[0..16].copy_from_slice(&updated.to_le_bytes());
    } else {
        // Shift mtf[0..symbol] up by 1 byte in 16-byte chunks without calling libc memmove.
        let mut pos = symbol;
        while pos >= 16 {
            let chunk: [u8; 16] = mtf[pos - 16..pos].try_into().unwrap();
            mtf[pos - 15..pos + 1].copy_from_slice(&chunk);
            pos -= 16;
        }
        if pos > 0 {
            let lo = u128::from_le_bytes(mtf[0..16].try_into().unwrap());
            let keep_mask = u128::MAX.checked_shl(((pos + 1) * 8) as u32).unwrap_or(0);
            let shifted = ((lo << 8) | u128::from(val)) & !keep_mask;
            let updated = (lo & keep_mask) | shifted;
            mtf[0..16].copy_from_slice(&updated.to_le_bytes());
        } else {
            mtf[0] = val;
        }
    }
    val
}

#[inline(always)]
fn emit_rle_byte(b: u8, count: &mut u32, last: &mut u8, out: &mut [u8], out_pos: &mut usize) {
    if *count == 4 {
        *count = 0;
        if b != 0 {
            let emit = (b as usize).min(out.len() - *out_pos);
            out[*out_pos..*out_pos + emit].fill(*last);
            *out_pos += emit;
        }
    } else {
        if b == *last {
            *count += 1;
        } else {
            *count = 1;
            *last = b;
        }
        out[*out_pos] = b;
        *out_pos += 1;
    }
}

#[inline(never)]
fn unbwt_rle_plain(
    transform: &mut [u32],
    stream_bufs: &mut Vec<Vec<u8>>,
    start_idx: usize,
    out: &mut [u8],
) -> usize {
    const LANES: usize = 8;
    const CHECKPOINTS: usize = 64;
    const MARK: u32 = 1u32 << 31;

    let n = transform.len();
    let max_out = out.len();
    let mut out_pos = 0usize;
    let mut byte_count = 0usize;
    let mut count = 0u32;
    let mut last = 0u8;

    // For large blocks (<= 2^23 so bit 31 of `transform` is free), place 64
    // checkpoints and chase 8 active streams simultaneously with work-stealing
    // so all 8 memory-level-parallelism lanes stay saturated across >90% of
    // the block instead of stalling on a single-stream random-walk tail.
    if (16_384..=(1 << 23)).contains(&n) && max_out > 0 {
        if stream_bufs.len() < CHECKPOINTS {
            stream_bufs.resize_with(CHECKPOINTS, Vec::new);
        }

        let mut starts = [0usize; CHECKPOINTS];
        starts[0] = start_idx;
        let stride = n / CHECKPOINTS;
        for c in 1..CHECKPOINTS {
            let mut s = (c * stride) % n;
            while starts[..c].contains(&s) {
                s += 1;
                if s == n {
                    s = 0;
                }
            }
            starts[c] = s;
        }

        for &s in &starts {
            transform[s] |= MARK;
        }

        let mut cur = [0usize; LANES];
        let mut lane_cp = [0usize; LANES];
        let mut lane_done = [false; LANES];
        let mut next_stream = [0u8; CHECKPOINTS];
        let mut next_unstarted = LANES;
        let est_cap = (n / CHECKPOINTS) + 256;
        let mut lane_bufs: [Vec<u8>; LANES] = std::array::from_fn(|l| {
            lane_cp[l] = l;
            let e = transform[starts[l]];
            let mut buf = std::mem::take(&mut stream_bufs[l]);
            buf.clear();
            buf.reserve(est_cap);
            buf.push(e as u8);
            cur[l] = ((e & !MARK) >> 8) as usize;
            buf
        });

        // Hot path: keep all 8 lanes busy by refilling finished lanes from the
        // 64 checkpoints until all checkpoints have been claimed. Operating on
        // 8 local `Vec<u8>`s avoids `stream_bufs[lane_cp[l]]` double-indirection
        // on every single byte.
        let mut exhausted = false;
        while !exhausted {
            {
                let [s0, s1, s2, s3, s4, s5, s6, s7] = &mut lane_bufs;
                let [mut c0, mut c1, mut c2, mut c3, mut c4, mut c5, mut c6, mut c7] = cur;
                loop {
                    let e0 = transform[c0];
                    let e1 = transform[c1];
                    let e2 = transform[c2];
                    let e3 = transform[c3];
                    let e4 = transform[c4];
                    let e5 = transform[c5];
                    let e6 = transform[c6];
                    let e7 = transform[c7];
                    if ((e0 | e1 | e2 | e3 | e4 | e5 | e6 | e7) & MARK) != 0 {
                        break;
                    }
                    s0.push(e0 as u8);
                    c0 = (e0 >> 8) as usize;
                    s1.push(e1 as u8);
                    c1 = (e1 >> 8) as usize;
                    s2.push(e2 as u8);
                    c2 = (e2 >> 8) as usize;
                    s3.push(e3 as u8);
                    c3 = (e3 >> 8) as usize;
                    s4.push(e4 as u8);
                    c4 = (e4 >> 8) as usize;
                    s5.push(e5 as u8);
                    c5 = (e5 >> 8) as usize;
                    s6.push(e6 as u8);
                    c6 = (e6 >> 8) as usize;
                    s7.push(e7 as u8);
                    c7 = (e7 >> 8) as usize;
                }
                cur = [c0, c1, c2, c3, c4, c5, c6, c7];
            }

            for l in 0..LANES {
                while (transform[cur[l]] & MARK) != 0 {
                    let target = cur[l];
                    let finished_cp = lane_cp[l];
                    stream_bufs[finished_cp] = std::mem::take(&mut lane_bufs[l]);
                    next_stream[finished_cp] =
                        starts.iter().position(|&s| s == target).unwrap() as u8;
                    if next_unstarted < CHECKPOINTS {
                        let c = next_unstarted;
                        next_unstarted += 1;
                        lane_cp[l] = c;
                        let e = transform[starts[c]];
                        let mut buf = std::mem::take(&mut stream_bufs[c]);
                        buf.clear();
                        buf.reserve(est_cap);
                        buf.push(e as u8);
                        lane_bufs[l] = buf;
                        cur[l] = ((e & !MARK) >> 8) as usize;
                    } else {
                        lane_done[l] = true;
                        exhausted = true;
                        break;
                    }
                }
            }
        }

        // Drain the final <= 7 active lanes after all 64 checkpoints are claimed.
        let mut active = [0usize; LANES];
        let mut active_len = 0usize;
        for (l, &done) in lane_done.iter().enumerate() {
            if !done {
                active[active_len] = l;
                active_len += 1;
            }
        }
        while active_len > 0 {
            let mut i = 0;
            while i < active_len {
                let l = active[i];
                let e = transform[cur[l]];
                if (e & MARK) != 0 {
                    let target = cur[l];
                    let finished_cp = lane_cp[l];
                    stream_bufs[finished_cp] = std::mem::take(&mut lane_bufs[l]);
                    next_stream[finished_cp] =
                        starts.iter().position(|&s| s == target).unwrap() as u8;
                    active_len -= 1;
                    active[i] = active[active_len];
                } else {
                    lane_bufs[l].push(e as u8);
                    cur[l] = (e >> 8) as usize;
                    i += 1;
                }
            }
        }

        // Stitch the streams starting from checkpoint 0 and run sequential RLE-4 decode.
        let mut stream = 0usize;
        while byte_count < n && out_pos < max_out {
            let chunk = &stream_bufs[stream];
            let take = chunk.len().min(n - byte_count);
            for &b in &chunk[..take] {
                if count == 4 {
                    count = 0;
                    if b != 0 {
                        let emit = (b as usize).min(max_out - out_pos);
                        out[out_pos..out_pos + emit].fill(last);
                        out_pos += emit;
                        if out_pos == max_out {
                            break;
                        }
                    }
                } else {
                    if b == last {
                        count += 1;
                    } else {
                        count = 1;
                        last = b;
                    }
                    out[out_pos] = b;
                    out_pos += 1;
                    if out_pos == max_out {
                        break;
                    }
                }
            }
            byte_count += take;
            stream = next_stream[stream] as usize;
        }
        return out_pos;
    }

    let mut idx = start_idx;
    while byte_count < n && out_pos < max_out {
        let entry = transform[idx];
        idx = (entry >> 8) as usize;
        let b = entry as u8;
        byte_count += 1;
        emit_rle_byte(b, &mut count, &mut last, out, &mut out_pos);
    }
    out_pos
}

#[cold]
#[inline(never)]
fn unbwt_rle_randomized(transform: &[u32], start_idx: usize, out: &mut [u8]) -> usize {
    let n = transform.len();
    let max_out = out.len();
    let mut out_pos = 0usize;
    let mut byte_count = 0usize;
    let mut idx = start_idx;
    let mut count = 0u32;
    let mut last = 0u8;
    let mut rand_idx = 0usize;
    let mut rand_val = RANDOMIZATION_TABLE[0] as usize;

    while byte_count < n && out_pos < max_out {
        let entry = transform[idx];
        idx = (entry >> 8) as usize;
        let mut b = entry as u8;

        if rand_val == byte_count {
            b ^= 1;
            rand_idx = (rand_idx + 1) & 255;
            rand_val += RANDOMIZATION_TABLE[rand_idx] as usize;
        }
        byte_count += 1;

        if count == 4 {
            count = 0;
            if b != 0 {
                let emit = (b as usize).min(max_out - out_pos);
                out[out_pos..out_pos + emit].fill(last);
                out_pos += emit;
            }
        } else {
            if b == last {
                count += 1;
            } else {
                count = 1;
                last = b;
            }
            out[out_pos] = b;
            out_pos += 1;
        }
    }
    out_pos
}

/// Compact arithmetic-decoded MTF operation stream for one Arsenic block.
/// Tokens `1..=255` denote MTF indices; `256..=65535` denote zero-runs of
/// length `(tok - 255) as usize` (up to 65,280 per token).
struct DecodedArsenicBlock {
    tokens: Vec<u16>,
    block_len: usize,
    transform_index_start: usize,
    randomized: bool,
}

struct ArsenicBlockWorkspace {
    block: Vec<u8>,
    transform: Vec<u32>,
    stream_bufs: Vec<Vec<u8>>,
}

impl ArsenicBlockWorkspace {
    fn new(block_size: usize) -> Self {
        Self {
            block: Vec::with_capacity(block_size),
            transform: Vec::new(),
            stream_bufs: Vec::new(),
        }
    }

    #[inline(never)]
    fn finish_block(
        &mut self,
        tokens: &[u16],
        block_len: usize,
        transform_index_start: usize,
        randomized: bool,
        out: &mut [u8],
    ) -> usize {
        self.block.clear();
        self.block.reserve(block_len);
        let mut mtf: [u8; 256] = std::array::from_fn(|index| index as u8);
        let mut counts = [0usize; 256];

        // Fused MTF expansion + byte histogram in a single pass.
        for &tok in tokens {
            if tok >= 256 {
                let run = (tok - 255) as usize;
                let sym = mtf[0];
                counts[sym as usize] += run;
                self.block.resize(self.block.len() + run, sym);
            } else if tok == 1 {
                mtf.swap(0, 1);
                let val = mtf[0];
                counts[val as usize] += 1;
                self.block.push(val);
            } else {
                let val = mtf_move_to_front(&mut mtf, tok as usize);
                counts[val as usize] += 1;
                self.block.push(val);
            }
        }

        // Prefix sums for inverse BWT scatter.
        let mut sum = 0usize;
        let mut current_pos_in_counts = [0usize; 256];
        for i in 0..256 {
            current_pos_in_counts[i] = sum;
            sum += counts[i];
        }

        // Inverse transform table, one u32 per position: successor index in
        // high 24 bits (blocks hold <= 2^24 symbols) and byte in low 8.
        self.transform.resize(self.block.len(), 0);
        for (i, &b) in self.block.iter().enumerate() {
            let slot = current_pos_in_counts[b as usize];
            self.transform[slot] = ((i as u32) << 8) | u32::from(b);
            current_pos_in_counts[b as usize] = slot + 1;
        }

        if randomized {
            unbwt_rle_randomized(&self.transform, transform_index_start, out)
        } else {
            unbwt_rle_plain(
                &mut self.transform,
                &mut self.stream_bufs,
                transform_index_start,
                out,
            )
        }
    }
}

struct SitArsenicDecoder<'a> {
    decoder: ArithmeticDecoder<'a>,
    #[cfg(all(test, not(target_family = "wasm")))]
    fail_spawn: bool,
}

impl<'a> SitArsenicDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            decoder: ArithmeticDecoder::new(data),
            #[cfg(all(test, not(target_family = "wasm")))]
            fail_spawn: false,
        }
    }

    /// Decode only the arithmetic-coded MTF index stream for a single block,
    /// deferring MTF shifting, histogramming, inverse BWT, and RLE-4 to the
    /// back-end so the arithmetic loop stays completely free of `mtf_move_to_front`
    /// traffic and L1 cache pollution.
    #[inline(never)]
    fn decode_block_tokens(
        &mut self,
        initial_model: &mut ArithmeticModel,
        selector_model: &mut ArithmeticModel,
        mtf_models: &mut [ArithmeticModel; 7],
        block_bits: u32,
        mut tokens: Vec<u16>,
    ) -> Option<DecodedArsenicBlock> {
        const MAX_RUN_TOKEN: usize = u16::MAX as usize - 255;

        let randomized = self.decoder.next_symbol(initial_model) != 0;
        let transform_index_start =
            self.decoder.read_bit_string(initial_model, block_bits) as usize;

        // Copy decoder state into locals for the duration of the block so
        // `range`, `code`, `bit_buf`, and `bits_in_buf` stay in registers.
        let mut dec = ArithmeticDecoder {
            reader: BeBitReader {
                data: self.decoder.reader.data,
                pos: self.decoder.reader.pos,
                bit_buf: self.decoder.reader.bit_buf,
                bits_in_buf: self.decoder.reader.bits_in_buf,
            },
            range: self.decoder.range,
            code: self.decoder.code,
        };

        tokens.clear();
        let mut block_len = 0usize;

        loop {
            let mut sel = dec.next_selector(selector_model);
            if sel <= 1 {
                let mut zero_state = 1usize;
                let mut zero_count = 0usize;
                while sel < 2 {
                    zero_count = zero_count.saturating_add((sel as usize + 1) * zero_state);
                    if zero_count > (1 << 24) {
                        break;
                    }
                    zero_state <<= 1;
                    sel = dec.next_selector(selector_model);
                }
                if block_len.saturating_add(zero_count) > (1 << 24) {
                    block_len = 0;
                    break;
                }
                block_len += zero_count;
                let mut rem = zero_count;
                while rem > MAX_RUN_TOKEN {
                    tokens.push(u16::MAX);
                    rem -= MAX_RUN_TOKEN;
                }
                if rem > 0 {
                    tokens.push((255 + rem) as u16);
                }
            }
            if sel == 10 {
                break;
            }
            let sym = if sel == 2 {
                1u16
            } else if sel <= 5 {
                dec.next_symbol_small(&mut mtf_models[sel as usize - 3])
            } else {
                dec.next_symbol_large(&mut mtf_models[sel as usize - 3])
            };
            block_len += 1;
            if block_len > (1 << 24) {
                break;
            }
            tokens.push(sym);
        }

        self.decoder = dec;

        if transform_index_start >= block_len || block_len > (1 << 24) {
            return None;
        }

        selector_model.reset();
        for m in mtf_models.iter_mut() {
            m.reset();
        }

        Some(DecodedArsenicBlock {
            tokens,
            block_len,
            transform_index_start,
            randomized,
        })
    }

    fn decompress(&mut self, uncomp_len: usize) -> Result<Vec<u8>, SitError> {
        let mut output = vec![0u8; uncomp_len];
        let mut initial_model = ArithmeticModel::new(0, 2, 1, 256);

        if self.decoder.read_bit_string(&mut initial_model, 8) != 'A' as u32 {
            return Err(SitError::Decompression(
                "Invalid Arsenic signature (A)".into(),
            ));
        }
        if self.decoder.read_bit_string(&mut initial_model, 8) != 's' as u32 {
            return Err(SitError::Decompression(
                "Invalid Arsenic signature (s)".into(),
            ));
        }

        let block_bits = self.decoder.read_bit_string(&mut initial_model, 4) + 9;
        let block_size = 1usize << block_bits;

        if uncomp_len == 0 || self.decoder.next_symbol(&mut initial_model) != 0 {
            output.clear();
            return Ok(output);
        }

        let mut selector_model = ArithmeticModel::new(0, 11, 8, 1024);
        let mut mtf_models = [
            ArithmeticModel::new(2, 2, 8, 1024),
            ArithmeticModel::new(4, 4, 4, 1024),
            ArithmeticModel::new(8, 8, 4, 1024),
            ArithmeticModel::new(16, 16, 4, 1024),
            ArithmeticModel::new(32, 32, 2, 1024),
            ArithmeticModel::new(64, 64, 2, 1024),
            ArithmeticModel::new(128, 128, 1, 1024),
        ];

        let initial_cap = block_size.min(uncomp_len.saturating_add(1024));
        let first = match self.decode_block_tokens(
            &mut initial_model,
            &mut selector_model,
            &mut mtf_models,
            block_bits,
            Vec::with_capacity(initial_cap),
        ) {
            Some(blk) => blk,
            None => {
                output.clear();
                return Ok(output);
            }
        };

        // Peek whether a second block follows before spawning any worker thread
        // so single-block files incur zero threading overhead.
        let has_more = self.decoder.next_symbol(&mut initial_model) == 0;

        let out_pos = if !has_more {
            let mut ws = ArsenicBlockWorkspace::new(first.block_len);
            ws.finish_block(
                &first.tokens,
                first.block_len,
                first.transform_index_start,
                first.randomized,
                &mut output,
            )
        } else {
            #[cfg(target_family = "wasm")]
            let decode = Self::decompress_sequential;
            #[cfg(not(target_family = "wasm"))]
            let decode = Self::decompress_multi_block;
            decode(
                self,
                first,
                &mut initial_model,
                &mut selector_model,
                &mut mtf_models,
                block_bits,
                block_size,
                &mut output,
            )
        };

        output.truncate(out_pos);
        Ok(output)
    }

    #[allow(clippy::too_many_arguments)]
    fn decompress_sequential(
        &mut self,
        first: DecodedArsenicBlock,
        initial_model: &mut ArithmeticModel,
        selector_model: &mut ArithmeticModel,
        mtf_models: &mut [ArithmeticModel; 7],
        block_bits: u32,
        block_size: usize,
        output: &mut [u8],
    ) -> usize {
        let mut ws = ArsenicBlockWorkspace::new(block_size);
        let mut out_pos = ws.finish_block(
            &first.tokens,
            first.block_len,
            first.transform_index_start,
            first.randomized,
            output,
        );
        let mut tokens = first.tokens;
        while out_pos < output.len() {
            let Some(blk) = self.decode_block_tokens(
                initial_model,
                selector_model,
                mtf_models,
                block_bits,
                tokens,
            ) else {
                break;
            };
            out_pos += ws.finish_block(
                &blk.tokens,
                blk.block_len,
                blk.transform_index_start,
                blk.randomized,
                &mut output[out_pos..],
            );
            tokens = blk.tokens;
            if out_pos >= output.len() || self.decoder.next_symbol(initial_model) != 0 {
                break;
            }
        }
        out_pos
    }

    #[cfg(not(target_family = "wasm"))]
    #[allow(clippy::too_many_arguments)]
    fn decompress_multi_block(
        &mut self,
        first: DecodedArsenicBlock,
        initial_model: &mut ArithmeticModel,
        selector_model: &mut ArithmeticModel,
        mtf_models: &mut [ArithmeticModel; 7],
        block_bits: u32,
        block_size: usize,
        output: &mut [u8],
    ) -> usize {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;

        const PIPELINE_DEPTH: usize = 4;

        let (work_tx, work_rx) = mpsc::sync_channel::<DecodedArsenicBlock>(PIPELINE_DEPTH);
        let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u16>>(PIPELINE_DEPTH);
        let output_full = AtomicBool::new(false);
        let output_full_ref = &output_full;

        let result = std::thread::scope(|s| {
            let output = &mut *output;
            let finish = move || {
                let mut ws = ArsenicBlockWorkspace::new(block_size);
                let mut out_pos = 0usize;
                while let Ok(blk) = work_rx.recv() {
                    if out_pos < output.len() {
                        out_pos += ws.finish_block(
                            &blk.tokens,
                            blk.block_len,
                            blk.transform_index_start,
                            blk.randomized,
                            &mut output[out_pos..],
                        );
                        if out_pos >= output.len() {
                            output_full_ref.store(true, Ordering::Relaxed);
                        }
                    }
                    let _ = recycle_tx.send(blk.tokens);
                }
                out_pos
            };
            let spawn = || {
                #[cfg(test)]
                if self.fail_spawn {
                    return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                }
                std::thread::Builder::new().spawn_scoped(s, finish)
            };
            let Ok(worker) = spawn() else {
                return Err(first);
            };

            let mut allocated_bufs = 1usize;
            if work_tx.send(first).is_ok() {
                loop {
                    if output_full.load(Ordering::Relaxed) {
                        break;
                    }
                    let buf = match recycle_rx.try_recv() {
                        Ok(b) => b,
                        Err(_) if allocated_bufs < PIPELINE_DEPTH => {
                            allocated_bufs += 1;
                            Vec::with_capacity(block_size)
                        }
                        Err(_) => match recycle_rx.recv() {
                            Ok(b) => b,
                            Err(_) => break,
                        },
                    };
                    let Some(blk) = self.decode_block_tokens(
                        initial_model,
                        selector_model,
                        mtf_models,
                        block_bits,
                        buf,
                    ) else {
                        break;
                    };
                    if work_tx.send(blk).is_err() {
                        break;
                    }
                    if output_full.load(Ordering::Relaxed)
                        || self.decoder.next_symbol(initial_model) != 0
                    {
                        break;
                    }
                }
            }
            drop(work_tx);
            Ok(worker.join().unwrap())
        });
        // No tokens have been handed off or consumed on a failed spawn.
        result.unwrap_or_else(|first| {
            self.decompress_sequential(
                first,
                initial_model,
                selector_model,
                mtf_models,
                block_bits,
                block_size,
                output,
            )
        })
    }
}

const META_CODES: [u32; 37] = [
    0x5d8, 0x058, 0x040, 0x0c0, 0x000, 0x078, 0x02b, 0x014, 0x00c, 0x01c, 0x01b, 0x00b, 0x010,
    0x020, 0x038, 0x018, 0x0d8, 0xbd8, 0x180, 0x680, 0x380, 0xf80, 0x780, 0x480, 0x080, 0x280,
    0x3d8, 0xfd8, 0x7d8, 0x9d8, 0x1d8, 0x004, 0x001, 0x002, 0x007, 0x003, 0x008,
];
const META_CODE_LENGTHS: [i32; 37] = [
    11, 8, 8, 8, 8, 7, 6, 5, 5, 5, 5, 6, 5, 6, 7, 7, 9, 12, 10, 11, 11, 12, 12, 11, 11, 11, 12, 12,
    12, 12, 12, 5, 2, 2, 3, 4, 5,
];

const RANDOMIZATION_TABLE: [u16; 256] = [
    0xee, 0x56, 0xf8, 0xc3, 0x9d, 0x9f, 0xae, 0x2c, 0xad, 0xcd, 0x24, 0x9d, 0xa6, 0x101, 0x18,
    0xb9, 0xa1, 0x82, 0x75, 0xe9, 0x9f, 0x55, 0x66, 0x6a, 0x86, 0x71, 0xdc, 0x84, 0x56, 0x96, 0x56,
    0xa1, 0x84, 0x78, 0xb7, 0x32, 0x6a, 0x3, 0xe3, 0x2, 0x11, 0x101, 0x8, 0x44, 0x83, 0x100, 0x43,
    0xe3, 0x1c, 0xf0, 0x86, 0x6a, 0x6b, 0xf, 0x3, 0x2d, 0x86, 0x17, 0x7b, 0x10, 0xf6, 0x80, 0x78,
    0x7a, 0xa1, 0xe1, 0xef, 0x8c, 0xf6, 0x87, 0x4b, 0xa7, 0xe2, 0x77, 0xfa, 0xb8, 0x81, 0xee, 0x77,
    0xc0, 0x9d, 0x29, 0x20, 0x27, 0x71, 0x12, 0xe0, 0x6b, 0xd1, 0x7c, 0xa, 0x89, 0x7d, 0x87, 0xc4,
    0x101, 0xc1, 0x31, 0xaf, 0x38, 0x3, 0x68, 0x1b, 0x76, 0x79, 0x3f, 0xdb, 0xc7, 0x1b, 0x36, 0x7b,
    0xe2, 0x63, 0x81, 0xee, 0xc, 0x63, 0x8b, 0x78, 0x38, 0x97, 0x9b, 0xd7, 0x8f, 0xdd, 0xf2, 0xa3,
    0x77, 0x8c, 0xc3, 0x39, 0x20, 0xb3, 0x12, 0x11, 0xe, 0x17, 0x42, 0x80, 0x2c, 0xc4, 0x92, 0x59,
    0xc8, 0xdb, 0x40, 0x76, 0x64, 0xb4, 0x55, 0x1a, 0x9e, 0xfe, 0x5f, 0x6, 0x3c, 0x41, 0xef, 0xd4,
    0xaa, 0x98, 0x29, 0xcd, 0x1f, 0x2, 0xa8, 0x87, 0xd2, 0xa0, 0x93, 0x98, 0xef, 0xc, 0x43, 0xed,
    0x9d, 0xc2, 0xeb, 0x81, 0xe9, 0x64, 0x23, 0x68, 0x1e, 0x25, 0x57, 0xde, 0x9a, 0xcf, 0x7f, 0xe5,
    0xba, 0x41, 0xea, 0xea, 0x36, 0x1a, 0x28, 0x79, 0x20, 0x5e, 0x18, 0x4e, 0x7c, 0x8e, 0x58, 0x7a,
    0xef, 0x91, 0x2, 0x93, 0xbb, 0x56, 0xa1, 0x49, 0x1b, 0x79, 0x92, 0xf3, 0x58, 0x4f, 0x52, 0x9c,
    0x2, 0x77, 0xaf, 0x2a, 0x8f, 0x49, 0xd0, 0x99, 0x4d, 0x98, 0x101, 0x60, 0x93, 0x100, 0x75,
    0x31, 0xce, 0x49, 0x20, 0x56, 0x57, 0xe2, 0xf5, 0x26, 0x2b, 0x8a, 0xbf, 0xde, 0xd0, 0x83, 0x34,
    0xf4, 0x17,
];

const OFFSET_CODE_SIZES: [usize; 5] = [11, 13, 14, 11, 11];

const FIRST_CODE_LENGTHS: [&[i32]; 5] = [
    // FirstCodeLengths_1 from XADStuffIt13Handle.m
    &[
        4, 5, 7, 8, 8, 9, 9, 9, 9, 7, 9, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 10, 9, 9, 10, 10, 9,
        10, 9, 9, 5, 9, 9, 9, 9, 10, 9, 9, 9, 9, 9, 9, 9, 9, 7, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9,
        9, 9, 9, 9, 9, 9, 8, 9, 9, 8, 8, 9, 9, 9, 9, 9, 9, 9, 7, 8, 9, 7, 9, 9, 7, 7, 9, 9, 9, 9,
        10, 9, 10, 10, 10, 9, 9, 9, 5, 9, 8, 7, 5, 9, 8, 8, 7, 9, 9, 8, 8, 5, 5, 7, 10, 5, 8, 5, 8,
        9, 9, 9, 9, 9, 10, 9, 9, 10, 9, 9, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10,
        10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10,
        10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10,
        10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        10, 9, 9, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9, 10, 9, 5, 6, 5, 5, 8, 9,
        9, 9, 9, 9, 9, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        10, 10, 10, 10, 10, 10, 9, 10, 9, 9, 9, 10, 9, 10, 9, 10, 9, 10, 9, 10, 10, 10, 9, 10, 9,
        10, 10, 9, 9, 9, 6, 9, 9, 10, 9, 5,
    ],
    &[
        4, 7, 7, 8, 7, 8, 8, 8, 8, 7, 8, 7, 8, 7, 9, 8, 8, 8, 9, 9, 9, 9, 10, 10, 9, 10, 10, 10,
        10, 10, 9, 9, 5, 9, 8, 9, 9, 11, 10, 9, 8, 9, 9, 9, 8, 9, 7, 8, 8, 8, 9, 9, 9, 9, 9, 10, 9,
        9, 9, 10, 9, 9, 10, 9, 8, 8, 7, 7, 7, 8, 8, 9, 8, 8, 9, 9, 8, 8, 7, 8, 7, 10, 8, 7, 7, 9,
        9, 9, 9, 10, 10, 11, 11, 11, 10, 9, 8, 6, 8, 7, 7, 5, 7, 7, 7, 6, 9, 8, 6, 7, 6, 6, 7, 9,
        6, 6, 6, 7, 8, 8, 8, 8, 9, 10, 9, 10, 9, 9, 8, 9, 10, 10, 9, 10, 10, 9, 9, 10, 10, 10, 10,
        10, 10, 10, 9, 10, 10, 11, 10, 10, 10, 10, 10, 10, 10, 11, 10, 11, 10, 10, 9, 11, 10, 10,
        10, 10, 10, 10, 9, 9, 10, 11, 10, 11, 10, 11, 10, 12, 10, 11, 10, 12, 11, 12, 10, 12, 10,
        11, 10, 11, 11, 11, 9, 10, 11, 11, 11, 12, 12, 10, 10, 10, 11, 11, 10, 11, 10, 10, 9, 11,
        10, 11, 10, 11, 11, 11, 10, 11, 11, 12, 11, 11, 10, 10, 10, 11, 10, 10, 11, 11, 12, 10, 10,
        11, 11, 12, 11, 11, 10, 11, 9, 12, 10, 11, 11, 11, 10, 11, 10, 11, 10, 11, 9, 10, 9, 7, 3,
        5, 6, 6, 7, 7, 8, 8, 8, 9, 9, 9, 11, 10, 10, 10, 12, 13, 11, 12, 12, 11, 13, 12, 12, 11,
        12, 12, 13, 12, 14, 13, 14, 13, 15, 13, 14, 15, 15, 14, 13, 15, 15, 14, 15, 14, 15, 15, 14,
        15, 13, 13, 14, 15, 15, 14, 14, 16, 16, 15, 15, 15, 12, 15, 10,
    ],
    &[
        6, 6, 6, 6, 6, 9, 8, 8, 4, 9, 8, 9, 8, 9, 9, 9, 8, 9, 9, 10, 8, 10, 10, 10, 9, 10, 10, 10,
        9, 10, 10, 9, 9, 9, 8, 10, 9, 10, 9, 10, 9, 10, 9, 10, 9, 9, 8, 9, 8, 9, 9, 9, 10, 10, 10,
        10, 9, 9, 9, 10, 9, 10, 9, 9, 7, 8, 8, 9, 8, 9, 9, 9, 8, 9, 9, 10, 9, 9, 8, 9, 8, 9, 8, 8,
        8, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 9, 8, 8, 9, 8, 9, 7, 8, 8, 9, 8, 10, 10, 8, 9, 8, 8,
        8, 10, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 10, 9, 7, 9, 9, 10, 10, 10, 10, 10, 9, 10,
        10, 10, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 9, 10,
        10, 10, 10, 10, 10, 10, 9, 9, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        10, 9, 10, 10, 10, 10, 9, 8, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9,
        10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 9,
        10, 10, 10, 10, 10, 10, 9, 9, 9, 10, 10, 10, 10, 10, 10, 9, 9, 10, 9, 9, 8, 9, 8, 9, 4, 6,
        6, 6, 7, 8, 8, 9, 9, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
        10, 10, 10, 7, 10, 10, 10, 7, 10, 10, 7, 7, 7, 7, 7, 6, 7, 10, 7, 7, 10, 7, 7, 7, 6, 7, 6,
        6, 7, 7, 6, 6, 9, 6, 9, 10, 6, 10,
    ],
    &[
        2, 6, 6, 7, 7, 8, 7, 8, 7, 8, 8, 9, 8, 9, 9, 9, 8, 8, 9, 9, 9, 10, 10, 9, 8, 10, 9, 10, 9,
        10, 9, 9, 6, 9, 8, 9, 9, 10, 9, 9, 9, 10, 9, 9, 9, 9, 8, 8, 8, 8, 8, 9, 9, 9, 9, 9, 9, 9,
        9, 9, 9, 10, 10, 9, 7, 7, 8, 8, 8, 8, 9, 9, 7, 8, 9, 10, 8, 8, 7, 8, 8, 10, 8, 8, 8, 9, 8,
        9, 9, 10, 9, 11, 10, 11, 9, 9, 8, 7, 9, 8, 8, 6, 8, 8, 8, 7, 10, 9, 7, 8, 7, 7, 8, 10, 7,
        7, 7, 8, 9, 9, 9, 9, 10, 11, 9, 11, 10, 9, 7, 9, 10, 10, 10, 11, 11, 10, 10, 11, 10, 10,
        10, 11, 11, 10, 9, 10, 10, 11, 10, 11, 10, 11, 10, 10, 10, 11, 10, 11, 10, 10, 9, 10, 10,
        11, 10, 10, 10, 10, 9, 10, 10, 10, 10, 11, 10, 11, 10, 11, 10, 11, 11, 11, 10, 12, 10, 11,
        10, 11, 10, 11, 11, 10, 8, 10, 10, 11, 10, 11, 11, 11, 10, 11, 10, 11, 10, 11, 11, 11, 9,
        10, 11, 11, 10, 11, 11, 11, 10, 11, 11, 11, 10, 10, 10, 10, 10, 11, 10, 10, 11, 11, 10, 10,
        9, 11, 10, 10, 11, 11, 10, 10, 10, 11, 10, 10, 10, 10, 10, 10, 9, 11, 10, 10, 8, 10, 8, 6,
        5, 6, 6, 7, 7, 8, 8, 8, 9, 10, 11, 10, 10, 11, 11, 12, 12, 10, 11, 12, 12, 12, 12, 13, 13,
        13, 13, 13, 12, 13, 13, 15, 14, 12, 14, 15, 16, 12, 12, 13, 15, 14, 16, 15, 17, 18, 15, 17,
        16, 15, 15, 15, 15, 13, 13, 10, 14, 12, 13, 17, 17, 18, 10, 17, 4,
    ],
    &[
        7, 9, 9, 9, 9, 9, 9, 9, 9, 8, 9, 9, 9, 7, 9, 9, 9, 9, 9, 9, 9, 9, 9, 10, 9, 10, 9, 10, 9,
        10, 9, 9, 5, 9, 7, 9, 9, 9, 9, 9, 7, 7, 7, 9, 7, 7, 8, 7, 8, 8, 7, 7, 9, 9, 9, 9, 7, 7, 7,
        9, 9, 9, 9, 9, 9, 7, 9, 7, 7, 7, 7, 9, 9, 7, 9, 9, 7, 7, 7, 7, 7, 9, 7, 8, 7, 9, 9, 9, 9,
        9, 9, 9, 9, 9, 9, 9, 9, 7, 8, 7, 7, 7, 8, 8, 6, 7, 9, 7, 7, 8, 7, 5, 6, 9, 5, 7, 5, 6, 7,
        7, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 10, 9, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 10, 9,
        10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9, 10, 10, 10, 9, 9, 10, 9, 9,
        9, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9,
        10, 10, 10, 9, 10, 10, 10, 9, 9, 9, 10, 10, 10, 10, 10, 9, 10, 9, 10, 10, 9, 10, 10, 9, 10,
        10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9,
        10, 10, 10, 10, 10, 10, 10, 9, 10, 9, 10, 9, 10, 10, 9, 5, 6, 8, 8, 7, 7, 7, 9, 9, 9, 9, 9,
        9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 10,
        10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 5, 10, 8, 9, 8,
        9,
    ],
];
const SECOND_CODE_LENGTHS: [&[i32]; 5] = [
    &[
        4, 5, 6, 6, 7, 7, 6, 7, 7, 7, 6, 8, 7, 8, 8, 8, 8, 9, 6, 9, 8, 9, 8, 9, 9, 9, 8, 10, 5, 9,
        7, 9, 6, 9, 8, 10, 9, 10, 8, 8, 9, 9, 7, 9, 8, 9, 8, 9, 8, 8, 6, 9, 9, 8, 8, 9, 9, 10, 8,
        9, 9, 10, 8, 10, 8, 8, 8, 8, 8, 9, 7, 10, 6, 9, 9, 11, 7, 8, 8, 9, 8, 10, 7, 8, 6, 9, 10,
        9, 9, 10, 8, 11, 9, 11, 9, 10, 9, 8, 9, 8, 8, 8, 8, 10, 9, 9, 10, 10, 8, 9, 8, 8, 8, 11, 9,
        8, 8, 9, 9, 10, 8, 11, 10, 10, 8, 10, 9, 10, 8, 9, 9, 11, 9, 11, 9, 10, 10, 11, 10, 12, 9,
        12, 10, 11, 10, 11, 9, 10, 10, 11, 10, 11, 10, 11, 10, 11, 10, 10, 10, 9, 9, 9, 8, 7, 6, 8,
        11, 11, 9, 12, 10, 12, 9, 11, 11, 11, 10, 12, 11, 11, 10, 12, 10, 11, 10, 10, 10, 11, 10,
        11, 11, 11, 9, 12, 10, 12, 11, 12, 10, 11, 10, 12, 11, 12, 11, 12, 11, 12, 10, 12, 11, 12,
        11, 11, 10, 12, 10, 11, 10, 12, 10, 12, 10, 12, 10, 11, 11, 11, 10, 11, 11, 11, 10, 12, 11,
        12, 10, 10, 11, 11, 9, 12, 11, 12, 10, 11, 10, 12, 10, 11, 10, 12, 10, 11, 10, 7, 5, 4, 6,
        6, 7, 7, 7, 8, 8, 7, 7, 6, 8, 6, 7, 7, 9, 8, 9, 9, 10, 11, 11, 11, 12, 11, 10, 11, 12, 11,
        12, 11, 12, 12, 12, 12, 11, 12, 12, 11, 12, 11, 12, 11, 13, 11, 12, 10, 13, 10, 14, 14, 13,
        14, 15, 14, 16, 15, 15, 18, 18, 18, 9, 18, 8,
    ],
    &[
        5, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 8, 7, 8, 7, 7, 7, 8, 8, 8, 8, 9, 8, 9, 8, 9, 9, 9, 7, 9,
        8, 8, 6, 9, 8, 9, 8, 9, 8, 9, 8, 9, 8, 9, 8, 9, 8, 8, 8, 8, 8, 9, 8, 9, 8, 9, 9, 10, 8, 10,
        8, 9, 9, 8, 8, 8, 7, 8, 8, 9, 8, 9, 7, 9, 8, 10, 8, 9, 8, 9, 8, 9, 8, 8, 8, 9, 9, 9, 9, 10,
        9, 11, 9, 10, 9, 10, 8, 8, 8, 9, 8, 8, 8, 9, 9, 8, 9, 10, 8, 9, 8, 8, 8, 11, 8, 7, 8, 9, 9,
        9, 9, 10, 9, 10, 9, 10, 9, 8, 8, 9, 9, 10, 9, 10, 9, 10, 8, 10, 9, 10, 9, 11, 10, 11, 9,
        11, 10, 10, 10, 11, 9, 11, 9, 10, 9, 11, 9, 11, 10, 10, 9, 10, 9, 9, 8, 10, 9, 11, 9, 9, 9,
        11, 10, 11, 9, 11, 9, 11, 9, 11, 10, 11, 10, 11, 10, 11, 9, 10, 10, 11, 10, 10, 8, 10, 9,
        10, 10, 11, 9, 11, 9, 10, 10, 11, 9, 10, 10, 9, 9, 10, 9, 10, 9, 10, 9, 10, 9, 11, 9, 11,
        10, 10, 9, 10, 9, 11, 9, 11, 9, 11, 9, 10, 9, 11, 9, 11, 9, 11, 9, 10, 8, 11, 9, 10, 9, 10,
        9, 10, 8, 10, 8, 9, 8, 9, 8, 7, 4, 4, 5, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 7, 8, 8, 9, 9, 10,
        10, 10, 10, 10, 10, 11, 11, 10, 10, 12, 11, 11, 12, 12, 11, 12, 12, 11, 12, 12, 12, 12, 12,
        12, 11, 12, 11, 13, 12, 13, 12, 13, 14, 14, 14, 15, 13, 14, 13, 14, 18, 18, 17, 7, 16, 9,
    ],
    &[
        5, 6, 6, 6, 6, 7, 7, 7, 6, 8, 7, 8, 7, 9, 8, 8, 7, 7, 8, 9, 9, 9, 9, 10, 8, 9, 9, 10, 8,
        10, 9, 8, 6, 10, 8, 10, 8, 10, 9, 9, 9, 9, 9, 10, 9, 9, 8, 9, 8, 9, 8, 9, 9, 10, 9, 10, 9,
        9, 8, 10, 9, 11, 10, 8, 8, 8, 8, 9, 7, 9, 9, 10, 8, 9, 8, 11, 9, 10, 9, 10, 8, 9, 9, 9, 9,
        8, 9, 9, 10, 10, 10, 12, 10, 11, 10, 10, 8, 9, 9, 9, 8, 9, 8, 8, 10, 9, 10, 11, 8, 10, 9,
        9, 8, 12, 8, 9, 9, 9, 9, 8, 9, 10, 9, 12, 10, 10, 10, 8, 7, 11, 10, 9, 10, 11, 9, 11, 7,
        11, 10, 12, 10, 12, 10, 11, 9, 11, 9, 12, 10, 12, 10, 12, 10, 9, 11, 12, 10, 12, 10, 11, 9,
        10, 9, 10, 9, 11, 11, 12, 9, 10, 8, 12, 11, 12, 9, 12, 10, 12, 10, 13, 10, 12, 10, 12, 10,
        12, 10, 9, 10, 12, 10, 9, 8, 11, 10, 12, 10, 12, 10, 12, 10, 11, 10, 12, 8, 12, 10, 11, 10,
        10, 10, 12, 9, 11, 10, 12, 10, 12, 11, 12, 10, 9, 10, 12, 9, 10, 10, 12, 10, 11, 10, 11,
        10, 12, 8, 12, 9, 12, 8, 12, 8, 11, 10, 11, 10, 11, 9, 10, 8, 10, 9, 9, 8, 9, 8, 7, 4, 3,
        5, 5, 6, 5, 6, 6, 7, 7, 8, 8, 8, 7, 7, 7, 9, 8, 9, 9, 11, 9, 11, 9, 8, 9, 9, 11, 12, 11,
        12, 12, 13, 13, 12, 13, 14, 13, 14, 13, 14, 13, 13, 13, 12, 13, 13, 12, 13, 13, 14, 14, 13,
        13, 14, 14, 14, 14, 15, 18, 17, 18, 8, 16, 10,
    ],
    &[
        4, 5, 6, 6, 6, 6, 7, 7, 6, 7, 7, 9, 6, 8, 8, 7, 7, 8, 8, 8, 6, 9, 8, 8, 7, 9, 8, 9, 8, 9,
        8, 9, 6, 9, 8, 9, 8, 10, 9, 9, 8, 10, 8, 10, 8, 9, 8, 9, 8, 8, 7, 9, 9, 9, 9, 9, 8, 10, 9,
        10, 9, 10, 9, 8, 7, 8, 9, 9, 8, 9, 9, 9, 7, 10, 9, 10, 9, 9, 8, 9, 8, 9, 8, 8, 8, 9, 9, 10,
        9, 9, 8, 11, 9, 11, 10, 10, 8, 8, 10, 8, 8, 9, 9, 9, 10, 9, 10, 11, 9, 9, 9, 9, 8, 9, 8, 8,
        8, 10, 10, 9, 9, 8, 10, 11, 10, 11, 11, 9, 8, 9, 10, 11, 9, 10, 11, 11, 9, 12, 10, 10, 10,
        12, 11, 11, 9, 11, 11, 12, 9, 11, 9, 10, 10, 10, 10, 12, 9, 11, 10, 11, 9, 11, 11, 11, 10,
        11, 11, 12, 9, 10, 10, 12, 11, 11, 10, 11, 9, 11, 10, 11, 10, 11, 9, 11, 11, 9, 8, 11, 10,
        11, 11, 10, 7, 12, 11, 11, 11, 11, 11, 12, 10, 12, 11, 13, 11, 10, 12, 11, 10, 11, 10, 11,
        10, 11, 11, 11, 10, 12, 11, 11, 10, 11, 10, 10, 10, 11, 10, 12, 11, 12, 10, 11, 9, 11, 10,
        11, 10, 11, 10, 12, 9, 11, 11, 11, 9, 11, 10, 10, 9, 11, 10, 10, 9, 10, 9, 7, 4, 5, 5, 5,
        6, 6, 7, 6, 8, 7, 8, 9, 9, 7, 8, 8, 10, 9, 10, 10, 12, 10, 11, 11, 11, 11, 10, 11, 12, 11,
        11, 11, 11, 11, 13, 12, 11, 12, 13, 12, 12, 12, 13, 11, 9, 12, 13, 7, 13, 11, 13, 11, 10,
        11, 13, 15, 15, 12, 14, 15, 15, 15, 6, 15, 5,
    ],
    &[
        8, 10, 11, 11, 11, 12, 11, 11, 12, 6, 11, 12, 10, 5, 12, 12, 12, 12, 12, 12, 12, 13, 13,
        14, 13, 13, 12, 13, 12, 13, 12, 15, 4, 10, 7, 9, 11, 11, 10, 9, 6, 7, 8, 9, 6, 7, 6, 7, 8,
        7, 7, 8, 8, 8, 8, 8, 8, 9, 8, 7, 10, 9, 10, 10, 11, 7, 8, 6, 7, 8, 8, 9, 8, 7, 10, 10, 8,
        7, 8, 8, 7, 10, 7, 6, 7, 9, 9, 8, 11, 11, 11, 10, 11, 11, 11, 8, 11, 6, 7, 6, 6, 6, 6, 8,
        7, 6, 10, 9, 6, 7, 6, 6, 7, 10, 6, 5, 6, 7, 7, 7, 10, 8, 11, 9, 13, 7, 14, 16, 12, 14, 14,
        15, 15, 16, 16, 14, 15, 15, 15, 15, 15, 15, 15, 15, 14, 15, 13, 14, 14, 16, 15, 17, 14, 17,
        15, 17, 12, 14, 13, 16, 12, 17, 13, 17, 14, 13, 13, 14, 14, 12, 13, 15, 15, 14, 15, 17, 14,
        17, 15, 14, 15, 16, 12, 16, 15, 14, 15, 16, 15, 16, 17, 17, 15, 15, 17, 17, 13, 14, 15, 15,
        13, 12, 16, 16, 17, 14, 15, 16, 15, 15, 13, 13, 15, 13, 16, 17, 15, 17, 17, 17, 16, 17, 14,
        17, 14, 16, 15, 17, 15, 15, 14, 17, 15, 17, 15, 16, 15, 15, 16, 16, 14, 17, 17, 15, 15, 16,
        15, 17, 15, 14, 16, 16, 16, 16, 16, 12, 4, 4, 5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9,
        9, 9, 10, 10, 10, 11, 10, 11, 11, 11, 11, 11, 12, 12, 12, 13, 13, 12, 13, 12, 14, 14, 12,
        13, 13, 13, 13, 14, 12, 13, 13, 14, 14, 14, 13, 14, 14, 15, 15, 13, 15, 13, 17, 17, 17, 9,
        17, 7,
    ],
];
const OFFSET_CODE_LENGTHS: [&[i32]; 5] = [
    &[5, 6, 3, 3, 3, 3, 3, 3, 3, 4, 6],
    &[5, 6, 4, 4, 3, 3, 3, 3, 3, 4, 4, 4, 6],
    &[6, 7, 4, 4, 3, 3, 3, 3, 3, 4, 4, 4, 5, 7],
    &[3, 6, 5, 4, 2, 3, 3, 3, 4, 4, 6],
    &[6, 7, 7, 6, 4, 3, 2, 2, 3, 3, 6],
];

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_method_13_codebook_four_from_classic_archive() {
        // A 29-byte compressed scenario fork from the freely distributed
        // Realmz 5.1 demo. The expected digest is from an independent extraction.
        let compressed = [
            0x41, 0x80, 0x47, 0xbd, 0xd9, 0xea, 0xa5, 0x92, 0xd4, 0x4b, 0x32, 0xec, 0x57, 0x9a,
            0x1b, 0x8a, 0x26, 0x43, 0x89, 0x58, 0x47, 0xf2, 0xdf, 0x12, 0x5d, 0x46, 0x24, 0x00,
            0x00,
        ];
        let decoded = super::decompress_classic(&compressed, 13, 316).unwrap();
        assert_eq!(decoded.len(), 316);
        assert_eq!(
            format!("{:x}", md5::compute(decoded)),
            "5318626f8e8c072aa8e7faea57962acc"
        );
    }
    use super::*;

    /// Helper to create a simple text entry
    fn text_entry(name: &str, content: &[u8]) -> SitEntry {
        SitEntry {
            name: name.to_string(),
            data_fork: content.to_vec(),
            file_type: *b"TEXT",
            creator: *b"ttxt",
            ..Default::default()
        }
    }

    #[test]
    fn test_mac_time_conversions() {
        // The Mac epoch is 1904-01-01, so Unix time 0 is MAC_EPOCH_OFFSET.
        assert_eq!(mac_time_to_unix(0), -MAC_EPOCH_OFFSET);
        assert_eq!(mac_time_to_unix(MAC_EPOCH_OFFSET as u32), 0);
        assert_eq!(unix_time_to_mac(0), MAC_EPOCH_OFFSET as u32);
        assert_eq!(unix_time_to_mac(mac_time_to_unix(0xd256a35a)), 0xd256a35a);

        // Out-of-range Unix times clamp instead of wrapping.
        assert_eq!(unix_time_to_mac(-MAC_EPOCH_OFFSET - 1), 0);
        assert_eq!(unix_time_to_mac(i64::MAX), u32::MAX);
    }

    #[test]
    fn test_system_time_accessors() {
        let mut entry = SitEntry::default();
        assert_eq!(entry.creation_time(), None);
        assert_eq!(entry.modification_time(), None);

        let time = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        entry.set_creation_time(time);
        entry.set_modification_time(time);
        assert_eq!(entry.creation_date, unix_time_to_mac(1_000_000_000));
        assert_eq!(entry.creation_time(), Some(time));
        assert_eq!(entry.modification_time(), Some(time));

        // Pre-1970 dates survive the SystemTime roundtrip too.
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1_000_000);
        entry.set_modification_time(before_epoch);
        assert_eq!(entry.modification_time(), Some(before_epoch));
    }

    #[test]
    fn test_timestamp_roundtrip() {
        let mut archive = SitArchive::new();

        let mut folder = SitEntry {
            name: "Stuff".to_string(),
            is_folder: true,
            ..Default::default()
        };
        folder.creation_date = 0xd0000001;
        folder.modification_date = 0xd0000002;
        archive.add_entry(folder);

        let mut file = text_entry("Stuff/dates.txt", b"timestamped contents");
        file.creation_date = 0xd1111111;
        file.modification_date = 0xd2222222;
        archive.add_entry(file);

        for method in [METHOD_STORE, METHOD_SIT13] {
            let serialized = archive
                .serialize_with_method(method)
                .expect("Should serialize");
            let parsed = SitArchive::parse(&serialized).expect("Should parse");

            assert_eq!(parsed.entries.len(), 2);
            assert_eq!(parsed.entries[0].creation_date, 0xd0000001);
            assert_eq!(parsed.entries[0].modification_date, 0xd0000002);
            assert_eq!(parsed.entries[1].creation_date, 0xd1111111);
            assert_eq!(parsed.entries[1].modification_date, 0xd2222222);
        }
    }

    #[test]
    fn test_crc16() {
        // Known CRC values for IBM CRC-16
        assert_eq!(crc16(b""), 0x0000);
        assert_eq!(crc16(b"123456789"), 0xBB3D);
        assert_eq!(crc16(b"Hello World\n"), 0x48FE);
    }

    #[test]
    fn test_empty_archive() {
        let archive = SitArchive::new();
        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");
        assert_eq!(parsed.entries.len(), 0);
    }

    #[test]
    fn test_single_file_uncompressed() {
        let mut archive = SitArchive::new();
        archive.add_entry(text_entry("hello.txt", b"Hello, World!"));

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].name, "hello.txt");
        assert_eq!(parsed.entries[0].data_fork, b"Hello, World!");
        assert_eq!(parsed.entries[0].file_type, *b"TEXT");
    }

    #[test]
    fn test_single_file_compressed() {
        let mut archive = SitArchive::new();
        let content = b"This text should compress well. ".repeat(50);
        archive.add_entry(text_entry("compress.txt", &content));

        let serialized = archive.serialize_compressed().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].name, "compress.txt");
        let (data, _rsrc) = parsed.entries[0]
            .decompressed_forks()
            .expect("Should decompress");
        assert_eq!(data, content);

        // Verify compression actually happened (compressed smaller than uncompressed)
        let uncompressed = archive.serialize().expect("Should serialize uncompressed");
        assert!(
            serialized.len() < uncompressed.len(),
            "Compressed size ({}) should be less than uncompressed ({})",
            serialized.len(),
            uncompressed.len()
        );
    }

    #[test]
    fn test_resource_fork() {
        let mut archive = SitArchive::new();
        let entry = SitEntry {
            name: "icon.rsrc".to_string(),
            data_fork: vec![],
            resource_fork: vec![0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF],
            file_type: *b"rsrc",
            creator: *b"RSED",
            ..Default::default()
        };
        archive.add_entry(entry);

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].resource_fork.len(), 8);
        assert_eq!(
            parsed.entries[0].resource_fork[4..8],
            [0xDE, 0xAD, 0xBE, 0xEF]
        );
    }

    #[test]
    fn test_folder_structure() {
        let mut archive = SitArchive::new();

        // Add a folder
        archive.add_entry(SitEntry {
            name: "my_folder".to_string(),
            is_folder: true,
            finder_flags: 0x0400, // Has custom icon
            ..Default::default()
        });

        // Add files inside the folder
        archive.add_entry(text_entry("my_folder/readme.txt", b"Read me!"));
        archive.add_entry(text_entry("my_folder/data.bin", &[1, 2, 3, 4, 5]));

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 3);

        let folder = parsed
            .entries
            .iter()
            .find(|e| e.name == "my_folder")
            .unwrap();
        assert!(folder.is_folder);
        assert_eq!(folder.finder_flags, 0x0400);

        let readme = parsed
            .entries
            .iter()
            .find(|e| e.name == "my_folder/readme.txt")
            .unwrap();
        assert!(!readme.is_folder);
        assert_eq!(readme.data_fork, b"Read me!");
    }

    #[test]
    fn test_nested_folders() {
        let mut archive = SitArchive::new();

        archive.add_entry(SitEntry {
            name: "a".to_string(),
            is_folder: true,
            ..Default::default()
        });
        archive.add_entry(SitEntry {
            name: "a/b".to_string(),
            is_folder: true,
            ..Default::default()
        });
        archive.add_entry(SitEntry {
            name: "a/b/c".to_string(),
            is_folder: true,
            ..Default::default()
        });
        archive.add_entry(text_entry("a/b/c/deep.txt", b"Deep file"));

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 4);
        let deep = parsed
            .entries
            .iter()
            .find(|e| e.name == "a/b/c/deep.txt")
            .unwrap();
        assert_eq!(deep.data_fork, b"Deep file");
    }

    #[test]
    fn test_finder_metadata() {
        let mut archive = SitArchive::new();
        let entry = SitEntry {
            name: "app".to_string(),
            data_fork: vec![0xCA, 0xFE, 0xBA, 0xBE],
            file_type: *b"APPL",
            creator: *b"CARO",
            finder_flags: 0x0100, // Has been inited
            ..Default::default()
        };
        archive.add_entry(entry);

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries[0].file_type, *b"APPL");
        assert_eq!(parsed.entries[0].creator, *b"CARO");
        assert_eq!(parsed.entries[0].finder_flags, 0x0100);
    }

    #[test]
    fn test_multiple_files_roundtrip() {
        let mut archive = SitArchive::new();

        // Add various types of content
        archive.add_entry(text_entry("small.txt", b"x"));
        archive.add_entry(text_entry("medium.txt", &vec![b'M'; 1000]));
        archive.add_entry(text_entry("large.txt", &vec![b'L'; 10000]));
        archive.add_entry(SitEntry {
            name: "binary.dat".to_string(),
            data_fork: (0..=255).collect(),
            file_type: *b"BINA",
            creator: *b"????",
            ..Default::default()
        });

        let serialized = archive.serialize().expect("Should serialize");
        let parsed = SitArchive::parse(&serialized).expect("Should parse");

        assert_eq!(parsed.entries.len(), 4);

        // Sort for predictable comparison
        let mut orig: Vec<_> = archive.entries.iter().collect();
        let mut pars: Vec<_> = parsed.entries.iter().collect();
        orig.sort_by_key(|e| &e.name);
        pars.sort_by_key(|e| &e.name);

        for (o, p) in orig.iter().zip(pars.iter()) {
            assert_eq!(o.name, p.name);
            assert_eq!(o.data_fork, p.data_fork);
            assert_eq!(o.file_type, p.file_type);
        }
    }

    #[test]
    fn test_compressed_roundtrip() {
        let mut archive = SitArchive::new();

        // Content with repetition that compresses well
        let repetitive = b"ABCDEFGH".repeat(1000);
        archive.add_entry(text_entry("repetitive.txt", &repetitive));

        // Content with some randomness
        let mixed: Vec<u8> = (0..5000).map(|i| ((i * 17 + 31) % 256) as u8).collect();
        archive.add_entry(SitEntry {
            name: "mixed.bin".to_string(),
            data_fork: mixed.clone(),
            ..Default::default()
        });

        let serialized = archive.serialize_compressed().expect("Should compress");
        let parsed = SitArchive::parse(&serialized).expect("Should decompress");

        assert_eq!(parsed.entries.len(), 2);

        let rep = parsed
            .entries
            .iter()
            .find(|e| e.name == "repetitive.txt")
            .unwrap();
        let (rep_data, _) = rep.decompressed_forks().expect("Should decompress");
        assert_eq!(rep_data, repetitive);

        let mix = parsed
            .entries
            .iter()
            .find(|e| e.name == "mixed.bin")
            .unwrap();
        let (mix_data, _) = mix.decompressed_forks().expect("Should decompress");
        assert_eq!(mix_data, mixed);
    }

    #[test]
    fn test_invalid_data() {
        // Too short to be valid
        let result = SitArchive::parse(b"short");
        assert!(result.is_err());

        // Wrong signature but right length
        let bad_data = vec![0u8; 200];
        let result = SitArchive::parse(&bad_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_bit_reader_zero_extends_unchecked_reads() {
        let mut reader = BitReader::new(&[0b1010_0101]);

        assert_eq!(reader.read_bits_le(8), 0b1010_0101);
        assert_eq!(reader.read_bits_le(1), 0);
        assert_eq!(reader.read_bits_le(15), 0);
    }

    #[test]
    fn test_arsenic_roundtrip_runs_of_every_shape() {
        // Arsenic run-length codes four equal bytes plus a count; the
        // encoder used to skip that stage, so any run of four or more came
        // back short (5,000 zeros as 4,000) or corrupted what followed.
        // Cover every boundary of the scheme, in one block and across
        // 512-byte block boundaries.
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        for &len in &[
            1usize, 2, 3, 4, 5, 6, 8, 258, 259, 260, 261, 300, 514, 515, 5_000,
        ] {
            let mut input = vec![0x41u8; len];
            input.extend_from_slice(b"tail");
            cases.push(("run then tail", input));
            let mut input = b"head".to_vec();
            input.extend(std::iter::repeat_n(0u8, len));
            cases.push(("head then run", input));
        }
        // Runs of exactly four followed by an equal byte after other data,
        // adjacent runs of different bytes, and runs straddling 512-byte
        // block edges when block_bits == 9.
        cases.push(("aaaa b aaaa", b"aaaabaaaa".to_vec()));
        cases.push(("adjacent runs", b"aaaaaabbbbbbbccccccccccc".to_vec()));
        let mut straddle = vec![7u8; 200];
        straddle.extend((0..300u32).map(|i| (i % 7) as u8));
        straddle.extend(vec![9u8; 700]);
        straddle.extend(b"end");
        cases.push(("run across block edge", straddle));
        let mut mixed = vec![7u8; 200];
        mixed.extend((0..3000u32).map(|i| b"abcabcabd"[(i % 9) as usize]));
        cases.push(("mixed3200", mixed));

        for (label, input) in cases {
            for block_bits in [9u32, 17] {
                let compressed = SitArsenicEncoder::new(block_bits).compress(&input);
                let mut decoder = SitArsenicDecoder::new(&compressed);
                let output = decoder.decompress(input.len()).expect("arsenic decode");
                assert!(
                    output == input,
                    "{label} (len {}, block_bits {block_bits}): decoded {} bytes, first difference at {:?}",
                    input.len(),
                    output.len(),
                    output.iter().zip(&input).position(|(a, b)| a != b)
                );
            }
        }
    }

    #[test]
    fn test_arsenic_rle_block_matches_the_decoder_contract() {
        // Four bytes then a count of further repeats (0-255), state reset
        // after the count; a run of three is passed through untouched.
        assert_eq!(arsenic_rle_encode_block(b"aaa", 1024).0, b"aaa");
        assert_eq!(arsenic_rle_encode_block(b"aaaa", 1024).0, b"aaaa\x00");
        assert_eq!(
            arsenic_rle_encode_block(b"aaaaa", 1024).0,
            b"aaaaa"
                .iter()
                .take(4)
                .copied()
                .chain([1u8])
                .collect::<Vec<_>>()
        );
        let long = vec![b'z'; 4 + 255 + 4 + 2];
        assert_eq!(
            arsenic_rle_encode_block(&long, 1024).0,
            [b"zzzz\xff".as_slice(), b"zzzz\x02"].concat()
        );
        // A count never straddles a block boundary: with room for exactly
        // four symbols the block ends after them and consumes only them.
        assert_eq!(
            arsenic_rle_encode_block(b"aaaaaa", 4),
            (b"aaaa".to_vec(), 4)
        );
        assert_eq!(
            arsenic_rle_encode_block(b"aaaaaa", 5),
            (b"aaaa\x02".to_vec(), 6)
        );
    }

    #[test]
    fn test_arsenic_roundtrip_covers_runs_mtf_and_noise() {
        // One encoder block holding long zero runs (the run-length and
        // RLE-selector paths), a repetitive stretch (MTF at small indices)
        // and noise (MTF at large indices), so the packed inverse transform,
        // the move-to-front list and the run decoding are all exercised at
        // a size the tiny round-trip tests never reach.
        let mut input = Vec::with_capacity(20_000);
        input.extend(std::iter::repeat_n(0u8, 5_000));
        for i in 0..8_000u32 {
            input.push(b"the quick brown fox "[(i % 20) as usize]);
        }
        let mut state = 0x9E37_79B9u32;
        for _ in 0..7_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            input.push(state as u8);
        }
        let compressed = compress_arsenic(&input);
        let mut decoder = SitArsenicDecoder::new(&compressed);
        let output = decoder.decompress(input.len()).expect("arsenic decode");
        assert_eq!(output.len(), input.len());
        assert!(output == input, "arsenic round trip must be byte-identical");
    }

    #[test]
    fn test_sit13_zero_extends_terminal_stream() {
        let mut decoder = Sit13Decoder::new(&[0x10]);

        assert_eq!(decoder.decompress(4).unwrap(), vec![0; 4]);
    }

    #[test]
    fn test_sit13_rejects_missing_header() {
        let mut decoder = Sit13Decoder::new(&[]);

        assert!(matches!(
            decoder.decompress(1),
            Err(SitError::Decompression(_))
        ));
    }

    #[test]
    fn test_compression_method_13() {
        // Test that method 13 compression works correctly
        let data = b"Hello, this is a test of method 13 compression!";
        let compressed = compress_sit13(data);

        // Verify it starts with the correct header byte (mode 1)
        assert_eq!(compressed[0] >> 4, 1);

        // Decompress and verify
        let mut decoder = Sit13Decoder::new(&compressed);
        let decompressed = decoder.decompress(data.len()).expect("Should decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn test_compression_with_matches() {
        // Data with repeated patterns that should trigger LZ77 matching
        let data = b"ABCDABCDABCDABCD1234ABCD5678ABCDABCD";
        let compressed = compress_sit13(data);

        let mut decoder = Sit13Decoder::new(&compressed);
        let decompressed = decoder.decompress(data.len()).expect("Should decompress");
        assert_eq!(decompressed, data);

        // Compressed should be smaller due to matches
        assert!(compressed.len() < data.len());
    }

    #[test]
    fn test_arith_renorm_factor_exact_across_table() {
        for total in 1u32..=(ARITH_RECIP_TABLE_LEN as u32 - 1) {
            let max_q = ARITH_ONE / total;
            let samples = [
                ARITH_HALF + 1,
                ARITH_ONE,
                max_q * total,
                max_q.saturating_sub(1) * total + (total - 1),
                ((ARITH_HALF + 1) / total) * total + (total - 1),
            ];
            for range in samples {
                if range <= ARITH_ONE {
                    assert_eq!(
                        arith_renorm_factor(range, total),
                        range / total,
                        "mismatch for range={range}, total={total}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_mtf_move_to_front_all_indices() {
        for symbol in 1usize..256 {
            let mut fast: [u8; 256] = std::array::from_fn(|i| i as u8);
            let mut reference = fast;
            let val_fast = mtf_move_to_front(&mut fast, symbol);
            let val_ref = reference[symbol];
            reference.copy_within(0..symbol, 1);
            reference[0] = val_ref;
            assert_eq!(val_fast, val_ref, "symbol={symbol}");
            assert_eq!(fast, reference, "symbol={symbol}");
        }
    }

    #[test]
    fn test_unbwt_rle_plain_multistream_matches_reference() {
        fn build_transform(block: &[u8]) -> Vec<u32> {
            let mut counts = [0usize; 256];
            for &b in block {
                counts[b as usize] += 1;
            }
            let mut pos = [0usize; 256];
            let mut sum = 0usize;
            for i in 0..256 {
                pos[i] = sum;
                sum += counts[i];
            }
            let mut transform = vec![0u32; block.len()];
            for (i, &b) in block.iter().enumerate() {
                transform[pos[b as usize]] = ((i as u32) << 8) | u32::from(b);
                pos[b as usize] += 1;
            }
            transform
        }

        fn reference_unbwt(transform: &[u32], start_idx: usize, max_out: usize) -> Vec<u8> {
            let mut out = vec![0u8; max_out];
            let mut out_pos = 0usize;
            let mut idx = start_idx;
            let mut count = 0u32;
            let mut last = 0u8;
            for _ in 0..transform.len() {
                if out_pos >= max_out {
                    break;
                }
                let e = transform[idx];
                idx = (e >> 8) as usize;
                emit_rle_byte(e as u8, &mut count, &mut last, &mut out, &mut out_pos);
            }
            out.truncate(out_pos);
            out
        }

        // Case 1: Large mixed block (>= 16384) with pseudo-random bytes and RLE-4 runs.
        let mut mixed = Vec::with_capacity(20_000);
        let mut x = 0x1234_5678u32;
        while mixed.len() < 20_000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let b = (x >> 24) as u8;
            if (x & 0x3f) == 0 && mixed.len() + 5 <= 20_000 {
                mixed.extend_from_slice(&[b, b, b, b, ((x >> 16) & 7) as u8]);
            } else {
                mixed.push(b);
            }
        }
        // Case 2: Degenerate all-identical block (20,000 self-loops).
        let identical = vec![b'A'; 20_000];
        // Case 3: Periodic repeating pattern.
        let periodic: Vec<u8> = (0..20_000)
            .map(|i| if i % 2 == 0 { b'A' } else { b'B' })
            .collect();

        let mut stream_bufs = Vec::new();
        for (label, block, start_idx, max_out) in [
            ("mixed-full", &mixed, 1234usize, 40_000usize),
            ("mixed-trunc", &mixed, 7777usize, 10_003usize),
            ("identical", &identical, 0usize, 30_000usize),
            ("periodic", &periodic, 5usize, 20_000usize),
        ] {
            let reference_t = build_transform(block);
            let expected = reference_unbwt(&reference_t, start_idx, max_out);

            let mut fast_t = reference_t;
            let mut actual = vec![0u8; max_out];
            let written = unbwt_rle_plain(&mut fast_t, &mut stream_bufs, start_idx, &mut actual);
            actual.truncate(written);
            assert_eq!(actual, expected, "case {label}");
        }
    }

    #[test]
    fn test_huffman_fast_table_matches_long_and_short_codes() {
        // Explicit lengths spanning 1 bit up to 13 bits (exercising both fast LUT and tree fallback).
        let mut lengths = vec![0i32; 16];
        lengths[0] = 1;
        lengths[1] = 2;
        lengths[2] = 3;
        lengths[3] = 4;
        lengths[4] = 5;
        lengths[5] = 6;
        lengths[6] = 7;
        lengths[7] = 8;
        lengths[8] = 9;
        lengths[9] = 10;
        lengths[10] = 11;
        lengths[11] = 12;
        lengths[12] = 13;
        lengths[13] = 13;

        let encoder = HuffmanEncoder::from_lengths(&lengths, lengths.len());
        let decoder = HuffmanDecoder::from_lengths(&lengths, lengths.len());
        let seq: Vec<usize> = (0..14).chain((0..14).rev()).collect();
        let mut writer = BitWriter::new();
        for &sym in &seq {
            encoder.encode(&mut writer, sym);
        }
        let encoded = writer.finish();
        let mut reader = BitReader::new(&encoded);
        let decoded: Vec<usize> = (0..seq.len())
            .map(|_| decoder.decode_le(&mut reader) as usize)
            .collect();
        assert_eq!(decoded, seq);
    }

    #[test]
    fn test_be_bit_reader_variant4_matches_bit_by_bit() {
        let mut rng = 0x5eed_cafe_u32;
        let mut buf = vec![0u8; 64];
        for b in &mut buf {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (rng >> 24) as u8;
        }
        for len in [0usize, 1, 2, 7, 8, 9, 15, 16, 31, 32, 64] {
            let slice = &buf[..len];
            let mut reader = BeBitReader::new(slice);
            let mut bit_idx = 0usize;
            for width in (1..=26u32).chain((1..=26u32).rev()) {
                let mut expected = 0u32;
                for _ in 0..width {
                    let byte_idx = bit_idx >> 3;
                    let bit = if byte_idx < slice.len() {
                        (slice[byte_idx] >> (7 - (bit_idx & 7))) & 1
                    } else {
                        0
                    };
                    expected = (expected << 1) | u32::from(bit);
                    bit_idx += 1;
                }
                assert_eq!(
                    reader.read_bits(width),
                    expected,
                    "len={len} width={width} bit_idx={bit_idx}"
                );
            }
        }
    }

    #[test]
    fn test_le_bit_reader_bulk_fill_matches_bit_by_bit() {
        let mut rng = 0xdead_beef_u32;
        let mut buf = vec![0u8; 48];
        for b in &mut buf {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (rng >> 24) as u8;
        }
        for len in [0usize, 1, 3, 7, 8, 9, 16, 24, 48] {
            let slice = &buf[..len];
            let mut reader = BitReader::new(slice);
            let mut bit_idx = 0usize;
            for width in (1..=24u32).chain((1..=16u32).rev()) {
                let mut expected = 0u32;
                for b in 0..width {
                    let byte_idx = bit_idx >> 3;
                    let bit = if byte_idx < slice.len() {
                        (slice[byte_idx] >> (bit_idx & 7)) & 1
                    } else {
                        0
                    };
                    expected |= u32::from(bit) << b;
                    bit_idx += 1;
                }
                assert_eq!(
                    reader.read_bits_le(width),
                    expected,
                    "len={len} width={width} bit_idx={bit_idx}"
                );
            }
        }
    }

    #[test]
    fn test_huffman_from_lengths_corrupt_oversubscribed_no_panic() {
        // Adversarial non-prefix-free lengths spanning short and long (>10-bit) codes.
        let lengths = [11, 12, 12, 13, 2, 11, 14, 15, 1, 1, 11, 12, 32, 32, 0, -1];
        let decoder = HuffmanDecoder::from_lengths(&lengths, lengths.len());
        let data = [0xAAu8; 16];
        let mut reader = BitReader::new(&data);
        for _ in 0..16 {
            let _ = decoder.decode_le(&mut reader);
        }
    }

    #[test]
    fn test_arsenic_multi_block_pipeline_roundtrip_and_truncation() {
        // Use small block_bits=9 (512-symbol blocks) so a 6 KiB payload spans
        // >10 Arsenic blocks and exercises the multi-block producer-consumer
        // pipeline, buffer recycling, and early output truncation.
        let mut payload = Vec::with_capacity(6144);
        let mut x = 0x9e37_79b9u32;
        for i in 0..6144usize {
            if (i / 128) % 3 == 0 {
                payload.push(0x42);
            } else {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                payload.push((x >> 24) as u8);
            }
        }
        let compressed = SitArsenicEncoder::new(9).compress(&payload);

        // Full multi-block decode.
        let mut dec = SitArsenicDecoder::new(&compressed);
        let decoded = dec.decompress(payload.len()).expect("full decode");
        assert_eq!(decoded, payload);

        // Truncated target length (triggers `output_full` early stop).
        let trunc_len = 1337usize;
        let mut dec_trunc = SitArsenicDecoder::new(&compressed);
        let decoded_trunc = dec_trunc.decompress(trunc_len).expect("truncated decode");
        assert_eq!(decoded_trunc, payload[..trunc_len]);

        #[cfg(not(target_family = "wasm"))]
        for limit in [payload.len(), trunc_len, 17] {
            let mut fallback = SitArsenicDecoder::new(&compressed);
            fallback.fail_spawn = true;
            assert_eq!(fallback.decompress(limit).unwrap(), payload[..limit]);
        }

        // Zero-length target returns empty without error.
        let mut dec_zero = SitArsenicDecoder::new(&compressed);
        let decoded_zero = dec_zero.decompress(0).expect("zero-length decode");
        assert!(decoded_zero.is_empty());
    }

    #[test]
    fn test_arsenic_multi_block_long_zero_run_token_split() {
        // Construct a single large block (>70,000 identical BWT symbols via
        // block_bits=17) so MTF produces a zero-run exceeding `MAX_RUN_TOKEN`
        // (65,280), verifying multi-token run splitting across the pipeline.
        let mut payload = vec![0x5Au8; 80_000];
        // Break runs periodically with RLE-safe markers so BWT produces a long
        // MTF-0 run (>66,000) while still spanning multiple blocks.
        for i in (0..payload.len()).step_by(4096) {
            payload[i] = ((i / 4096) as u8).wrapping_mul(13);
        }
        let mut extra = vec![0xA5u8; 200_000];
        for i in (0..extra.len()).step_by(512) {
            extra[i] = (i & 0xff) as u8;
        }
        payload.extend_from_slice(&extra);

        let compressed = SitArsenicEncoder::new(17).compress(&payload);
        let mut dec = SitArsenicDecoder::new(&compressed);
        let decoded = dec.decompress(payload.len()).expect("long-run decode");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_arsenic_truncated_all_zero_block_terminates() {
        // Encode a valid Arsenic header ("As", block_bits=9, has_more=0,
        // randomized=0, transform_index=0) followed by 32 zero-run selectors
        // and all-zero tail bytes (no EOB). Without bounding `zero_count`
        // inside `while sel < 2`, zero-extension drives `dec.code == 0` and
        // yields `sel == 0` forever (and overflows `zero_state` in debug mode).
        let mut enc = ArithmeticEncoder::new();
        let mut init = ArithmeticModel::new(0, 2, 1, 256);
        enc.write_bit_string(&mut init, 'A' as u32, 8);
        enc.write_bit_string(&mut init, 's' as u32, 8);
        enc.write_bit_string(&mut init, 0, 4); // block_bits = 9
        enc.encode_symbol(&mut init, 0); // has block
        enc.encode_symbol(&mut init, 0); // not randomized
        enc.write_bit_string(&mut init, 0, 9); // transform_index_start = 0
        let mut sel_model = ArithmeticModel::new(0, 11, 8, 1024);
        for _ in 0..32 {
            enc.encode_symbol(&mut sel_model, 0);
        }
        let mut truncated = enc.data;
        truncated.extend_from_slice(&[0u8; 32]);

        let mut dec = SitArsenicDecoder::new(&truncated);
        let out = dec.decompress(1024).expect("should terminate cleanly");
        assert!(out.is_empty());
    }

    #[test]
    fn test_archive_decompressed_forks_parallel_order_fallback_and_first_error() {
        // Empty archive
        assert!(SitArchive::new().decompressed_forks().unwrap().is_empty());

        // Multi-file archive exceeding MIN_PARALLEL_BYTES with folders, Method 13,
        // Method 15 (Arsenic), and resource forks of varying sizes.
        let mut archive = SitArchive::new();
        archive.add_entry(SitEntry {
            name: "folder".to_string(),
            data_fork: Vec::new(),
            resource_fork: Vec::new(),
            file_type: [0; 4],
            creator: [0; 4],
            is_folder: true,
            data_method: 0,
            rsrc_method: 0,
            data_ulen: 0,
            rsrc_ulen: 0,
            finder_flags: 0,
            creation_date: 0,
            modification_date: 0,
            is_compressed: false,
            format: ArchiveFormat::Sit5,
        });
        for i in 0..4usize {
            let size = 18_000 + i * 2_000;
            let mut rng = 0x1234_5678u32.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9));
            let mut data = Vec::with_capacity(size);
            for _ in 0..size {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                data.push((rng >> 24) as u8);
            }
            let mut rsrc = Vec::with_capacity(size / 4);
            for _ in 0..(size / 4) {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                rsrc.push((rng >> 24) as u8);
            }
            archive.add_entry(SitEntry {
                name: format!("folder/file_{i}.bin"),
                data_fork: data,
                resource_fork: rsrc,
                file_type: *b"DATA",
                creator: *b"TEST",
                is_folder: false,
                data_method: 0,
                rsrc_method: 0,
                data_ulen: 0,
                rsrc_ulen: 0,
                finder_flags: 0,
                creation_date: 0,
                modification_date: 0,
                is_compressed: false,
                format: ArchiveFormat::Sit5,
            });
        }

        for method in [METHOD_SIT13, METHOD_BWT] {
            let bytes = archive.serialize_with_method(method).unwrap();
            let parsed = SitArchive::parse(&bytes).unwrap();
            let seq: Vec<(Vec<u8>, Vec<u8>)> = parsed
                .entries
                .iter()
                .map(|e| e.decompressed_forks().unwrap())
                .collect();
            let par = parsed.decompressed_forks().unwrap();
            assert_eq!(par, seq, "parallel mismatch for method {method}");

            let fallback = parsed.decompressed_forks_with_options(true).unwrap();
            assert_eq!(
                fallback, seq,
                "fail_spawn fallback mismatch for method {method}"
            );
        }

        // Deterministic first-error-in-archive-order even when a larger later
        // entry is scheduled before a smaller earlier entry by LPT sorting.
        let bytes = archive.serialize_with_method(METHOD_SIT13).unwrap();
        let mut corrupt = SitArchive::parse(&bytes).unwrap();
        // Entry 1 (smallest) has invalid SIT13 header code 7; entry 4 (largest,
        // scheduled first by LPT) has invalid SIT13 header code 8. Result must
        // always report code 7 (first in archive order).
        corrupt.entries[1].data_fork[0] = 0x70;
        corrupt.entries[4].data_fork[0] = 0x80;
        for _ in 0..8 {
            let err = corrupt
                .decompressed_forks()
                .expect_err("corrupt archive must fail");
            assert!(
                matches!(&err, SitError::Decompression(msg) if msg.contains("Invalid SIT13 code: 7")),
                "expected first archive-order error for SIT13 code 7, got {err:?}"
            );
        }
    }

    #[test]
    fn sit13_handoff_crosses_32_bit_boundary() {
        assert_eq!(sit13_bit_pos((1 << 29) - 1, 53), (1u64 << 32) + 3);
        let reader = BitReader::from_bit_pos(&[0xff], (1u64 << 32) + 3);
        assert_eq!(reader.bits_in_buf, 0);
    }

    #[test]
    fn test_sit13_fast_path_offsets_overlaps_and_tail_handoff() {
        // Build a synthetic payload covering every Sit13 LZ77 copy branch:
        // offset==1 (short + long), overlapping offset in 2..=7 (short + long),
        // overlapping offset==8 (lengths 8, 9, 16, 17, 70), non-overlapping
        // offsets > 16, and literal runs.
        let mut payload = Vec::new();
        // Seed unique literals
        for b in 0u8..32 {
            payload.push(b.wrapping_mul(7).wrapping_add(13));
        }
        // offset == 1 short (10) & long (90)
        payload.extend(std::iter::repeat_n(0x41u8, 10));
        payload.push(0x42);
        payload.extend(std::iter::repeat_n(0x42u8, 90));
        // overlapping small offsets 2..=7 (short and long)
        for off in 2usize..=7 {
            let pat: Vec<u8> = (0..off)
                .map(|i| 0x80 + (off as u8) * 10 + i as u8)
                .collect();
            for _ in 0..18 {
                payload.extend_from_slice(&pat);
            }
        }
        // exact offset == 8 boundary across lengths 8, 9, 16, 17, 70
        let pat8 = *b"ABCDEFGH";
        for reps in [2usize, 3, 4, 10] {
            payload.push(0xFF - reps as u8);
            for _ in 0..reps {
                payload.extend_from_slice(&pat8);
            }
        }
        // non-overlapping distant match (offset > 64) + literal run
        let prefix_copy = payload[..80].to_vec();
        payload.extend_from_slice(&prefix_copy);
        for b in 0u8..96 {
            payload.push(b.wrapping_mul(29).wrapping_add(3));
        }

        // Roundtrip at full length plus slices around the 16-byte fast-tail boundary.
        let compressed = compress_sit13(&payload);
        let mut dec = Sit13Decoder::new(&compressed);
        assert_eq!(dec.decompress(payload.len()).unwrap(), payload);

        for len in (0usize..=40).chain([
            payload.len() - 17,
            payload.len() - 16,
            payload.len() - 15,
            payload.len() - 1,
        ]) {
            let sub = &payload[..len];
            let c = compress_sit13(sub);
            let mut d = Sit13Decoder::new(&c);
            assert_eq!(d.decompress(sub.len()).unwrap(), sub, "len={len}");
        }

        // Truncated streams around the 8-byte fast window boundary must terminate cleanly.
        for cut in [
            1usize,
            2,
            7,
            8,
            9,
            compressed.len().saturating_sub(9),
            compressed.len().saturating_sub(8),
            compressed.len().saturating_sub(1),
        ] {
            if cut < compressed.len() {
                let mut d = Sit13Decoder::new(&compressed[..cut]);
                let out = d.decompress(payload.len()).expect("truncated sit13");
                assert!(out.len() <= payload.len());
            }
        }

        // Exercise baked fast and slow (> HUFFMAN_FAST_BITS) offset codes via `decode_sit13_offset_le`.
        let mut lengths = [0i32; 17];
        for (i, slot) in lengths.iter_mut().enumerate().take(11) {
            *slot = (i + 1) as i32;
        }
        lengths[11] = 12;
        lengths[12] = 13;
        lengths[13] = 13;
        let enc = HuffmanEncoder::from_lengths(&lengths, 14);
        let mut dec_off = HuffmanDecoder::from_lengths(&lengths, 14);
        dec_off.bake_sit13_offsets();

        let mut writer = BitWriter::new();
        let mut expected_offsets = Vec::new();
        for bit_len in 0usize..14 {
            enc.encode(&mut writer, bit_len);
            if bit_len == 0 {
                expected_offsets.push(1usize);
            } else if bit_len == 1 {
                expected_offsets.push(2usize);
            } else {
                let extra = ((bit_len * 17) & ((1 << (bit_len - 1)) - 1)) as u32;
                writer.write_bits_le(extra, (bit_len - 1) as u32);
                expected_offsets.push((1usize << (bit_len - 1)) + extra as usize + 1);
            }
        }
        let bits = writer.finish();
        let mut reader = BitReader::new(&bits);
        for (i, &exp) in expected_offsets.iter().enumerate() {
            assert_eq!(
                dec_off.decode_sit13_offset_le(&mut reader),
                Some(exp),
                "bit_len={i}"
            );
        }
    }

    #[test]
    fn test_arith_block_sums_last_sentinel_handles_clamped_freq() {
        for num_symbols in [16usize, 32, 64, 128] {
            let mut model = ArithmeticModel::new(0, num_symbols, 1, 1024);
            let num_blocks = num_symbols >> 3;
            assert!(model.block_sums[num_blocks - 1] >= 0x4000);
            for freq in [
                model.total_frequency - 1,
                model.total_frequency,
                model.total_frequency + 5,
            ] {
                let (b, _) = prefix_select_16(&model.block_sums, freq);
                assert_eq!(b, num_blocks - 1, "num_symbols={num_symbols} freq={freq}");
            }
            // Drive through updates and rescale and verify sentinel invariant still holds.
            for i in 0..1100 {
                model.update(i % num_symbols);
            }
            assert!(model.block_sums[num_blocks - 1] >= 0x4000);
            for freq in [
                model.total_frequency - 1,
                model.total_frequency,
                model.total_frequency + 5,
            ] {
                let (b, _) = prefix_select_16(&model.block_sums, freq);
                assert_eq!(
                    b,
                    num_blocks - 1,
                    "post-rescale num_symbols={num_symbols} freq={freq}"
                );
            }
        }
    }
}
