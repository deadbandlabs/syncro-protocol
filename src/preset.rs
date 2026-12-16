//! Preset blob encoding and parsing with reflected IEEE 802.3 CRC-32
//!
//! Little-endian wire format, 61-byte header, then `(id: u16, value: f32)` entries
//!
//! ```text
//! | offset | size | field                |
//! |------:|-----:|:---------------------|
//! |     0 |    4 | magic = b"PRST"      |
//! |     4 |    1 | version = 1          |
//! |     5 |    1 | mode (raw u8)        |
//! |     6 |    1 | name_len (0..=48)    |
//! |     7 |    2 | count: u16 LE        |
//! |     9 |    4 | crc32: u32 LE        |
//! |    13 |   48 | name (zero-padded)   |
//! |    61 |      | entries (count*6)    |
//! ```
//!
//! CRC covers header bytes 0..9 and 13..61, plus entries. [`Crc32`] supports streaming
//!
//! `no_std`, dependency-free, allocation-free

/// Preset blob magic
pub const PRESET_BLOB_MAGIC: [u8; 4] = *b"PRST";

/// Max preset name length, zero-padded storage
pub const PRESET_NAME_MAX: usize = 48;

/// Blob format version
pub const PRESET_BLOB_VERSION: u8 = 1;

/// Fixed header length
pub const PRESET_BLOB_HEADER_LEN: usize = 61;

pub use crate::crc32::{Crc32, crc32};

fn preset_blob_crc(buf: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(&buf[..9]);
    crc.update(&buf[13..]);
    crc.finalize()
}

/// Borrowed view of a parsed preset blob
#[derive(Debug)]
pub struct PresetBlob<'a> {
    pub mode: u8,
    pub count: u16,
    pub crc32: u32,
    pub name: &'a [u8],
    entries: &'a [u8],
}

impl<'a> PresetBlob<'a> {
    /// Verify magic, version, name length, total length, CRC
    pub fn parse(buf: &'a [u8]) -> Option<PresetBlob<'a>> {
        if buf.len() < PRESET_BLOB_HEADER_LEN {
            return None;
        }

        if buf[0..4] != PRESET_BLOB_MAGIC {
            return None;
        }

        let version = buf[4];
        if version != PRESET_BLOB_VERSION {
            return None;
        }

        let mode = buf[5];
        let name_len = buf[6] as usize;
        if name_len > PRESET_NAME_MAX {
            return None;
        }

        let count = u16::from_le_bytes([buf[7], buf[8]]);
        let stored_crc = u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]);

        let entries_byte_len = count as usize * 6;
        let needed = PRESET_BLOB_HEADER_LEN + entries_byte_len;
        // Require exact slot-file length
        if buf.len() != needed {
            return None;
        }

        let name = &buf[13..13 + name_len];
        let entries = &buf[PRESET_BLOB_HEADER_LEN..needed];

        let computed = preset_blob_crc(&buf[..needed]);
        if computed != stored_crc {
            return None;
        }

        Some(PresetBlob {
            mode,
            count,
            crc32: stored_crc,
            name,
            entries,
        })
    }

    /// Entry `i`, or `None` past `count`
    pub fn entry(&self, i: usize) -> Option<(u16, f32)> {
        if i >= self.count as usize {
            return None;
        }
        let offset = i * 6;
        let id = u16::from_le_bytes([self.entries[offset], self.entries[offset + 1]]);
        let value = f32::from_le_bytes([
            self.entries[offset + 2],
            self.entries[offset + 3],
            self.entries[offset + 4],
            self.entries[offset + 5],
        ]);
        Some((id, value))
    }

    /// Iterate over `(id, value)` entries
    pub fn entries(&self) -> impl Iterator<Item = (u16, f32)> + '_ {
        (0..self.count as usize).filter_map(move |i| self.entry(i))
    }
}

/// Encoded length for `count` entries
pub const fn preset_blob_len(count: u16) -> usize {
    PRESET_BLOB_HEADER_LEN + count as usize * 6
}

/// Encode preset and blob CRC into `out`
///
/// Returns written length, or `None` for short `out`, oversized name,
/// or entries above `u16::MAX`
pub fn encode_preset_blob(
    mode: u8,
    name: &[u8],
    entries: &[(u16, f32)],
    out: &mut [u8],
) -> Option<usize> {
    if name.len() > PRESET_NAME_MAX {
        return None;
    }
    let count = entries.len();
    if count > u16::MAX as usize {
        return None;
    }
    let total = preset_blob_len(count as u16);
    if out.len() < total {
        return None;
    }

    out[0..4].copy_from_slice(&PRESET_BLOB_MAGIC);
    out[4] = PRESET_BLOB_VERSION;
    out[5] = mode;
    out[6] = name.len() as u8;
    let count_le = (count as u16).to_le_bytes();
    out[7..9].copy_from_slice(&count_le);

    let name_dst = &mut out[13..13 + PRESET_NAME_MAX];
    name_dst.fill(0);
    name_dst[..name.len()].copy_from_slice(name);

    for (i, (id, value)) in entries.iter().enumerate() {
        let off = PRESET_BLOB_HEADER_LEN + i * 6;
        let le_id = id.to_le_bytes();
        let le_val = value.to_le_bytes();
        out[off..off + 2].copy_from_slice(&le_id);
        out[off + 2..off + 6].copy_from_slice(&le_val);
    }

    let crc = preset_blob_crc(&out[..total]).to_le_bytes();
    out[9..13].copy_from_slice(&crc);

    Some(total)
}

// Preset packets on 64-byte vendor-role reports

use crate::{
    Mode, PKT_PRESET_ABORT, PKT_PRESET_BEGIN, PKT_PRESET_CLEAR_LAST, PKT_PRESET_COMMIT,
    PKT_PRESET_DELETE_SLOT, PKT_PRESET_INFO, PKT_PRESET_RECALL, PKT_PRESET_RESET_SLOT,
    PKT_PRESET_SAVE, PKT_PRESET_STATE, PKT_PRESET_STATE_GET, PKT_PRESET_STATUS, TELEMETRY_LEN,
    is_report, new_report,
};

/// Clamp public `name_len` fields before slicing
fn clamped_name_len(name_len: u8) -> usize {
    (name_len as usize).min(PRESET_NAME_MAX)
}

/// Store `src` in a wire name field, zero-filling the rest
/// `false` if `src` exceeds field size, no writes
fn store_name(dst: &mut [u8; PRESET_NAME_MAX], len: &mut u8, src: &[u8]) -> bool {
    if src.len() > PRESET_NAME_MAX {
        return false;
    }
    dst.fill(0);
    dst[..src.len()].copy_from_slice(src);
    *len = src.len() as u8;
    true
}

fn parse_name_seq(buf: &[u8], at: usize) -> Option<([u8; PRESET_NAME_MAX], u8, u8)> {
    let name_len = buf[at];
    if name_len as usize > PRESET_NAME_MAX {
        return None;
    }
    let end = at + 1 + name_len as usize; // offset of trailing seq byte
    if buf.len() <= end {
        return None;
    }
    let mut name = [0u8; PRESET_NAME_MAX];
    name[..name_len as usize].copy_from_slice(&buf[at + 1..end]);
    Some((name, name_len, buf[end]))
}

fn put_name_seq(
    b: &mut [u8; TELEMETRY_LEN],
    at: usize,
    name: &[u8; PRESET_NAME_MAX],
    name_len: u8,
    seq: u8,
) {
    let nl = clamped_name_len(name_len);
    b[at] = nl as u8;
    b[at + 1..at + 1 + nl].copy_from_slice(&name[..nl]);
    b[at + 1 + nl] = seq;
}

/// Device-to-host preset event
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetEvent {
    Info = 0,
    Applied = 1,
    Persisted = 2,
    /// Staging acknowledgment sent before host streams `ParamSet` packets
    Begun = 3,
    /// Abort acknowledgment
    Aborted = 4,
}

impl PresetEvent {
    /// Variants in discriminant order
    pub const ALL: [PresetEvent; 5] = [
        PresetEvent::Info,
        PresetEvent::Applied,
        PresetEvent::Persisted,
        PresetEvent::Begun,
        PresetEvent::Aborted,
    ];

    /// Decode wire byte against `#[repr(u8)]` discriminants
    pub fn from_u8(v: u8) -> Option<PresetEvent> {
        Self::ALL.into_iter().find(|e| *e as u8 == v)
    }

    /// Canonical short name for display tools
    pub fn name(self) -> &'static str {
        match self {
            PresetEvent::Info => "info",
            PresetEvent::Applied => "applied",
            PresetEvent::Persisted => "persisted",
            PresetEvent::Begun => "begun",
            PresetEvent::Aborted => "aborted",
        }
    }
}

/// Preset status result
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetStatusCode {
    Ok = 0,
    Empty = 1,
    Corrupt = 2,
    IoError = 3,
    NoStaging = 4,
    StreamMismatch = 5,
    InvalidParams = 6,
    BadSlot = 7,
    ModeUnavailable = 8,
}

impl PresetStatusCode {
    /// Variants in discriminant order
    pub const ALL: [PresetStatusCode; 9] = [
        PresetStatusCode::Ok,
        PresetStatusCode::Empty,
        PresetStatusCode::Corrupt,
        PresetStatusCode::IoError,
        PresetStatusCode::NoStaging,
        PresetStatusCode::StreamMismatch,
        PresetStatusCode::InvalidParams,
        PresetStatusCode::BadSlot,
        PresetStatusCode::ModeUnavailable,
    ];

    /// Decode wire byte against `#[repr(u8)]` discriminants
    pub fn from_u8(v: u8) -> Option<PresetStatusCode> {
        Self::ALL.into_iter().find(|s| *s as u8 == v)
    }

    /// Canonical short name for display tools, slot status in `PresetStatus`
    /// replies to `PresetInfo` queries (`Empty`, `Corrupt`)
    pub fn name(self) -> &'static str {
        match self {
            PresetStatusCode::Ok => "ok",
            PresetStatusCode::Empty => "empty slot",
            PresetStatusCode::Corrupt => "corrupt",
            PresetStatusCode::IoError => "io error",
            PresetStatusCode::NoStaging => "no staging",
            PresetStatusCode::StreamMismatch => "stream mismatch",
            PresetStatusCode::InvalidParams => "invalid params",
            PresetStatusCode::BadSlot => "bad slot",
            PresetStatusCode::ModeUnavailable => "mode unavailable",
        }
    }
}

/// Host-to-device two-phase preset transfer start
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetBegin {
    pub mode: Mode,
    /// Sequence echoed by `PresetStatus::Begun`
    pub seq: u8,
}

impl PresetBegin {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_BEGIN, 4) {
            return None;
        }
        Some(PresetBegin {
            mode: Mode::from_u8(buf[2])?,
            seq: buf[3],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_BEGIN);
        b[2] = self.mode as u8;
        b[3] = self.seq;
        b
    }
}

/// Host-to-device staged preset commit
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetCommit {
    pub slot: u8,
    pub count: u16,
    pub crc32: u32,
    /// Manual `name_len` above max clamps in `name()` and `encode()`
    pub name_len: u8,
    pub name: [u8; PRESET_NAME_MAX],
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetCommit {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_COMMIT, 10) {
            return None;
        }
        let slot = buf[2];
        let count = u16::from_le_bytes([buf[3], buf[4]]);
        let crc32 = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let (name, name_len, seq) = parse_name_seq(buf, 9)?;
        Some(PresetCommit {
            slot,
            count,
            crc32,
            name_len,
            name,
            seq,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_COMMIT);
        b[2] = self.slot;
        b[3..5].copy_from_slice(&self.count.to_le_bytes());
        b[5..9].copy_from_slice(&self.crc32.to_le_bytes());
        put_name_seq(&mut b, 9, &self.name, self.name_len, self.seq);
        b
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..clamped_name_len(self.name_len)]
    }

    pub fn set_name(&mut self, name: &[u8]) -> bool {
        store_name(&mut self.name, &mut self.name_len, name)
    }
}

/// Host-to-device preset slot recall
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetRecall {
    pub slot: u8,
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetRecall {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_RECALL, 4) {
            return None;
        }
        Some(PresetRecall {
            slot: buf[2],
            seq: buf[3],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_RECALL);
        b[2] = self.slot;
        b[3] = self.seq;
        b
    }
}

/// Host-to-device preset slot query
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetInfo {
    pub slot: u8,
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetInfo {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_INFO, 4) {
            return None;
        }
        Some(PresetInfo {
            slot: buf[2],
            seq: buf[3],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_INFO);
        b[2] = self.slot;
        b[3] = self.seq;
        b
    }
}

/// Host-to-device preset save
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetSave {
    pub slot: u8,
    pub name_len: u8,
    pub name: [u8; PRESET_NAME_MAX],
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetSave {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_SAVE, 4) {
            return None;
        }
        let slot = buf[2];
        let (name, name_len, seq) = parse_name_seq(buf, 3)?;
        Some(PresetSave {
            slot,
            name_len,
            name,
            seq,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_SAVE);
        b[2] = self.slot;
        put_name_seq(&mut b, 3, &self.name, self.name_len, self.seq);
        b
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..clamped_name_len(self.name_len)]
    }

    pub fn set_name(&mut self, name: &[u8]) -> bool {
        store_name(&mut self.name, &mut self.name_len, name)
    }
}

/// Device-to-host preset slot status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetStatus {
    pub slot: u8,
    pub event: PresetEvent,
    pub status: PresetStatusCode,
    pub mode: u8,
    pub count: u16,
    pub crc32: u32,
    pub name_len: u8,
    pub name: [u8; PRESET_NAME_MAX],
    /// Echoed request sequence
    pub seq: u8,
}

impl PresetStatus {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_STATUS, 13) {
            return None;
        }
        let slot = buf[2];
        let event = PresetEvent::from_u8(buf[3])?;
        let status = PresetStatusCode::from_u8(buf[4])?;
        let mode = buf[5];
        let count = u16::from_le_bytes([buf[6], buf[7]]);
        let crc32 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let (name, name_len, seq) = parse_name_seq(buf, 12)?;
        Some(PresetStatus {
            slot,
            event,
            status,
            mode,
            count,
            crc32,
            name_len,
            name,
            seq,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_STATUS);
        b[2] = self.slot;
        b[3] = self.event as u8;
        b[4] = self.status as u8;
        b[5] = self.mode;
        b[6..8].copy_from_slice(&self.count.to_le_bytes());
        b[8..12].copy_from_slice(&self.crc32.to_le_bytes());
        put_name_seq(&mut b, 12, &self.name, self.name_len, self.seq);
        b
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..clamped_name_len(self.name_len)]
    }

    pub fn set_name(&mut self, name: &[u8]) -> bool {
        store_name(&mut self.name, &mut self.name_len, name)
    }
}

/// Host-to-device preset staging discard
///
/// Idempotent, `Ok` and `Aborted` replies without an active session
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetAbort {
    pub seq: u8,
}

impl PresetAbort {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_ABORT, 3) {
            return None;
        }
        Some(PresetAbort { seq: buf[2] })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_ABORT);
        b[2] = self.seq;
        b
    }
}

/// Host-to-device factory-mode preset replacement and slot selection
///
/// Device sends [`PresetEvent::Applied`], then [`PresetEvent::Persisted`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetResetSlot {
    pub slot: u8,
    pub mode: Mode,
    /// Sequence echoed by both device statuses
    pub seq: u8,
}

impl PresetResetSlot {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_RESET_SLOT, 5) {
            return None;
        }
        Some(PresetResetSlot {
            slot: buf[2],
            mode: Mode::from_u8(buf[3])?,
            seq: buf[4],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_RESET_SLOT);
        b[2] = self.slot;
        b[3] = self.mode as u8;
        b[4] = self.seq;
        b
    }
}

/// Host-to-device persistent startup-slot selection clear
///
/// Device sends only [`PresetEvent::Persisted`] status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetClearLast {
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetClearLast {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_CLEAR_LAST, 3) {
            return None;
        }
        Some(PresetClearLast { seq: buf[2] })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_CLEAR_LAST);
        b[2] = self.seq;
        b
    }
}

/// Host-to-device preset slot deletion
///
/// Device sends only [`PresetEvent::Persisted`] status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetDeleteSlot {
    pub slot: u8,
    /// Sequence echoed by device status
    pub seq: u8,
}

impl PresetDeleteSlot {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_DELETE_SLOT, 4) {
            return None;
        }
        Some(PresetDeleteSlot {
            slot: buf[2],
            seq: buf[3],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_DELETE_SLOT);
        b[2] = self.slot;
        b[3] = self.seq;
        b
    }
}

/// [`PresetState::active_slot`] identifies the live configuration's source slot
pub const PRESET_STATE_ACTIVE_VALID: u8 = 1 << 0;
/// [`PresetState::startup_slot`] identifies the next normal boot's selected slot
pub const PRESET_STATE_STARTUP_VALID: u8 = 1 << 1;
/// Live config differs from active slot or current-mode factory baseline
///
/// Stays set after active slot deletion while config is live
pub const PRESET_STATE_DIRTY: u8 = 1 << 2;
/// Selection-related persistence jobs outstanding
pub const PRESET_STATE_PERSIST_PENDING: u8 = 1 << 3;
/// Known [`PresetState::flags`] bits
const PRESET_STATE_FLAGS_KNOWN: u8 = 0x0F;

/// Host-to-device live and startup preset state query
///
/// Read-only, arrival-ordered, streamable, exempt from command-class
/// last-wins collapsing
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetStateGet {
    /// Sequence echoed by [`PresetState`]
    pub seq: u8,
}

impl PresetStateGet {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_STATE_GET, 3) {
            return None;
        }
        Some(PresetStateGet { seq: buf[2] })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PRESET_STATE_GET);
        b[2] = self.seq;
        b
    }
}

/// Device-to-host live and next-boot preset selection state
///
/// Slot bytes require validity flags
/// Invalid slots encode as zero, preserving every `u8` slot value
///
/// Only known flag bits accepted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetState {
    pub active_slot: u8,
    pub startup_slot: u8,
    /// Live mode, independent of slot validity
    pub mode: Mode,
    pub flags: u8,
    /// Echoed [`PresetStateGet`] sequence
    pub seq: u8,
}

impl PresetState {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if !is_report(buf, PKT_PRESET_STATE, 7) {
            return None;
        }
        let active_slot = buf[2];
        let startup_slot = buf[3];
        let mode = Mode::from_u8(buf[4])?;
        let flags = buf[5];
        if flags & !PRESET_STATE_FLAGS_KNOWN != 0
            || flags & PRESET_STATE_ACTIVE_VALID == 0 && active_slot != 0
            || flags & PRESET_STATE_STARTUP_VALID == 0 && startup_slot != 0
        {
            return None;
        }
        Some(PresetState {
            active_slot,
            startup_slot,
            mode,
            flags,
            seq: buf[6],
        })
    }

    /// Encode canonical state with known flag bits
    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let flags = self.flags & PRESET_STATE_FLAGS_KNOWN;
        let mut b = new_report(PKT_PRESET_STATE);
        if flags & PRESET_STATE_ACTIVE_VALID != 0 {
            b[2] = self.active_slot;
        }
        if flags & PRESET_STATE_STARTUP_VALID != 0 {
            b[3] = self.startup_slot;
        }
        b[4] = self.mode as u8;
        b[5] = flags;
        b[6] = self.seq;
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_roundtrip() {
        let entries: &[(u16, f32)] = &[(1, 0.5), (42, -1.25), (100, 2.75)];
        let mut out = [0u8; preset_blob_len(3)];
        let written = encode_preset_blob(1, b"test", entries, &mut out).unwrap();
        assert_eq!(written, preset_blob_len(3));
        let blob = PresetBlob::parse(&out).unwrap();
        assert_eq!(blob.count, 3);
        assert!(blob.entries().eq(entries.iter().copied()));
        assert_eq!(blob.entry(2), Some((100, 2.75)));
        assert_eq!(blob.entry(3), None);

        let mut out = [0u8; preset_blob_len(0)];
        let written = encode_preset_blob(0, b"", &[], &mut out).unwrap();
        assert_eq!(written, 61);
        let blob = PresetBlob::parse(&out[..written]).unwrap();
        assert_eq!(blob.mode, 0);
        assert_eq!(blob.count, 0);
        assert_eq!(blob.name, b"");
        assert!(blob.entries().next().is_none());
    }

    #[test]
    fn blob_rejects() {
        let mut out = [0u8; 61];
        out[0..4].copy_from_slice(b"XXXX");
        assert!(PresetBlob::parse(&out).is_none());

        let mut ver_buf = [0u8; PRESET_BLOB_HEADER_LEN];
        ver_buf[0..4].copy_from_slice(&PRESET_BLOB_MAGIC);
        ver_buf[4] = 99;
        assert!(PresetBlob::parse(&ver_buf).is_none());

        let mut ok = [0u8; 62];
        ok[0..4].copy_from_slice(&PRESET_BLOB_MAGIC);
        ok[4] = PRESET_BLOB_VERSION;
        ok[7..9].copy_from_slice(&2u16.to_le_bytes()); // 61 + 2*6 = 73
        assert!(PresetBlob::parse(&ok).is_none());

        let entries: &[(u16, f32)] = &[(1, 1.0)];
        let mut buf = [0u8; preset_blob_len(1)];
        encode_preset_blob(0, b"", entries, &mut buf).unwrap();
        buf[63] ^= 0x01;
        assert!(PresetBlob::parse(&buf).is_none());

        let mut short = [0u8; 14];
        short[0..4].copy_from_slice(&PRESET_BLOB_MAGIC);
        short[4] = PRESET_BLOB_VERSION;
        short[6] = 49;
        assert!(PresetBlob::parse(&short).is_none());
    }

    #[test]
    fn blob_rejects_trailing_garbage() {
        let entries: &[(u16, f32)] = &[(1, 1.0)];
        let mut buf = [0u8; preset_blob_len(1) + 1];
        encode_preset_blob(0, b"", entries, &mut buf[..preset_blob_len(1)]).unwrap();
        buf[preset_blob_len(1)] = 0xAA;
        assert!(PresetBlob::parse(&buf).is_none());
    }

    #[test]
    fn blob_rejects_corrupt_header_fields() {
        let entries: &[(u16, f32)] = &[(1, 1.0)];
        let mut buf = [0u8; preset_blob_len(1)];
        encode_preset_blob(0, b"test", entries, &mut buf).unwrap();

        let mut corrupt_mode = buf;
        corrupt_mode[5] = 1;
        assert!(PresetBlob::parse(&corrupt_mode).is_none());

        let mut corrupt_name = buf;
        corrupt_name[13] ^= 1;
        assert!(PresetBlob::parse(&corrupt_name).is_none());
    }

    /// Unknown mode, event, status bytes (Type, version, length in `wire_tests`)
    #[test]
    fn preset_parsers_reject_unknown_enum_values() {
        let mut b = PresetBegin {
            mode: Mode::Truck,
            seq: 0,
        }
        .encode();
        b[2] = 0xEE;
        assert_eq!(PresetBegin::parse(&b), None);

        let status = PresetStatus {
            slot: 0,
            event: PresetEvent::Info,
            status: PresetStatusCode::Ok,
            mode: 0,
            count: 0,
            crc32: 0,
            name_len: 0,
            name: [0; PRESET_NAME_MAX],
            seq: 0,
        }
        .encode();
        let mut b = status;
        b[3] = 5; // event
        assert_eq!(PresetStatus::parse(&b), None);
        let mut b = status;
        b[4] = 9; // status
        assert_eq!(PresetStatus::parse(&b), None);

        let mut b = PresetResetSlot {
            slot: 0,
            mode: Mode::Truck,
            seq: 0,
        }
        .encode();
        b[3] = 0xFF;
        assert_eq!(PresetResetSlot::parse(&b), None);

        let mut b = PresetState {
            active_slot: 0,
            startup_slot: 0,
            mode: Mode::Truck,
            flags: 0,
            seq: 0,
        }
        .encode();
        b[4] = 0xFF;
        assert_eq!(PresetState::parse(&b), None);
    }

    /// Three name-carrying packets share one name codec
    /// Offsets per type are pinned by `wire_tests` golden vectors
    #[test]
    fn preset_name_len_bounds() {
        // Empty name, seq immediately after length byte
        let p = PresetSave {
            slot: 0,
            name_len: 0,
            name: [0; PRESET_NAME_MAX],
            seq: 0x07,
        };
        assert_eq!(PresetSave::parse(&p.encode()), Some(p));

        // Over-max length in memory encodes as PRESET_NAME_MAX
        let p = PresetSave {
            slot: 1,
            name_len: 255,
            name: [b'y'; PRESET_NAME_MAX],
            seq: 0,
        };
        assert_eq!(p.name(), [b'y'; PRESET_NAME_MAX]);
        let encoded = p.encode();
        assert_eq!(encoded[3], PRESET_NAME_MAX as u8);
        let parsed = PresetSave::parse(&encoded).unwrap();
        assert_eq!(parsed.name_len, PRESET_NAME_MAX as u8);
        assert_eq!(parsed.name(), [b'y'; PRESET_NAME_MAX]);

        // Over-max wire length rejected
        let mut b = encoded;
        b[3] = PRESET_NAME_MAX as u8 + 1;
        assert_eq!(PresetSave::parse(&b), None);
    }

    #[test]
    fn preset_state_encodes_invalid_slots_canonically() {
        let p = PresetState {
            active_slot: 0xFF,
            startup_slot: 0xFE,
            mode: Mode::HPattern,
            flags: PRESET_STATE_DIRTY,
            seq: 1,
        };
        let encoded = p.encode();
        assert_eq!(encoded[2], 0);
        assert_eq!(encoded[3], 0);
        assert_eq!(
            PresetState::parse(&encoded),
            Some(PresetState {
                active_slot: 0,
                startup_slot: 0,
                ..p
            })
        );
    }

    #[test]
    fn preset_state_encode_masks_unknown_flags() {
        let p = PresetState {
            active_slot: 7,
            startup_slot: 8,
            mode: Mode::Truck,
            flags: PRESET_STATE_ACTIVE_VALID | 0xF0,
            seq: 2,
        };
        let encoded = p.encode();
        assert_eq!(encoded[5], PRESET_STATE_ACTIVE_VALID);
        assert_eq!(encoded[2], 7);
        assert_eq!(encoded[3], 0);
        assert_eq!(
            PresetState::parse(&encoded),
            Some(PresetState {
                startup_slot: 0,
                flags: PRESET_STATE_ACTIVE_VALID,
                ..p
            })
        );
    }

    #[test]
    fn preset_state_rejects_bad_flags() {
        let valid = PresetState {
            active_slot: 1,
            startup_slot: 2,
            mode: Mode::Sequential,
            flags: PRESET_STATE_ACTIVE_VALID | PRESET_STATE_STARTUP_VALID,
            seq: 3,
        }
        .encode();
        assert!(PresetState::parse(&valid).is_some());

        let mut unknown_flags = valid;
        unknown_flags[5] = PRESET_STATE_FLAGS_KNOWN | 0x80;
        assert_eq!(PresetState::parse(&unknown_flags), None);

        let mut noncanonical_active = valid;
        noncanonical_active[5] &= !PRESET_STATE_ACTIVE_VALID;
        assert_eq!(PresetState::parse(&noncanonical_active), None);

        let mut noncanonical_startup = valid;
        noncanonical_startup[5] &= !PRESET_STATE_STARTUP_VALID;
        assert_eq!(PresetState::parse(&noncanonical_startup), None);
    }
}
