//! XFER wire format transfer engine for `/run/syncro/hid/xfer`
//!
//! Every xfer-role message is [`XFER_REPORT_LEN`] bytes, zero padded
//!
//! Engine has no IO, caller owns time, files, HID fd, payload buffering
//! Timers use wrap-safe `now_ms: u32`
//!
//! Session setup
//!  * Push initiator runs [`Sender::open`] to retransmit OPEN until reply
//!    Pull initiator sends OPEN itself and receives
//!  * Responder parses OPEN, chooses resume offset, builds reply, then uses
//!    [`Sender::accepted`] (device sending a Pull) or [`Receiver::new`] /
//!    [`Receiver::resume`] (device receiving a Push, host receiving a Pull)
//!  * Responder with live session answers different-sid OPEN with
//!    [`XferStatus::Busy`] and host retries after live session DONE
//!
//! Engine never sees OPEN after setup:
//!
//! * Repeat OPEN on a live sid ignored by [`Receiver::on_report`]
//!   Caller (xferd) re-sends stored OPEN reply to cover loss
//! * For a finished sid, caller answers repeat OPEN with session DONE status
//!   [`Sender`] probes with OPEN resend to recover zero-length lost DONE

use crate::XFER_PROTO_VERSION;
use crate::crc32::Crc32;

// XFER uses independent 1024-byte reports on `/run/syncro/hid/xfer` (0xFF01)
// Shared length fixes consumer buffer size
pub const XFER_REPORT_LEN: usize = 1024;
pub const XFER_OPEN: u8 = 0x01;
pub const XFER_DATA: u8 = 0x02;
pub const XFER_ACK: u8 = 0x03;
pub const XFER_DONE: u8 = 0x04;
pub const XFER_LIST: u8 = 0x05;
pub const XFER_INFO: u8 = 0x06;
/// Command request and reply packet
pub const XFER_CMD: u8 = 0x07;

/// Common header has type, `XFER_PROTO_VERSION`, sid, reserved
pub const XFER_HDR_LEN: usize = 4;

/// Fixed [`XferOpen`] packet size
pub const XFER_OPEN_LEN: usize = 55;

/// DATA header before payload is common header + seq + len
pub const XFER_DATA_HDR_LEN: usize = XFER_HDR_LEN + 6;

/// Max payload bytes in one DATA report
pub const XFER_DATA_MAX: usize = XFER_REPORT_LEN - XFER_DATA_HDR_LEN;

/// Fixed [`XferAck`] packet size
pub const XFER_ACK_LEN: usize = 11;

/// Fixed [`XferDone`] packet size
pub const XFER_DONE_LEN: usize = 5;

/// Fixed [`XferListReq`] packet size
pub const XFER_LIST_REQ_LEN: usize = 7;

/// LIST reply header before entries
pub const XFER_LIST_HDR_LEN: usize = 8;

/// Wire size of one [`XferListEntry`]
pub const XFER_LIST_ENTRY_LEN: usize = 39;

/// Entries fitting in one LIST reply report
pub const XFER_LIST_ENTRIES_PER_PKT: usize =
    (XFER_REPORT_LEN - XFER_LIST_HDR_LEN) / XFER_LIST_ENTRY_LEN;

/// Fixed [`XferInfoReq`] packet size
pub const XFER_INFO_REQ_LEN: usize = 6;

/// INFO reply header before text chunk
pub const XFER_INFO_HDR_LEN: usize = 12;

/// Max text bytes in one INFO reply chunk
pub const XFER_INFO_TEXT_MAX: usize = XFER_REPORT_LEN - XFER_INFO_HDR_LEN;

/// [`XferCmdReq`] header size, arg follows
pub const XFER_CMD_REQ_LEN: usize = 7;

/// Max [`XferCmdReq`] arg bytes
pub const XFER_CMD_ARG_MAX: usize = 64;

/// CMD reply header before text
pub const XFER_CMD_HDR_LEN: usize = 8;

/// Max text bytes in one CMD reply
pub const XFER_CMD_TEXT_MAX: usize = XFER_REPORT_LEN - XFER_CMD_HDR_LEN;

// CMD ops
/// devflag status
pub const XFER_CMD_STATUS: u8 = 0x01;
/// devflag consent on
pub const XFER_CMD_DEV_ON: u8 = 0x02;
/// devflag consent off
pub const XFER_CMD_DEV_OFF: u8 = 0x03;
/// Build the consent loader tar
pub const XFER_CMD_PROV_LOADER: u8 = 0x04;
/// Sign the unit
pub const XFER_CMD_PROV_SIGN: u8 = 0x05;
/// Read the DeviceID public key
pub const XFER_CMD_PROV_DEVICEID_PUBKEY: u8 = 0x06;
/// Build the recovery pack
pub const XFER_CMD_PROV_RECOVERY: u8 = 0x07;
/// Read the PKHTH
pub const XFER_CMD_PROV_PKHTH: u8 = 0x08;
/// Fuse the PKHTH
pub const XFER_CMD_PROV_FUSE_PKHTH: u8 = 0x09;
/// Verify the unit
pub const XFER_CMD_PROV_VERIFY: u8 = 0x0A;
/// Close the unit
pub const XFER_CMD_PROV_CLOSE: u8 = 0x0B;
/// DeviceID attestation
pub const XFER_CMD_PROV_ATTEST: u8 = 0x0C;
/// Write the DeviceID slot
pub const XFER_CMD_PROV_DEVICEID_WRITE: u8 = 0x0D;
/// Sign an owner FSBL, arg = name of the pushed Raw BL2
pub const XFER_CMD_PROV_SIGN_FSBL: u8 = 0x0E;

/// Log file name of the recovery pack
pub const XFER_CMD_RECOVERY_NAME: &str = "recovery.bin";
/// Log file name of the consent loader tar
pub const XFER_CMD_LOADER_NAME: &str = "loader.tar";
/// Log file name of the signed FSBL
pub const XFER_CMD_SIGN_FSBL_NAME: &str = "fsbl.stm32";

/// Max transfer name length
pub const XFER_NAME_MAX: usize = 32;

/// `flags` bit requesting resume from receiver partial file
pub const XFER_FLAG_RESUME: u8 = 1 << 0;

/// Transfer direction, host view
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XferDir {
    /// host -> device
    #[default]
    Push = 0,
    /// device -> host
    Pull = 1,
}

impl XferDir {
    /// Discriminant order
    pub const ALL: [XferDir; 2] = [XferDir::Push, XferDir::Pull];

    pub fn from_u8(v: u8) -> Option<XferDir> {
        Self::ALL.into_iter().find(|d| *d as u8 == v)
    }
}

/// Transfer payload class (`Firmware` requires verified file)
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XferKind {
    #[default]
    Firmware = 0,
    Calib = 1,
    Log = 2,
    Raw = 3,
}

impl XferKind {
    /// Discriminant order
    pub const ALL: [XferKind; 4] = [
        XferKind::Firmware,
        XferKind::Calib,
        XferKind::Log,
        XferKind::Raw,
    ];

    pub fn from_u8(v: u8) -> Option<XferKind> {
        Self::ALL.into_iter().find(|k| *k as u8 == v)
    }

    /// Canonical lowercase slug for device spool directory
    pub fn slug(self) -> &'static str {
        match self {
            XferKind::Firmware => "firmware",
            XferKind::Calib => "calib",
            XferKind::Log => "log",
            XferKind::Raw => "raw",
        }
    }

    /// Decode canonical slug from [`XferKind::slug`]
    pub fn from_slug(s: &str) -> Option<XferKind> {
        Self::ALL.into_iter().find(|k| k.slug() == s)
    }
}

/// Status in OPEN replies, ACK, DONE, LIST/INFO/CMD replies
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XferStatus {
    #[default]
    Ok = 0,
    BadRequest = 1,
    BadName = 2,
    /// Retry after live session ends
    Busy = 3,
    NoSpace = 4,
    NotFound = 5,
    CrcMismatch = 6,
    LenMismatch = 7,
    Io = 8,
    Aborted = 9,
    Version = 10,
}

impl XferStatus {
    /// Discriminant order
    pub const ALL: [XferStatus; 11] = [
        XferStatus::Ok,
        XferStatus::BadRequest,
        XferStatus::BadName,
        XferStatus::Busy,
        XferStatus::NoSpace,
        XferStatus::NotFound,
        XferStatus::CrcMismatch,
        XferStatus::LenMismatch,
        XferStatus::Io,
        XferStatus::Aborted,
        XferStatus::Version,
    ];

    pub fn from_u8(v: u8) -> Option<XferStatus> {
        Self::ALL.into_iter().find(|s| *s as u8 == v)
    }

    /// Short status name for display tools
    pub fn name(self) -> &'static str {
        match self {
            XferStatus::Ok => "ok",
            XferStatus::BadRequest => "bad request",
            XferStatus::BadName => "bad name",
            XferStatus::Busy => "busy",
            XferStatus::NoSpace => "no space",
            XferStatus::NotFound => "not found",
            XferStatus::CrcMismatch => "crc mismatch",
            XferStatus::LenMismatch => "len mismatch",
            XferStatus::Io => "io",
            XferStatus::Aborted => "aborted",
            XferStatus::Version => "version",
        }
    }
}

/// XFER name validation: `[A-Za-z0-9._-]`, no leading `.`, `1..=32` bytes
///
/// Receivers reject an OPEN violating this with `XferStatus::BadName`
pub fn valid_xfer_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= XFER_NAME_MAX
        && name[0] != b'.'
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_hdr(buf: &[u8], ty: u8) -> bool {
    buf.len() >= XFER_HDR_LEN && buf[0] == ty && buf[1] == XFER_PROTO_VERSION
}

fn put_hdr(b: &mut [u8; XFER_REPORT_LEN], ty: u8, sid: u8) {
    b[0] = ty;
    b[1] = XFER_PROTO_VERSION;
    b[2] = sid;
    b[3] = 0;
}

/// OPEN request (host->device) and reply (device->host) share one type
///
/// Push fills `total_len`/`crc32`. Reply `offset` is device data start
/// (0, or resume point when `XFER_FLAG_RESUME` set and device has partial)
/// Pull reply carries `total_len`/`crc32`, host sends `offset` to resume
/// Reply supplies `status` and `credit`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferOpen {
    pub sid: u8,
    pub dir: XferDir,
    pub kind: XferKind,
    pub flags: u8,
    pub status: XferStatus,
    pub total_len: u32,
    pub crc32: u32,
    pub offset: u32,
    pub name: [u8; XFER_NAME_MAX],
    pub name_len: u8,
    /// Initial window in reports, from reply
    pub credit: u16,
}

impl XferOpen {
    /// Parse OPEN, reject short buffer, oversized name, bad enums/version
    pub fn parse(buf: &[u8]) -> Option<XferOpen> {
        if buf.len() < XFER_OPEN_LEN || !check_hdr(buf, XFER_OPEN) {
            return None;
        }
        let name_len = buf[20];
        if name_len as usize > XFER_NAME_MAX {
            return None;
        }
        let mut name = [0u8; XFER_NAME_MAX];
        name.copy_from_slice(&buf[21..53]);
        Some(XferOpen {
            sid: buf[2],
            dir: XferDir::from_u8(buf[4])?,
            kind: XferKind::from_u8(buf[5])?,
            flags: buf[6],
            status: XferStatus::from_u8(buf[7])?,
            total_len: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            crc32: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            offset: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            name,
            name_len,
            credit: u16::from_le_bytes([buf[53], buf[54]]),
        })
    }

    /// Zero-padded 1024-byte report
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_OPEN, self.sid);
        b[4] = self.dir as u8;
        b[5] = self.kind as u8;
        b[6] = self.flags;
        b[7] = self.status as u8;
        b[8..12].copy_from_slice(&self.total_len.to_le_bytes());
        b[12..16].copy_from_slice(&self.crc32.to_le_bytes());
        b[16..20].copy_from_slice(&self.offset.to_le_bytes());
        b[20] = self.name_len.min(XFER_NAME_MAX as u8);
        b[21..53].copy_from_slice(&self.name);
        b[53..55].copy_from_slice(&self.credit.to_le_bytes());
        b
    }

    pub fn name_bytes(&self) -> &[u8] {
        let n = (self.name_len as usize).min(XFER_NAME_MAX);
        &self.name[..n]
    }

    /// Copy at most [`XFER_NAME_MAX`] bytes of `name`, zero-pad rest
    pub fn set_name(&mut self, name: &[u8]) {
        let n = name.len().min(XFER_NAME_MAX);
        self.name = [0u8; XFER_NAME_MAX];
        self.name[..n].copy_from_slice(&name[..n]);
        self.name_len = n as u8;
    }

    /// OPEN reply while another session is live
    ///
    /// Host retries request after live session DONE
    pub fn busy(&self) -> [u8; XFER_REPORT_LEN] {
        XferOpen {
            status: XferStatus::Busy,
            credit: 0,
            ..*self
        }
        .encode()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferDataRef<'a> {
    pub sid: u8,
    /// 0 = first report at OPEN offset
    pub seq: u32,
    pub payload: &'a [u8],
}

impl<'a> XferDataRef<'a> {
    /// Parse DATA, reject bad header, `len > XFER_DATA_MAX`, short buffer
    pub fn parse(buf: &'a [u8]) -> Option<XferDataRef<'a>> {
        if buf.len() < XFER_DATA_HDR_LEN || !check_hdr(buf, XFER_DATA) {
            return None;
        }
        let len = u16::from_le_bytes([buf[8], buf[9]]) as usize;
        if len > XFER_DATA_MAX || buf.len() < XFER_DATA_HDR_LEN + len {
            return None;
        }
        Some(XferDataRef {
            sid: buf[2],
            seq: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            payload: &buf[XFER_DATA_HDR_LEN..XFER_DATA_HDR_LEN + len],
        })
    }
}

/// Zero-padded DATA report for `sid`/`seq` from caller-held slice
///
/// `payload` longer than [`XFER_DATA_MAX`] is truncated
pub fn encode_xfer_data(sid: u8, seq: u32, payload: &[u8]) -> [u8; XFER_REPORT_LEN] {
    let mut b = [0u8; XFER_REPORT_LEN];
    put_hdr(&mut b, XFER_DATA, sid);
    b[4..8].copy_from_slice(&seq.to_le_bytes());
    let len = payload.len().min(XFER_DATA_MAX);
    b[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    b[XFER_DATA_HDR_LEN..XFER_DATA_HDR_LEN + len].copy_from_slice(&payload[..len]);
    b
}

/// ACK, receiver->sender
///
/// Cumulative `next`, sender in-flight seqs `[next, next + credit)`
/// `credit` counts reports
///
/// Non-`Ok` status finishes sender with that status
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferAck {
    pub sid: u8,
    pub status: XferStatus,
    pub next: u32,
    pub credit: u16,
}

impl XferAck {
    pub fn parse(buf: &[u8]) -> Option<XferAck> {
        if buf.len() < XFER_ACK_LEN || !check_hdr(buf, XFER_ACK) {
            return None;
        }
        Some(XferAck {
            sid: buf[2],
            status: XferStatus::from_u8(buf[4])?,
            next: u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
            credit: u16::from_le_bytes([buf[9], buf[10]]),
        })
    }

    /// Zero-padded 1024-byte report
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_ACK, self.sid);
        b[4] = self.status as u8;
        b[5..9].copy_from_slice(&self.next.to_le_bytes());
        b[9..11].copy_from_slice(&self.credit.to_le_bytes());
        b
    }
}

/// Receiver sends DONE after `total_len` and whole-file CRC verify
/// `Aborted` from either side cancels, terminal for both
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferDone {
    pub sid: u8,
    pub status: XferStatus,
}

impl XferDone {
    pub fn parse(buf: &[u8]) -> Option<XferDone> {
        if buf.len() < XFER_DONE_LEN || !check_hdr(buf, XFER_DONE) {
            return None;
        }
        Some(XferDone {
            sid: buf[2],
            status: XferStatus::from_u8(buf[4])?,
        })
    }

    /// Zero-padded 1024-byte report
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_DONE, self.sid);
        b[4] = self.status as u8;
        b
    }
}

/// LIST request, host->device
/// Session-less (sid = 0), allowed during an active transfer
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferListReq {
    pub kind: XferKind,
    pub start_index: u16,
}

impl XferListReq {
    pub fn parse(buf: &[u8]) -> Option<XferListReq> {
        if buf.len() < XFER_LIST_REQ_LEN || !check_hdr(buf, XFER_LIST) {
            return None;
        }
        Some(XferListReq {
            kind: XferKind::from_u8(buf[4])?,
            start_index: u16::from_le_bytes([buf[5], buf[6]]),
        })
    }

    /// Zero-padded 1024-byte report (sid = 0)
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_LIST, 0);
        b[4] = self.kind as u8;
        b[5..7].copy_from_slice(&self.start_index.to_le_bytes());
        b
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferListEntry {
    pub index: u16,
    pub size: u32,
    pub name_len: u8,
    pub name: [u8; XFER_NAME_MAX],
}

impl XferListEntry {
    /// Copy at most [`XFER_NAME_MAX`] bytes of `name`, zero-pad rest
    pub fn set_name(&mut self, name: &[u8]) {
        let n = name.len().min(XFER_NAME_MAX);
        self.name = [0u8; XFER_NAME_MAX];
        self.name[..n].copy_from_slice(&name[..n]);
        self.name_len = n as u8;
    }

    pub fn name_bytes(&self) -> &[u8] {
        let n = (self.name_len as usize).min(XFER_NAME_MAX);
        &self.name[..n]
    }
}

/// LIST reply, device->host
/// Entries packed into one report
/// Host paginates with `start_index` while `more` is set
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferListReply {
    pub kind: XferKind,
    pub status: XferStatus,
    pub more: bool,
    pub count: u8,
    pub entries: [XferListEntry; XFER_LIST_ENTRIES_PER_PKT],
}

impl Default for XferListReply {
    fn default() -> Self {
        Self::new(XferKind::default())
    }
}

impl XferListReply {
    /// Empty reply for `kind`
    pub fn new(kind: XferKind) -> Self {
        XferListReply {
            kind,
            status: XferStatus::Ok,
            more: false,
            count: 0,
            entries: [XferListEntry::default(); XFER_LIST_ENTRIES_PER_PKT],
        }
    }

    /// Parse LIST reply, reject `count` beyond one report
    pub fn parse(buf: &[u8]) -> Option<XferListReply> {
        if buf.len() < XFER_LIST_HDR_LEN || !check_hdr(buf, XFER_LIST) {
            return None;
        }
        let count = buf[6];
        if count as usize > XFER_LIST_ENTRIES_PER_PKT
            || buf.len() < XFER_LIST_HDR_LEN + count as usize * XFER_LIST_ENTRY_LEN
        {
            return None;
        }
        let mut entries = [XferListEntry::default(); XFER_LIST_ENTRIES_PER_PKT];
        for (i, e) in entries.iter_mut().enumerate().take(count as usize) {
            let o = XFER_LIST_HDR_LEN + i * XFER_LIST_ENTRY_LEN;
            if buf[o + 6] as usize > XFER_NAME_MAX {
                return None;
            }
            let mut name = [0u8; XFER_NAME_MAX];
            name.copy_from_slice(&buf[o + 7..o + 7 + XFER_NAME_MAX]);
            *e = XferListEntry {
                index: u16::from_le_bytes([buf[o], buf[o + 1]]),
                size: u32::from_le_bytes([buf[o + 2], buf[o + 3], buf[o + 4], buf[o + 5]]),
                name_len: buf[o + 6],
                name,
            };
        }
        Some(XferListReply {
            kind: XferKind::from_u8(buf[4])?,
            status: XferStatus::from_u8(buf[5])?,
            more: buf[7] != 0,
            count,
            entries,
        })
    }

    /// Zero-padded 1024-byte report (sid = 0)
    ///
    /// `count` clamped to [`XFER_LIST_ENTRIES_PER_PKT`]
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_LIST, 0);
        b[4] = self.kind as u8;
        b[5] = self.status as u8;
        let count = (self.count as usize).min(XFER_LIST_ENTRIES_PER_PKT);
        b[6] = count as u8;
        b[7] = self.more as u8;
        for (i, e) in self.entries.iter().enumerate().take(count) {
            let o = XFER_LIST_HDR_LEN + i * XFER_LIST_ENTRY_LEN;
            b[o..o + 2].copy_from_slice(&e.index.to_le_bytes());
            b[o + 2..o + 6].copy_from_slice(&e.size.to_le_bytes());
            b[o + 6] = e.name_len.min(XFER_NAME_MAX as u8);
            b[o + 7..o + 7 + XFER_NAME_MAX].copy_from_slice(&e.name);
        }
        b
    }

    /// Valid entries, clamped to `count` and report bound
    pub fn entries(&self) -> &[XferListEntry] {
        let n = (self.count as usize).min(XFER_LIST_ENTRIES_PER_PKT);
        &self.entries[..n]
    }
}

/// INFO request, host->device, for one chunk at `offset`
/// Session-less (sid = 0), answered at any time, even during transfer
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XferInfoReq {
    pub offset: u16,
}

impl XferInfoReq {
    pub fn parse(buf: &[u8]) -> Option<XferInfoReq> {
        if buf.len() < XFER_INFO_REQ_LEN || !check_hdr(buf, XFER_INFO) {
            return None;
        }
        Some(XferInfoReq {
            offset: u16::from_le_bytes([buf[4], buf[5]]),
        })
    }

    /// Zero-padded 1024-byte report (sid = 0)
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_INFO, 0);
        b[4..6].copy_from_slice(&self.offset.to_le_bytes());
        b
    }
}

/// INFO reply chunk, device->host, `text` from UTF-8 `KEY=VAL\n` blob
/// Host concatenates chunks until `more` is clear
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferInfoChunk<'a> {
    pub status: XferStatus,
    pub total_len: u16,
    pub offset: u16,
    pub more: bool,
    pub text: &'a [u8],
}

// Session-less helpers centralize paging rules
// Device parses request, builds reply, writes report
// Host fetchers are IO-free, caller owns HID fd and timing

impl<'a> XferInfoChunk<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<XferInfoChunk<'a>> {
        if buf.len() < XFER_INFO_HDR_LEN || !check_hdr(buf, XFER_INFO) {
            return None;
        }
        let len = u16::from_le_bytes([buf[9], buf[10]]) as usize;
        if len > XFER_INFO_TEXT_MAX || buf.len() < XFER_INFO_HDR_LEN + len {
            return None;
        }
        Some(XferInfoChunk {
            status: XferStatus::from_u8(buf[4])?,
            total_len: u16::from_le_bytes([buf[5], buf[6]]),
            offset: u16::from_le_bytes([buf[7], buf[8]]),
            more: buf[11] != 0,
            text: &buf[XFER_INFO_HDR_LEN..XFER_INFO_HDR_LEN + len],
        })
    }

    /// Zero-padded 1024-byte report (sid = 0)
    ///
    /// `text` longer than [`XFER_INFO_TEXT_MAX`] is truncated
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_INFO, 0);
        b[4] = self.status as u8;
        b[5..7].copy_from_slice(&self.total_len.to_le_bytes());
        b[7..9].copy_from_slice(&self.offset.to_le_bytes());
        let len = self.text.len().min(XFER_INFO_TEXT_MAX);
        b[9..11].copy_from_slice(&(len as u16).to_le_bytes());
        b[11] = self.more as u8;
        b[XFER_INFO_HDR_LEN..XFER_INFO_HDR_LEN + len].copy_from_slice(&self.text[..len]);
        b
    }
}

/// Build single INFO chunk answering `req` from `blob`
///
/// One chunk at `req.offset`, `more = end < len`
/// Blobs truncate at `u16::MAX` for u16 offsets
/// `offset` past end answers `BadRequest` with empty text
pub fn info_reply(req: &XferInfoReq, blob: &[u8]) -> [u8; XFER_REPORT_LEN] {
    let blob = &blob[..blob.len().min(u16::MAX as usize)];
    let total_len = blob.len() as u16;
    let start = req.offset as usize;
    if start > blob.len() {
        return XferInfoChunk {
            status: XferStatus::BadRequest,
            total_len,
            offset: req.offset,
            more: false,
            text: &[],
        }
        .encode();
    }
    let end = (start + XFER_INFO_TEXT_MAX).min(blob.len());
    XferInfoChunk {
        status: XferStatus::Ok,
        total_len,
        offset: req.offset,
        more: end < blob.len(),
        text: &blob[start..end],
    }
    .encode()
}

/// Command request, host->device, session-less (sid = 0)
///
/// `op` @4, `arg_len` u16 LE @5, `arg` @7, at most [`XFER_CMD_ARG_MAX`] bytes
/// Device runs fixed allowlist and answers with [`XferCmdReply`]
/// Unknown op answers `BadRequest`. No generic shell
/// Host sends one request at a time and retransmits until reply
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferCmdReq {
    pub op: u8,
    arg_len: u8,
    // zero past arg_len, so derived PartialEq holds
    arg: [u8; XFER_CMD_ARG_MAX],
}

impl XferCmdReq {
    pub fn new(op: u8) -> XferCmdReq {
        XferCmdReq {
            op,
            arg_len: 0,
            arg: [0u8; XFER_CMD_ARG_MAX],
        }
    }

    /// `None` when `arg` exceeds [`XFER_CMD_ARG_MAX`]
    pub fn with_arg(op: u8, arg: &[u8]) -> Option<XferCmdReq> {
        if arg.len() > XFER_CMD_ARG_MAX {
            return None;
        }
        let mut r = XferCmdReq::new(op);
        r.arg_len = arg.len() as u8;
        r.arg[..arg.len()].copy_from_slice(arg);
        Some(r)
    }

    pub fn arg(&self) -> &[u8] {
        &self.arg[..self.arg_len as usize]
    }

    pub fn parse(buf: &[u8]) -> Option<XferCmdReq> {
        if buf.len() < XFER_CMD_REQ_LEN || !check_hdr(buf, XFER_CMD) {
            return None;
        }
        let n = u16::from_le_bytes([buf[5], buf[6]]) as usize;
        let arg = buf.get(XFER_CMD_REQ_LEN..XFER_CMD_REQ_LEN + n)?;
        XferCmdReq::with_arg(buf[4], arg)
    }

    /// Zero-padded 1024-byte report (sid = 0)
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_CMD, 0);
        b[4] = self.op;
        let n = self.arg_len as usize;
        b[5..7].copy_from_slice(&(n as u16).to_le_bytes());
        b[XFER_CMD_REQ_LEN..XFER_CMD_REQ_LEN + n].copy_from_slice(&self.arg[..n]);
        b
    }
}

/// Command reply, device->host, `text` is UTF-8 status output
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferCmdReply<'a> {
    pub status: XferStatus,
    pub op: u8,
    pub text: &'a [u8],
}

impl<'a> XferCmdReply<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<XferCmdReply<'a>> {
        if buf.len() < XFER_CMD_HDR_LEN || !check_hdr(buf, XFER_CMD) {
            return None;
        }
        let len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
        if len > XFER_CMD_TEXT_MAX || buf.len() < XFER_CMD_HDR_LEN + len {
            return None;
        }
        Some(XferCmdReply {
            status: XferStatus::from_u8(buf[4])?,
            op: buf[5],
            text: &buf[XFER_CMD_HDR_LEN..XFER_CMD_HDR_LEN + len],
        })
    }

    /// Zero-padded 1024-byte report (sid = 0)
    ///
    /// `text` longer than [`XFER_CMD_TEXT_MAX`] is truncated
    pub fn encode(&self) -> [u8; XFER_REPORT_LEN] {
        let mut b = [0u8; XFER_REPORT_LEN];
        put_hdr(&mut b, XFER_CMD, 0);
        b[4] = self.status as u8;
        b[5] = self.op;
        let len = self.text.len().min(XFER_CMD_TEXT_MAX);
        b[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        b[XFER_CMD_HDR_LEN..XFER_CMD_HDR_LEN + len].copy_from_slice(&self.text[..len]);
        b
    }
}

/// Build single CMD reply for `op` with `status` and UTF-8 `text`
///
/// `text` longer than [`XFER_CMD_TEXT_MAX`] is truncated
pub fn cmd_reply(op: u8, status: XferStatus, text: &[u8]) -> [u8; XFER_REPORT_LEN] {
    XferCmdReply { status, op, text }.encode()
}

/// Build LIST page answering `req` from `files`
///
/// `files` yields `(name, size)` in listing order
/// Skip before `req.start_index`, pack up to [`XFER_LIST_ENTRIES_PER_PKT`]
/// entries with absolute `index`, `more` when entries remain
pub fn list_reply<'a>(
    req: &XferListReq,
    files: impl Iterator<Item = (&'a [u8], u32)>,
) -> [u8; XFER_REPORT_LEN] {
    let mut reply = XferListReply::new(req.kind);
    let mut it = files.enumerate().skip(req.start_index as usize);
    for _ in 0..XFER_LIST_ENTRIES_PER_PKT {
        match it.next() {
            Some((i, (name, size))) => {
                let e = &mut reply.entries[reply.count as usize];
                e.index = i as u16;
                e.size = size;
                e.set_name(name);
                reply.count += 1;
            }
            None => break,
        }
    }
    reply.more = it.next().is_some();
    reply.encode()
}

/// LIST reply with error status and no entries
pub fn list_error(kind: XferKind, status: XferStatus) -> [u8; XFER_REPORT_LEN] {
    let mut reply = XferListReply::new(kind);
    reply.status = status;
    reply.encode()
}

/// Outcome of one report fed to [`InfoFetch`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfoEvent<'a> {
    /// Non-INFO report or chunk for another offset (stale, duplicate)
    Ignored,
    /// Chunk at expected offset, caller appends `bytes`
    /// Next [`InfoFetch::request`] needed while `more` is set
    Text { bytes: &'a [u8], more: bool },
    /// Non-Ok status or chunk framing error
    Failed(XferStatus),
}

/// Host side of session-less INFO exchange
/// One retransmittable request per chunk offset
///
/// Write [`InfoFetch::request`] and resend every ~50 ms until reply
/// Timeout ~2 s. On [`InfoEvent::Text`] append `bytes`
/// With `more` set, continue with the next `request()`
#[derive(Clone, Debug)]
pub struct InfoFetch {
    offset: u16,
    total_len: Option<u16>,
}

impl Default for InfoFetch {
    fn default() -> Self {
        Self::new()
    }
}

impl InfoFetch {
    pub fn new() -> Self {
        InfoFetch {
            offset: 0,
            total_len: None,
        }
    }

    /// Retransmittable request for current offset
    pub fn request(&self) -> [u8; XFER_REPORT_LEN] {
        XferInfoReq {
            offset: self.offset,
        }
        .encode()
    }

    pub fn on_report<'a>(&mut self, buf: &'a [u8]) -> InfoEvent<'a> {
        let Some(chunk) = XferInfoChunk::parse(buf) else {
            return InfoEvent::Ignored;
        };
        if chunk.status != XferStatus::Ok {
            return InfoEvent::Failed(chunk.status);
        }
        if chunk.offset != self.offset {
            return InfoEvent::Ignored;
        }
        match self.total_len {
            Some(t) if t != chunk.total_len => return InfoEvent::Failed(XferStatus::BadRequest),
            None => self.total_len = Some(chunk.total_len),
            _ => {}
        }
        let next = chunk.offset as usize + chunk.text.len();
        // Empty non-final chunk has no advance
        // Final chunk ends at `total_len`, offsets stay within u16
        if (chunk.more && (chunk.text.is_empty() || next > u16::MAX as usize))
            || (!chunk.more && next != chunk.total_len as usize)
        {
            return InfoEvent::Failed(XferStatus::LenMismatch);
        }
        self.offset = next as u16;
        InfoEvent::Text {
            bytes: chunk.text,
            more: chunk.more,
        }
    }
}

/// Outcome of one report fed to [`ListFetch`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListEvent<'a> {
    /// Non-LIST report or stale page for this fetch
    Ignored,
    /// Page at expected `start_index`
    /// Stop when `more` clear or `entries` empty
    Entries {
        entries: &'a [XferListEntry],
        more: bool,
    },
    /// Non-Ok status
    Failed(XferStatus),
}

/// Host side of session-less LIST exchange
/// One retransmittable request per `start_index`
///
/// Write [`ListFetch::request`] and resend every ~50 ms until reply
/// Timeout ~2 s. On [`ListEvent::Entries`] consume page
/// Stop when `more` clear or page empty, else continue with `request()`
#[derive(Clone, Debug)]
pub struct ListFetch {
    kind: XferKind,
    next_index: u16,
    reply: XferListReply,
}

impl ListFetch {
    pub fn new(kind: XferKind) -> Self {
        ListFetch {
            kind,
            next_index: 0,
            reply: XferListReply::new(kind),
        }
    }

    /// Retransmittable request for next `start_index`
    pub fn request(&self) -> [u8; XFER_REPORT_LEN] {
        XferListReq {
            kind: self.kind,
            start_index: self.next_index,
        }
        .encode()
    }

    pub fn on_report(&mut self, buf: &[u8]) -> ListEvent<'_> {
        let Some(reply) = XferListReply::parse(buf) else {
            return ListEvent::Ignored;
        };
        if reply.kind != self.kind {
            return ListEvent::Ignored;
        }
        if reply.status != XferStatus::Ok {
            return ListEvent::Failed(reply.status);
        }
        let entries = reply.entries();
        // Late duplicate page restarts at an older index
        // Empty page is final
        if let Some(first) = entries.first()
            && first.index != self.next_index
        {
            return ListEvent::Ignored;
        }
        if let Some(last) = entries.last() {
            self.next_index = last.index.saturating_add(1);
        }
        let more = reply.more;
        self.reply = reply;
        ListEvent::Entries {
            entries: self.reply.entries(),
            more,
        }
    }
}

/// Wrap-safe elapsed time `now - then` across u32 wrap
fn elapsed(now: u32, then: u32) -> u32 {
    now.wrapping_sub(then)
}

/// Reports in `[offset, total_len)` at [`XFER_DATA_MAX`] bytes
fn seq_count(offset: u32, total_len: u32) -> u32 {
    if total_len <= offset {
        return 0;
    }
    (total_len - offset).div_ceil(XFER_DATA_MAX as u32)
}

/// Defaults target ~1 report/ms USB interrupt pacing
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferConfig {
    /// Retransmission timeout for the oldest unacked report
    pub rto_ms: u32,
    /// No-progress timeout before session abort
    pub stall_ms: u32,
    /// Receiver-advertised window in reports
    pub credit: u16,
    /// Timed-ACK delay with `credit / 2` report coalescing
    pub ack_delay_ms: u32,
}

impl Default for XferConfig {
    fn default() -> Self {
        XferConfig {
            rto_ms: 50,
            stall_ms: 3000,
            credit: 16,
            ack_delay_ms: 5,
        }
    }
}

/// Caller action returned by [`Sender::poll`]
// Whole reports travel by value to avoid alloc in `no_std`
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderAction {
    /// Emit this report as-is: OPEN (re)transmit, DONE(Aborted), probe resend
    Send([u8; XFER_REPORT_LEN]),
    /// Fetch `len` bytes at file `offset` and send with
    /// `Sender::encode_data(seq, &bytes)`
    SendData { seq: u32, offset: u32, len: u16 },
    /// Terminal status
    Done(XferStatus),
    /// Window full, or waiting for ACK/DONE/open reply
    Idle,
}

/// Outcome of a report handed to [`Sender`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderEvent {
    /// OPEN reply accepted with session parameters
    Opened { offset: u32, credit: u16 },
    /// Window advanced to `next`
    Acked { next: u32 },
    /// Terminal status
    Done(XferStatus),
    /// Wrong sid, malformed packet, or wrong phase
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SenderPhase {
    /// OPEN emitted, awaiting reply
    Handshake,
    /// Data flowing
    Transfer,
    /// All data acked or none to send, awaiting DONE
    AwaitDone,
    /// Terminal with `result` set
    Finished,
}

/// Go-back-N sender for both directions, host Push and device Pull
/// [`Sender::open`] also handles the OPEN handshake
pub struct Sender {
    cfg: XferConfig,
    phase: SenderPhase,
    open: XferOpen,
    sid: u8,
    base_offset: u32,
    total_len: u32,
    credit: u16,
    nseq: u32,
    base: u32,
    next_tx: u32,
    rto_t: u32,
    open_t: Option<u32>,
    /// Fast-retransmitted `base`
    /// One fast rewind per recovery episode
    /// Gap ACKs ignored until advance or RTO rewind
    fr_base: Option<u32>,
    last_progress: u32,
    result: Option<XferStatus>,
    abort_unsent: bool,
}

impl Sender {
    /// Push emits OPEN via `poll`, adopts reply `offset` & `credit`
    /// `open.status`/`open.credit` ignored, reply-only fields
    /// `None` for a Pull, whose initiator receives with [`Receiver`]
    /// Device sends a Pull via [`Sender::accepted`]
    pub fn open(open: XferOpen, now_ms: u32, cfg: XferConfig) -> Option<Sender> {
        if open.dir != XferDir::Push {
            return None;
        }
        Some(Sender {
            cfg,
            phase: SenderPhase::Handshake,
            sid: open.sid,
            base_offset: open.offset,
            total_len: open.total_len,
            credit: 0,
            nseq: 0,
            base: 0,
            next_tx: 0,
            rto_t: now_ms,
            open_t: None, // None = OPEN not yet emitted
            fr_base: None,
            last_progress: now_ms,
            result: None,
            abort_unsent: false,
            open,
        })
    }

    /// Pull responder (device sending) after OPEN exchange by hand
    /// Session starts at `offset` with `credit`
    pub fn accepted(
        sid: u8,
        total_len: u32,
        crc32: u32,
        offset: u32,
        credit: u16,
        now_ms: u32,
        cfg: XferConfig,
    ) -> Sender {
        let nseq = seq_count(offset, total_len);
        Sender {
            cfg,
            phase: if nseq == 0 {
                SenderPhase::AwaitDone
            } else {
                SenderPhase::Transfer
            },
            // AwaitDone probe re-sends OPEN for zero-length session
            // Probe recovers lost DONE
            open: XferOpen {
                sid,
                dir: XferDir::Pull,
                total_len,
                crc32,
                offset,
                credit,
                ..XferOpen::default()
            },
            sid,
            base_offset: offset,
            total_len,
            credit: credit.max(1),
            nseq,
            base: 0,
            next_tx: 0,
            rto_t: now_ms,
            open_t: Some(now_ms),
            fr_base: None,
            last_progress: now_ms,
            result: None,
            abort_unsent: false,
        }
    }

    /// Terminal status, `None` while live
    pub fn result(&self) -> Option<XferStatus> {
        self.result
    }

    /// Reports in `[base_offset, total_len)`
    pub fn report_count(&self) -> u32 {
        self.nseq
    }

    /// Highest acked seq, cumulative ACK base
    pub fn acked(&self) -> u32 {
        self.base
    }

    /// Cancel session
    ///
    /// Next `poll` returns `Send(DONE Aborted)`, then `Done(Aborted)`
    /// Emit on suspected-dead link even if write fails
    pub fn abort(&mut self) {
        if self.result.is_none() {
            self.start_abort();
        }
    }

    fn start_abort(&mut self) {
        self.phase = SenderPhase::Finished;
        self.result = Some(XferStatus::Aborted);
        self.abort_unsent = true;
    }

    fn finish(&mut self, status: XferStatus) {
        self.phase = SenderPhase::Finished;
        self.result = Some(status);
    }

    fn abort_report(&self) -> [u8; XFER_REPORT_LEN] {
        XferDone {
            sid: self.sid,
            status: XferStatus::Aborted,
        }
        .encode()
    }

    /// DATA report for `SendData` from caller-held slice
    pub fn encode_data(&self, seq: u32, payload: &[u8]) -> [u8; XFER_REPORT_LEN] {
        encode_xfer_data(self.sid, seq, payload)
    }

    /// File offset and byte count of report `seq`
    fn span(&self, seq: u32) -> (u32, u16) {
        let offset = self.base_offset + seq * XFER_DATA_MAX as u32;
        let len = (self.total_len - offset).min(XFER_DATA_MAX as u32) as u16;
        (offset, len)
    }

    pub fn poll(&mut self, now_ms: u32) -> SenderAction {
        loop {
            if let Some(status) = self.result {
                if self.abort_unsent {
                    self.abort_unsent = false;
                    return SenderAction::Send(self.abort_report());
                }
                return SenderAction::Done(status);
            }
            if elapsed(now_ms, self.last_progress) >= self.cfg.stall_ms {
                self.start_abort();
                continue;
            }
            match self.phase {
                // Defensive branch for `result` set with Finished
                SenderPhase::Finished => return SenderAction::Done(XferStatus::Aborted),
                SenderPhase::Handshake => {
                    let due = match self.open_t {
                        None => true,
                        Some(t) => elapsed(now_ms, t) >= self.cfg.rto_ms,
                    };
                    if due {
                        self.open_t = Some(now_ms);
                        return SenderAction::Send(self.open.encode());
                    }
                    return SenderAction::Idle;
                }
                SenderPhase::Transfer => {
                    // Go-back-N RTO on oldest unacked report rewinds `next_tx`
                    if self.base < self.next_tx && elapsed(now_ms, self.rto_t) >= self.cfg.rto_ms {
                        self.next_tx = self.base;
                        self.fr_base = None; // allow a fresh fast retransmit
                    }
                    if self.next_tx < self.nseq && self.next_tx - self.base < self.credit as u32 {
                        let seq = self.next_tx;
                        let (offset, len) = self.span(seq);
                        if self.base == self.next_tx {
                            self.rto_t = now_ms;
                        }
                        self.next_tx += 1;
                        return SenderAction::SendData { seq, offset, len };
                    }
                    return SenderAction::Idle;
                }
                SenderPhase::AwaitDone => {
                    // DONE loss recovery, resend last DATA report
                    // Finished receiver re-sends DONE on repeat DATA
                    // Zero-length session probes with repeat OPEN
                    // Caller answers repeat OPEN for finished sid with DONE
                    if elapsed(now_ms, self.rto_t) >= self.cfg.rto_ms {
                        self.rto_t = now_ms;
                        if self.nseq == 0 {
                            return SenderAction::Send(self.open.encode());
                        }
                        let seq = self.nseq - 1;
                        let (offset, len) = self.span(seq);
                        return SenderAction::SendData { seq, offset, len };
                    }
                    return SenderAction::Idle;
                }
            }
        }
    }

    /// Ingest an OPEN reply / ACK / DONE
    pub fn on_report(&mut self, buf: &[u8], now_ms: u32) -> SenderEvent {
        if buf.len() < 2 {
            return SenderEvent::Ignored;
        }
        match self.phase {
            SenderPhase::Handshake => {
                let Some(r) = XferOpen::parse(buf) else {
                    return SenderEvent::Ignored;
                };
                if r.sid != self.sid {
                    return SenderEvent::Ignored;
                }
                if r.status != XferStatus::Ok {
                    self.finish(r.status);
                    return SenderEvent::Done(r.status);
                }
                if r.credit == 0 {
                    // Unset reply-only `credit` marks own request echo
                    return SenderEvent::Ignored;
                }
                if r.offset > self.total_len {
                    self.finish(XferStatus::BadRequest);
                    return SenderEvent::Done(XferStatus::BadRequest);
                }
                self.base_offset = r.offset;
                self.credit = r.credit.max(1);
                self.nseq = seq_count(r.offset, self.total_len);
                self.base = 0;
                self.next_tx = 0;
                self.last_progress = now_ms;
                self.rto_t = now_ms;
                self.phase = if self.nseq == 0 {
                    SenderPhase::AwaitDone
                } else {
                    SenderPhase::Transfer
                };
                SenderEvent::Opened {
                    offset: r.offset,
                    credit: self.credit,
                }
            }
            SenderPhase::Transfer | SenderPhase::AwaitDone => match buf[0] {
                XFER_ACK => {
                    let Some(ack) = XferAck::parse(buf) else {
                        return SenderEvent::Ignored;
                    };
                    if ack.sid != self.sid {
                        return SenderEvent::Ignored;
                    }
                    if ack.status != XferStatus::Ok {
                        self.finish(ack.status);
                        return SenderEvent::Done(ack.status);
                    }
                    if ack.next > self.nseq || ack.next < self.base {
                        return SenderEvent::Ignored;
                    }
                    if ack.credit > 0 {
                        self.credit = ack.credit;
                    }
                    // Gap ACK carries stuck `next` on missing report
                    // Rewind once per episode instead of waiting out RTO
                    if ack.next == self.base
                        && self.base < self.next_tx
                        && self.fr_base != Some(self.base)
                    {
                        self.fr_base = Some(self.base);
                        self.next_tx = self.base;
                        self.rto_t = now_ms;
                    }
                    let advanced = ack.next > self.base;
                    self.base = ack.next;
                    // Late cumulative ACK after RTO rewind can pass `next_tx`
                    if self.next_tx < self.base {
                        self.next_tx = self.base;
                    }
                    if advanced {
                        self.last_progress = now_ms;
                        self.fr_base = None; // episode over
                        // Restart RTO on advance for oldest unacked report
                        self.rto_t = now_ms;
                        if self.base == self.nseq && self.phase == SenderPhase::Transfer {
                            self.phase = SenderPhase::AwaitDone;
                        }
                    }
                    SenderEvent::Acked { next: ack.next }
                }
                XFER_DONE => {
                    let Some(done) = XferDone::parse(buf) else {
                        return SenderEvent::Ignored;
                    };
                    if done.sid != self.sid {
                        return SenderEvent::Ignored;
                    }
                    self.finish(done.status);
                    SenderEvent::Done(done.status)
                }
                _ => SenderEvent::Ignored,
            },
            SenderPhase::Finished => SenderEvent::Ignored,
        }
    }
}

/// What `Receiver::on_report` produced
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiverEvent<'a> {
    /// In-order payload at file `offset`
    /// Out-of-order reports dropped without a reorder buffer
    Data { offset: u32, bytes: &'a [u8] },
    /// Emit report for immediate gap/duplicate ACK
    /// DONE resend when DATA arrives for a finished sid
    Reply([u8; XFER_REPORT_LEN]),
    /// Terminal status with DONE report when receiver concludes
    /// `reply` is None when peer's DONE only cancels us
    Done {
        status: XferStatus,
        reply: Option<[u8; XFER_REPORT_LEN]>,
    },
    /// Wrong sid, bad packet, rejected input (short non-final report,
    /// stray seq)
    Ignored,
}

/// Go-back-N receiver for both directions, device Push and host Pull
/// Incremental CRC over accepted prefix
pub struct Receiver {
    cfg: XferConfig,
    sid: u8,
    base_offset: u32,
    total_len: u32,
    expect_crc: u32,
    credit: u16,
    nseq: u32,
    next: u32,
    got: u32,
    crc: Crc32,
    unacked: u32,
    ack_t: u32,
    terminal: Option<XferStatus>,
    done_sent: bool,
    abort: bool,
}

impl Receiver {
    /// New session `[offset, total_len)`
    /// Verify final CRC against `expect_crc` with seeded prefix
    pub fn new(
        sid: u8,
        total_len: u32,
        expect_crc: u32,
        offset: u32,
        now_ms: u32,
        cfg: XferConfig,
    ) -> Receiver {
        Self::build(sid, total_len, expect_crc, offset, None, now_ms, cfg)
    }

    /// Resume with caller-supplied `[0, offset)` prefix
    /// `prefix_crc` is finalized `crc32(&file[..offset])`
    pub fn resume(
        sid: u8,
        total_len: u32,
        expect_crc: u32,
        offset: u32,
        prefix_crc: u32,
        now_ms: u32,
        cfg: XferConfig,
    ) -> Receiver {
        Self::build(
            sid,
            total_len,
            expect_crc,
            offset,
            Some(prefix_crc),
            now_ms,
            cfg,
        )
    }

    fn build(
        sid: u8,
        total_len: u32,
        expect_crc: u32,
        offset: u32,
        prefix_crc: Option<u32>,
        now_ms: u32,
        cfg: XferConfig,
    ) -> Receiver {
        let mut r = Receiver {
            cfg,
            sid,
            base_offset: offset,
            total_len,
            expect_crc,
            credit: cfg.credit.max(1),
            nseq: seq_count(offset, total_len),
            next: 0,
            got: 0,
            crc: match prefix_crc {
                Some(c) => Crc32::resume_from(c),
                None => Crc32::new(),
            },
            unacked: 0,
            ack_t: now_ms,
            terminal: None,
            done_sent: false,
            abort: false,
        };
        if offset > total_len {
            r.terminal = Some(XferStatus::BadRequest);
        } else if r.nseq == 0 {
            // Zero-length or complete resume verifies immediately
            let status = if r.crc.finalize() == expect_crc {
                XferStatus::Ok
            } else {
                XferStatus::CrcMismatch
            };
            r.terminal = Some(status);
        }
        r
    }

    /// Terminal status, `None` while live
    pub fn status(&self) -> Option<XferStatus> {
        self.terminal
    }

    /// Next expected seq, cumulative
    pub fn next(&self) -> u32 {
        self.next
    }

    /// Cancel session, `poll` emits DONE(Aborted) then terminal
    pub fn abort(&mut self) {
        if self.terminal.is_none() {
            self.abort = true;
        }
    }

    fn ack_report(&self) -> [u8; XFER_REPORT_LEN] {
        XferAck {
            sid: self.sid,
            status: XferStatus::Ok,
            next: self.next,
            credit: self.credit,
        }
        .encode()
    }

    fn done_report(&self, status: XferStatus) -> [u8; XFER_REPORT_LEN] {
        XferDone {
            sid: self.sid,
            status,
        }
        .encode()
    }

    /// Ingest DATA or DONE report
    pub fn on_report<'a>(&mut self, buf: &'a [u8], now_ms: u32) -> ReceiverEvent<'a> {
        if let Some(status) = self.terminal {
            // FIN-ACK style DONE resend covers lost DONE on more DATA
            if let Some(d) = XferDataRef::parse(buf)
                && d.sid == self.sid
            {
                return ReceiverEvent::Reply(self.done_report(status));
            }
            return ReceiverEvent::Ignored;
        }
        if self.abort {
            // Abort drains via `poll`
            return ReceiverEvent::Ignored;
        }
        match buf.first() {
            Some(&XFER_DONE) => {
                let Some(d) = XferDone::parse(buf) else {
                    return ReceiverEvent::Ignored;
                };
                if d.sid != self.sid {
                    return ReceiverEvent::Ignored;
                }
                // Receiver verifies file CRC
                // Peer DONE maps Ok to `Aborted`, others terminal
                let status = if d.status == XferStatus::Ok {
                    XferStatus::Aborted
                } else {
                    d.status
                };
                self.terminal = Some(status);
                ReceiverEvent::Done {
                    status,
                    reply: None,
                }
            }
            Some(&XFER_DATA) => {
                let Some(d) = XferDataRef::parse(buf) else {
                    return ReceiverEvent::Ignored;
                };
                if d.sid != self.sid {
                    return ReceiverEvent::Ignored;
                }
                if d.seq != self.next {
                    // Gap or duplicate triggers immediate ACK
                    self.unacked = 0;
                    return ReceiverEvent::Reply(self.ack_report());
                }
                let remaining = (self.total_len - self.base_offset) - self.got;
                let len = d.payload.len() as u32;
                if len > remaining {
                    // Bytes past total_len
                    self.terminal = Some(XferStatus::LenMismatch);
                    return ReceiverEvent::Done {
                        status: XferStatus::LenMismatch,
                        reply: Some(self.done_report(XferStatus::LenMismatch)),
                    };
                }
                if len < remaining && d.payload.len() < XFER_DATA_MAX {
                    // Sender RTO covers dropped short non-final report
                    return ReceiverEvent::Ignored;
                }
                let offset = self.base_offset + d.seq * XFER_DATA_MAX as u32;
                self.crc.update(d.payload);
                self.got += len;
                self.next += 1;
                self.unacked += 1;
                if self.unacked == 1 {
                    self.ack_t = now_ms;
                }
                if self.got == self.total_len - self.base_offset {
                    let status = if self.crc.finalize() == self.expect_crc {
                        XferStatus::Ok
                    } else {
                        XferStatus::CrcMismatch
                    };
                    self.terminal = Some(status);
                    // Return final bytes as Data, `poll` emits DONE
                }
                ReceiverEvent::Data {
                    offset,
                    bytes: d.payload,
                }
            }
            _ => ReceiverEvent::Ignored,
        }
    }

    /// Timed/coalesced ACKs, terminal DONE, abort emission
    pub fn poll(&mut self, now_ms: u32) -> Option<[u8; XFER_REPORT_LEN]> {
        if self.abort {
            self.abort = false;
            self.terminal = Some(XferStatus::Aborted);
        }
        if let Some(status) = self.terminal {
            if !self.done_sent {
                self.done_sent = true;
                return Some(self.done_report(status));
            }
            return None;
        }
        if self.unacked > 0 {
            let coalesce = (self.credit / 2).max(1) as u32;
            if self.unacked >= coalesce || elapsed(now_ms, self.ack_t) >= self.cfg.ack_delay_ms {
                self.unacked = 0;
                return Some(self.ack_report());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
