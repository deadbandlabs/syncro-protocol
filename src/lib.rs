//! Shared HID wire format for Syncro host and firmware
//!
//! Host interfaces
//!   * vendor (`/run/syncro/hid/vendor`, 0xFF00) -> device [`Telemetry`]
//!   * shifter (`/run/syncro/hid/buttons`, joystick) -> host
//!     [`ButtonsReport`]
//!   * xfer (`/run/syncro/hid/xfer`, 0xFF01, 1024-byte reports)
//!     bidirectional file transfer, [`xfer`] module
//!
//! `no_std`, dependency-free for x64 Windows and Arm32 Buildroot consumers
#![no_std]

mod crc32;
pub mod params;
pub mod preset;
#[cfg(test)]
mod wire_tests;
pub mod xfer;

pub const TELEMETRY_LEN: usize = 64;

// Command-class packets use last-wins slots and fixed type order
// One mode or preset command in-flight until `PresetStatus` or echoed `seq`.
// Preset commands include abort, reset, clear, delete, param set/get, preset info,
// preset state queries are arrival-ordered, streamable, exempt from command-class collapsing
pub const PKT_TELEMETRY: u8 = 0x01;
pub const PKT_MODE: u8 = 0x02;
pub const PKT_PARAM_SET: u8 = 0x03;
pub const PKT_PARAM_GET: u8 = 0x04;
pub const PKT_PARAM_VALUE: u8 = 0x05;

pub const PKT_PRESET_BEGIN: u8 = 0x06;
pub const PKT_PRESET_COMMIT: u8 = 0x07;
pub const PKT_PRESET_RECALL: u8 = 0x08;
pub const PKT_PRESET_INFO: u8 = 0x09;
pub const PKT_PRESET_SAVE: u8 = 0x0A;
/// Device-to-host preset info reply or commit acknowledgment
pub const PKT_PRESET_STATUS: u8 = 0x0B;
/// Host-to-device calibration, logging, or device-scan command
pub const PKT_CMD: u8 = 0x0C;
/// Device-to-host command status
pub const PKT_CMD_STATUS: u8 = 0x0D;
/// Device-to-host device-scan entry or end marker
pub const PKT_DEV_INFO: u8 = 0x0E;
/// Host-to-device preset staging discard (ack `Aborted`)
pub const PKT_PRESET_ABORT: u8 = 0x0F;
/// Host-to-device factory-mode preset replacement and slot select
pub const PKT_PRESET_RESET_SLOT: u8 = 0x10;
/// Host-to-device persistent startup-slot clear
pub const PKT_PRESET_CLEAR_LAST: u8 = 0x11;
/// Host-to-device preset slot delete
pub const PKT_PRESET_DELETE_SLOT: u8 = 0x12;
/// Host-to-device live and startup preset state get
pub const PKT_PRESET_STATE_GET: u8 = 0x13;
/// Device-to-host live/startup preset state
pub const PKT_PRESET_STATE: u8 = 0x14;
/// Device-to-host button list entry or end marker
pub const PKT_DEV_BUTTONS: u8 = 0x15;

// `PKT_CMD` sub-command in byte 2
pub const CMD_CALIB_START: u8 = 0x01;
pub const CMD_CALIB_ABORT: u8 = 0x02;
pub const CMD_CALIB_STATUS: u8 = 0x03;
pub const CMD_LOG_START: u8 = 0x04;
pub const CMD_LOG_STOP: u8 = 0x05;
pub const CMD_DEV_SCAN: u8 = 0x06;
/// List buttons on device bound to role (`Cmd.arg` low byte = role 0..3)
pub const CMD_DEV_BUTTONS: u8 = 0x07;
/// Reset learned device state. `Cmd.arg` reserved (send 0)
pub const CMD_RESET_LEARNED: u8 = 0x08;

/// Wire version in byte 1 of every report
/// Bump on layout change (device rejects mismatch)
pub const PROTO_VERSION: u8 = 0x04;

/// True when `buf` is a `ty` report of at least `min` bytes at `PROTO_VERSION`
pub(crate) fn is_report(buf: &[u8], ty: u8, min: usize) -> bool {
    buf.len() >= min && buf[0] == ty && buf[1] == PROTO_VERSION
}

pub(crate) fn new_report(ty: u8) -> [u8; TELEMETRY_LEN] {
    let mut b = [0u8; TELEMETRY_LEN];
    b[0] = ty;
    b[1] = PROTO_VERSION;
    b
}

/// XFER wire version in byte 1 of every XFER packet
/// Bump only for XFER layout change (xferd accepts uploads from newer clients
/// to recover old devices without reflash)
pub const XFER_PROTO_VERSION: u8 = 0x04;

/// Crate version for INFO blob key `PROTO_CRATE_VERSION`
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// INFO blob key for running app ([`APP_COGBOX`] or [`APP_TIEROD`])
pub const INFO_KEY_APP: &str = "APP";

/// INFO blob key for running app version
pub const INFO_KEY_APP_VERSION: &str = "APP_VERSION";

/// [`INFO_KEY_APP`] value for cogbox
pub const APP_COGBOX: &str = "cogbox";

/// [`INFO_KEY_APP`] value for tierod
pub const APP_TIEROD: &str = "tierod";

/// Host-selected shifter mode
/// Controls shift logic and report bits
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    HPattern = 0x00,
    Truck = 0x01, // range/split shifting
    Sequential = 0x02,
    PRNDL = 0x03,
    Handbrake = 0x04,
}

impl Mode {
    /// Discriminant order
    pub const ALL: [Mode; 5] = [
        Mode::HPattern,
        Mode::Truck,
        Mode::Sequential,
        Mode::PRNDL,
        Mode::Handbrake,
    ];

    pub fn from_u8(v: u8) -> Option<Mode> {
        Self::ALL.into_iter().find(|m| *m as u8 == v)
    }

    /// Canonical slug for this mode
    ///
    /// TOML preset `mode` value for consumers
    /// e.g. SimHub plugin `syncro_core`
    pub fn slug(self) -> &'static str {
        match self {
            Mode::HPattern => "H-Pattern",
            Mode::Truck => "Truck",
            Mode::Sequential => "Sequential",
            Mode::PRNDL => "PRNDL",
            Mode::Handbrake => "Handbrake",
        }
    }

    /// Decode canonical slug from [`Mode::slug`]
    pub fn from_slug(s: &str) -> Option<Mode> {
        Self::ALL.into_iter().find(|m| m.slug() == s)
    }
}

/// Host-to-device selected mode
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeSelect {
    pub mode: Mode,
}

impl ModeSelect {
    pub fn parse(buf: &[u8]) -> Option<ModeSelect> {
        if !is_report(buf, PKT_MODE, 3) {
            return None;
        }
        Some(ModeSelect {
            mode: Mode::from_u8(buf[2])?,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_MODE);
        b[2] = self.mode as u8;
        b
    }
}

/// Speed scale for cm/s per km/h (wire cm/s u16, field km/h f32)
const CMPS_PER_KMH: f32 = 100.0 / 3.6;

/// Decoded host telemetry
/// Unsupported reports yield `None` from [`Telemetry::parse`]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Telemetry {
    pub gear: i8, // 0 = N, positive = forward, negative = reverse
    // SimHub R2 = -2
    pub clutch: u8,
    pub throttle: u8,
    pub brake: u8,
    pub speed_kmh: f32,
    pub running: bool,
    pub paused: bool,
    pub rpm: u16,         // engine rev/min
    pub wheel_rpm: u16,   // Driven wheel rev/min (rpm / wheel_rpm = ratio)
    pub accel_surge: i16, // Longitudinal acceleration (milli-g)
    pub rpm_percent: u8,  // Redline percent, normally 0..=100
}

impl Telemetry {
    /// Parse `/run/syncro/hid/vendor` report
    pub fn parse(buf: &[u8]) -> Option<Telemetry> {
        if !is_report(buf, PKT_TELEMETRY, 16) {
            return None;
        }
        Some(Telemetry {
            gear: buf[2] as i8,
            clutch: buf[3],
            throttle: buf[4],
            brake: buf[5],
            speed_kmh: u16::from_le_bytes([buf[6], buf[7]]) as f32 / CMPS_PER_KMH,
            running: buf[8] & 0x01 != 0,
            paused: buf[8] & 0x02 != 0,
            rpm: u16::from_le_bytes([buf[9], buf[10]]),
            wheel_rpm: u16::from_le_bytes([buf[11], buf[12]]),
            accel_surge: i16::from_le_bytes([buf[13], buf[14]]),
            rpm_percent: buf[15],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_TELEMETRY);
        b[2] = self.gear as u8;
        b[3] = self.clutch;
        b[4] = self.throttle;
        b[5] = self.brake;
        let s = (self.speed_kmh * CMPS_PER_KMH) as u16;
        b[6..8].copy_from_slice(&s.to_le_bytes());
        b[8] = (self.running as u8) | ((self.paused as u8) << 1);
        b[9..11].copy_from_slice(&self.rpm.to_le_bytes());
        b[11..13].copy_from_slice(&self.wheel_rpm.to_le_bytes());
        b[13..15].copy_from_slice(&self.accel_surge.to_le_bytes());
        b[15] = self.rpm_percent;
        b
    }
}

// 32-button fixed layout for `/run/syncro/hid/buttons`
//
// Bit  Position          Mode(s)
//  0   Gear 1 / L        Manual / Truck / Auto(L)
//  1..16  Gear 2..17     Manual / Truck
// 17   Gear 18           Manual / Truck
// 18   R1                All
// 19   R2                Truck
// 20   R3                Truck
// 21   R4                Truck
// 22   P                 Auto
// 23   N                 Auto, unset in manual
// 24   D                 Auto
// 25   Range H           Range Modifier
// 26   Range L           Range Modifier
// 27   Split Overdrive   Split Modifier: overdrive
// 28   Split Direct      Split Modifier: direct (1:1)
// 29   Seq Up            Sequential modifier (pure or Drive+)
// 30   Seq Down          Sequential modifier (pure or Drive+)
// 31   Handbrake         Handbrake axis digital fallback
//
// Notes
// Gear 1 = bit 0 (button 1). Reverse starts at bit 18
// P/N/D use selector tags TAG_PARK/TAG_NEUTRAL/TAG_DRIVE
// Config may suppress range, split, seq, handbrake reports

pub const BTN_GEAR_1: u8 = 0;
pub const BTN_R1: u8 = 18;
pub const BTN_R2: u8 = 19;
pub const BTN_R3: u8 = 20;
pub const BTN_R4: u8 = 21;
pub const BTN_P: u8 = 22;
pub const BTN_N: u8 = 23;
pub const BTN_D: u8 = 24;
pub const BTN_RANGE_H: u8 = 25;
pub const BTN_RANGE_L: u8 = 26;
pub const BTN_SPLIT_OD: u8 = 27;
pub const BTN_SPLIT_DIR: u8 = 28;
pub const BTN_SEQ_UP: u8 = 29;
pub const BTN_SEQ_DOWN: u8 = 30;
pub const BTN_HANDBRAKE: u8 = 31;

/// Detent `gear` tags for selector positions (PRNDL mode)
/// Outside gear (1..=22, -1..=-4), sequential (29/30) and GEAR_BLOCKED ranges
pub const TAG_PARK: i8 = 0x40;
pub const TAG_NEUTRAL: i8 = 0x41; // BTN_N held (Position::NeutralEngaged)
pub const TAG_DRIVE: i8 = 0x42;
pub const TAG_GEAR_SELECT: i8 = 0x43;

/// Current shifter report state
///
/// [`ButtonsReport::build`] maps named requests to bits
/// Mutually exclusive pairs
/// (`range_h`/`range_l`, `split_dir`/`split_od`, `seq_up`/`seq_down`)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GearState {
    pub position: Position,
    pub range_h: bool,
    pub range_l: bool,
    pub split_dir: bool,
    pub split_od: bool,
    /// Normally set for one report per upshift
    pub seq_up: bool,
    pub seq_down: bool,
    pub handbrake_axis: u16,
    pub extra_buttons: u32,
}

/// Shifter position
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Position {
    #[default]
    Neutral, // No buttons, manual/truck/seq
    NeutralEngaged, // BTN_N pressed (auto)
    Gear(u8),       // 1..=18
    Reverse(u8),    // 1..=4
    Park,
    Drive,
    Handbrake,
}
// Sequential requests are `GearState` fields
// - pure sequential uses `Neutral` + `seq_up`/`seq_down`
// - auto sport uses `Drive` + `seq_up`/`seq_down`

/// Host-to-device live parameter set
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ParamSet {
    pub id: u16,
    pub value: f32,
    /// Sequence echoed by [`ParamValue`]
    pub seq: u8,
}

impl ParamSet {
    pub fn parse(buf: &[u8]) -> Option<ParamSet> {
        if !is_report(buf, PKT_PARAM_SET, 9) {
            return None;
        }
        Some(ParamSet {
            id: u16::from_le_bytes([buf[2], buf[3]]),
            value: f32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            seq: buf[8],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PARAM_SET);
        b[2..4].copy_from_slice(&self.id.to_le_bytes());
        b[4..8].copy_from_slice(&self.value.to_le_bytes());
        b[8] = self.seq;
        b
    }
}

/// Host-to-device parameter query
/// Device replies with [`ParamValue`]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParamGet {
    pub id: u16,
    /// Sequence echoed by [`ParamValue`]
    pub seq: u8,
}

impl ParamGet {
    pub fn parse(buf: &[u8]) -> Option<ParamGet> {
        if !is_report(buf, PKT_PARAM_GET, 5) {
            return None;
        }
        Some(ParamGet {
            id: u16::from_le_bytes([buf[2], buf[3]]),
            seq: buf[4],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PARAM_GET);
        b[2..4].copy_from_slice(&self.id.to_le_bytes());
        b[4] = self.seq;
        b
    }
}

/// Decoded [`ParamValue::status`]
///
/// Mirrors `cogbox_sim::config::ParamError`
/// `cogboxd` `run.rs` `apply_params`, `staging.rs` `absorb_set`/`absorb_get`
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamStatus {
    Ok = 0,
    UnknownId = 1,
    OutOfRange = 3,
}

impl ParamStatus {
    /// Discriminant order
    pub const ALL: [ParamStatus; 3] = [
        ParamStatus::Ok,
        ParamStatus::UnknownId,
        ParamStatus::OutOfRange,
    ];

    pub fn from_u8(v: u8) -> Option<ParamStatus> {
        Self::ALL.into_iter().find(|s| *s as u8 == v)
    }

    /// Canonical display name
    pub fn name(self) -> &'static str {
        match self {
            ParamStatus::Ok => "ok",
            ParamStatus::UnknownId => "unknown id",
            ParamStatus::OutOfRange => "out of range",
        }
    }
}

/// Reply to [`ParamSet`] and [`ParamGet`]
///
/// `status` codes ([`ParamStatus`])
/// - `0` = ok
/// - `1` = unknown id
/// - `2` = retired
/// - `3` = out of range
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ParamValue {
    pub id: u16,
    pub value: f32,
    pub status: u8,
    /// Sequence from [`ParamSet`] or [`ParamGet`]
    pub seq: u8,
}

impl ParamValue {
    pub fn parse(buf: &[u8]) -> Option<ParamValue> {
        if !is_report(buf, PKT_PARAM_VALUE, 10) {
            return None;
        }
        Some(ParamValue {
            id: u16::from_le_bytes([buf[2], buf[3]]),
            value: f32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            status: buf[8],
            seq: buf[9],
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_PARAM_VALUE);
        b[2..4].copy_from_slice(&self.id.to_le_bytes());
        b[4..8].copy_from_slice(&self.value.to_le_bytes());
        b[8] = self.status;
        b[9] = self.seq;
        b
    }

    /// Decode `status` against [`ParamStatus`] (`None` for unknown bytes)
    pub fn status_enum(&self) -> Option<ParamStatus> {
        ParamStatus::from_u8(self.status)
    }
}

/// Host-to-device command envelope with `CMD_*` sub-command
///
/// `arg` is sub-command-specific (`0` for [`CMD_DEV_SCAN`])
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cmd {
    pub sub: u8,
    /// Sequence echoed by [`CmdStatus`]
    pub seq: u8,
    pub arg: u32,
}

impl Cmd {
    pub fn parse(buf: &[u8]) -> Option<Cmd> {
        if !is_report(buf, PKT_CMD, 8) {
            return None;
        }
        Some(Cmd {
            sub: buf[2],
            seq: buf[3],
            arg: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_CMD);
        b[2] = self.sub;
        b[3] = self.seq;
        b[4..8].copy_from_slice(&self.arg.to_le_bytes());
        b
    }
}

/// Decoded [`CmdStatus::status`]
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdStatusCode {
    Ok = 0,
    Busy = 1,
    Unsupported = 2,
    Failed = 3,
}

impl CmdStatusCode {
    /// Discriminant order
    pub const ALL: [CmdStatusCode; 4] = [
        CmdStatusCode::Ok,
        CmdStatusCode::Busy,
        CmdStatusCode::Unsupported,
        CmdStatusCode::Failed,
    ];

    pub fn from_u8(v: u8) -> Option<CmdStatusCode> {
        Self::ALL.into_iter().find(|s| *s as u8 == v)
    }

    /// Canonical display name
    pub fn name(self) -> &'static str {
        match self {
            CmdStatusCode::Ok => "ok",
            CmdStatusCode::Busy => "busy",
            CmdStatusCode::Unsupported => "unsupported",
            CmdStatusCode::Failed => "failed",
        }
    }
}

/// Device-to-host command status reply
///
/// [`CMD_DEV_SCAN`] `detail` counts following [`PKT_DEV_INFO`] entries
/// [`CMD_DEV_BUTTONS`] `detail` counts data [`PKT_DEV_BUTTONS`] packets
/// before the end marker
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CmdStatus {
    /// Echoed [`Cmd`] sub-command
    pub sub: u8,
    /// Echoed [`Cmd`] sequence
    pub seq: u8,
    pub status: u8,
    pub detail: u32,
}

impl CmdStatus {
    pub fn parse(buf: &[u8]) -> Option<CmdStatus> {
        if !is_report(buf, PKT_CMD_STATUS, 9) {
            return None;
        }
        Some(CmdStatus {
            sub: buf[2],
            seq: buf[3],
            status: buf[4],
            detail: u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]),
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_CMD_STATUS);
        b[2] = self.sub;
        b[3] = self.seq;
        b[4] = self.status;
        b[5..9].copy_from_slice(&self.detail.to_le_bytes());
        b
    }

    /// Decode `status` against [`CmdStatusCode`] (`None` for unknown bytes)
    pub fn status_enum(&self) -> Option<CmdStatusCode> {
        CmdStatusCode::from_u8(self.status)
    }
}

/// Byte length of [`DevInfo::name`]
pub const DEV_NAME_LEN: usize = 32;
/// Sentinel for unbound [`DevInfo::bound_role`]
pub const DEV_ROLE_NONE: u8 = 0xFF;

// `DevInfo::caps` bits reported by device, consumed by cogboxd
// classification for [`DevClass`] and role binding
pub const DEV_CAP_ABS_X: u32 = 1 << 0;
pub const DEV_CAP_ABS_Y: u32 = 1 << 1;
pub const DEV_CAP_FF_CONSTANT: u32 = 1 << 2;
pub const DEV_CAP_KEYS: u32 = 1 << 3;
pub const DEV_CAP_ABS_OTHER: u32 = 1 << 4;
pub const DEV_CAP_REL: u32 = 1 << 5;

// `DevInfo::flags` bits
pub const DEV_FLAG_PINNED: u8 = 1 << 0; // Pinned vid/pid rule match
pub const DEV_FLAG_CLAIMED: u8 = 1 << 1; // Bound to a role

/// Decoded [`DevInfo::class`]
///
/// Assigned by cogboxd from scanned input device
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevClass {
    Other = 0,
    MainCandidate = 1,
    Accessory = 2,
}

impl DevClass {
    /// Discriminant order
    pub const ALL: [DevClass; 3] = [
        DevClass::Other,
        DevClass::MainCandidate,
        DevClass::Accessory,
    ];

    pub fn from_u8(v: u8) -> Option<DevClass> {
        Self::ALL.into_iter().find(|c| *c as u8 == v)
    }

    /// Canonical display name
    pub fn name(self) -> &'static str {
        match self {
            DevClass::Other => "other",
            DevClass::MainCandidate => "main-candidate",
            DevClass::Accessory => "accessory",
        }
    }
}

/// Device-to-host device-scan entry or end marker
///
/// Device streams one entry per scanned `/dev/input/eventN` device after
/// [`CMD_DEV_SCAN`]. `N` devices use `idx` `0..N-1`, then end marker
/// `idx == total == N`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevInfo {
    /// Entry index, 0-based
    pub idx: u8,
    /// Total entries in this scan
    pub total: u8,
    /// `N` from `/dev/input/eventN`
    pub event_num: u8,
    /// [`DevClass`] discriminant
    pub class: u8,
    /// Bound role `0..3`, or [`DEV_ROLE_NONE`] when unbound
    pub bound_role: u8,
    /// `DEV_FLAG_*` bitmask
    pub flags: u8,
    pub vendor: u16,
    pub product: u16,
    /// `DEV_CAP_*` bitmask
    pub caps: u32,
    pub name: [u8; DEV_NAME_LEN],
}

impl DevInfo {
    pub fn parse(buf: &[u8]) -> Option<DevInfo> {
        if !is_report(buf, PKT_DEV_INFO, 48) {
            return None;
        }
        let mut name = [0u8; DEV_NAME_LEN];
        name.copy_from_slice(&buf[16..48]);
        Some(DevInfo {
            idx: buf[2],
            total: buf[3],
            event_num: buf[4],
            class: buf[5],
            bound_role: buf[6],
            flags: buf[7],
            vendor: u16::from_le_bytes([buf[8], buf[9]]),
            product: u16::from_le_bytes([buf[10], buf[11]]),
            caps: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            name,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_DEV_INFO);
        b[2] = self.idx;
        b[3] = self.total;
        b[4] = self.event_num;
        b[5] = self.class;
        b[6] = self.bound_role;
        b[7] = self.flags;
        b[8..10].copy_from_slice(&self.vendor.to_le_bytes());
        b[10..12].copy_from_slice(&self.product.to_le_bytes());
        b[12..16].copy_from_slice(&self.caps.to_le_bytes());
        b[16..48].copy_from_slice(&self.name);
        // b48..63 reserved, zero
        b
    }

    /// True when `idx == total` (scan end marker)
    pub fn is_end(&self) -> bool {
        self.idx == self.total
    }

    /// Nul-trimmed name decoded as utf8 (`""` on invalid bytes)
    pub fn name_str(&self) -> &str {
        let nul = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..nul]).unwrap_or("")
    }

    /// Copy at most [`DEV_NAME_LEN`] bytes of `s`, truncating on a utf8
    /// boundary, then nul-pad
    pub fn set_name(&mut self, s: &str) {
        let bytes = s.as_bytes();
        // Last char boundary within DEV_NAME_LEN bytes
        let end = if bytes.len() <= DEV_NAME_LEN {
            bytes.len()
        } else {
            s.char_indices()
                .map(|(i, c)| i + c.len_utf8())
                .take_while(|end| *end <= DEV_NAME_LEN)
                .last()
                .unwrap_or(0)
        };
        self.name = [0u8; DEV_NAME_LEN];
        self.name[..end].copy_from_slice(&bytes[..end]);
    }
}

/// Button codes batched per [`DevButtons`] packet
/// Sized to fit header, `codes`, and press state in the 64-byte report
pub const DEV_BUTTONS_MAX_PER_PKT: usize = 24;

/// Device-to-host button-list entry or end marker
///
/// Device streams after [`CMD_DEV_BUTTONS`]. `N` buttons produce
/// `ceil(N / DEV_BUTTONS_MAX_PER_PKT)` data packets, `idx` `0..total-1`,
/// up to [`DEV_BUTTONS_MAX_PER_PKT`] codes each in `count`.
/// End marker has `idx == total` and `count == 0`. Codes are raw evdev
/// `KEY_*`/`BTN_*` values
/// Batching handles 20-40+ buttons per box in fewer frames
///
/// Press-state bitmask sampled when device services request
/// Re-issue [`CMD_DEV_BUTTONS`] to poll for button updates
///
/// Bit `i` maps to `codes[i]`, set = held, clear = released
/// Bits `0..count` used, `count..32` are 0 on send, ignored on recv
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DevButtons {
    /// Role of device being enumerated
    pub role: u8,
    /// Packet index, 0-based
    pub idx: u8,
    /// Total data-carrying packets in this stream
    pub total: u8,
    /// Valid `codes` entries (0 on end marker)
    pub count: u8,
    pub codes: [u16; DEV_BUTTONS_MAX_PER_PKT],
    /// Live press state, one bit per `codes` entry (b54..57)
    pub pressed: u32,
}

impl DevButtons {
    pub fn parse(buf: &[u8]) -> Option<DevButtons> {
        let need = 6 + DEV_BUTTONS_MAX_PER_PKT * 2 + 4;
        if !is_report(buf, PKT_DEV_BUTTONS, need) {
            return None;
        }
        let mut codes = [0u16; DEV_BUTTONS_MAX_PER_PKT];
        for (i, c) in codes.iter_mut().enumerate() {
            *c = u16::from_le_bytes([buf[6 + i * 2], buf[6 + i * 2 + 1]]);
        }
        let pressed = u32::from_le_bytes([buf[54], buf[55], buf[56], buf[57]]);
        Some(DevButtons {
            role: buf[2],
            idx: buf[3],
            total: buf[4],
            count: buf[5],
            codes,
            pressed,
        })
    }

    pub fn encode(&self) -> [u8; TELEMETRY_LEN] {
        let mut b = new_report(PKT_DEV_BUTTONS);
        b[2] = self.role;
        b[3] = self.idx;
        b[4] = self.total;
        b[5] = self.count;
        for (i, &c) in self.codes.iter().enumerate() {
            b[6 + i * 2..8 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        b[54..58].copy_from_slice(&self.pressed.to_le_bytes());
        // b58..63 reserved
        b
    }

    /// True when `idx == total` (stream end marker)
    pub fn is_end(&self) -> bool {
        self.idx == self.total
    }

    /// Codes up to `count`, clamped to array bound
    pub fn codes(&self) -> &[u16] {
        let n = (self.count as usize).min(DEV_BUTTONS_MAX_PER_PKT);
        &self.codes[..n]
    }

    /// Whether packet-local button `i` is held
    /// Bit index maps to `codes[i]`
    /// Out-of-range yields `false`
    pub fn is_pressed(&self, i: usize) -> bool {
        let n = (self.count as usize).min(DEV_BUTTONS_MAX_PER_PKT);
        i < n && (self.pressed & (1 << i)) != 0
    }
}

/// HID joystick report from [`GearState`]
///
/// ```
/// use syncro_protocol::{ButtonsReport, GearState, Position};
/// let state = GearState { position: Position::Gear(3), range_h: true, ..Default::default() };
/// let report = ButtonsReport::new(state).build();
/// ```
pub struct ButtonsReport(GearState);

impl ButtonsReport {
    pub fn new(state: GearState) -> Self {
        ButtonsReport(state)
    }

    /// 6-byte report (4 button bytes + 2 handbrake axis bytes)
    pub fn build(&self) -> [u8; 6] {
        let s = &self.0;
        let mut bits: u32 = 0;

        match s.position {
            Position::Neutral => {}
            Position::NeutralEngaged => bits |= 1 << BTN_N,
            Position::Gear(g) if (1..=18).contains(&g) => {
                bits |= 1 << (BTN_GEAR_1 + g - 1);
            }
            Position::Reverse(r) if (1..=4).contains(&r) => {
                bits |= 1 << (BTN_R1 + r - 1);
            }
            Position::Park => bits |= 1 << BTN_P,
            Position::Drive => bits |= 1 << BTN_D,
            Position::Handbrake => bits |= 1 << BTN_HANDBRAKE,
            _ => {} // Out-of-range positions -> neutral
        }

        if s.range_h {
            bits |= 1 << BTN_RANGE_H;
        }
        if s.range_l {
            bits |= 1 << BTN_RANGE_L;
        }
        if s.split_dir {
            bits |= 1 << BTN_SPLIT_DIR;
        }
        if s.split_od {
            bits |= 1 << BTN_SPLIT_OD;
        }
        if s.seq_up {
            bits |= 1 << BTN_SEQ_UP;
        }
        if s.seq_down {
            bits |= 1 << BTN_SEQ_DOWN;
        }
        bits |= s.extra_buttons;

        let btn = bits.to_le_bytes();
        let hb = s.handbrake_axis.to_le_bytes();
        [btn[0], btn[1], btn[2], btn[3], hb[0], hb[1]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(pos: Position) -> GearState {
        GearState {
            position: pos,
            ..Default::default()
        }
    }

    #[test]
    fn manual_gears() {
        assert_eq!(
            ButtonsReport::new(state(Position::Gear(1))).build(),
            [0x01, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            ButtonsReport::new(state(Position::Gear(6))).build(),
            [0x20, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            ButtonsReport::new(state(Position::Gear(18))).build(),
            [0, 0, 0x02, 0, 0, 0]
        );
    }

    #[test]
    fn neutral() {
        assert_eq!(
            ButtonsReport::new(state(Position::Neutral)).build(),
            [0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            ButtonsReport::new(state(Position::NeutralEngaged)).build(),
            [0, 0, 0x80, 0, 0, 0]
        );
    }

    #[test]
    fn reverse() {
        assert_eq!(
            ButtonsReport::new(state(Position::Reverse(1))).build(),
            [0, 0, 0x04, 0, 0, 0]
        );
        assert_eq!(
            ButtonsReport::new(state(Position::Reverse(4))).build(),
            [0, 0, 0x20, 0, 0, 0]
        );
    }

    #[test]
    fn auto_prndl() {
        assert_eq!(
            ButtonsReport::new(state(Position::Park)).build(),
            [0, 0, 0x40, 0, 0, 0]
        );
        assert_eq!(
            ButtonsReport::new(state(Position::Drive)).build(),
            [0, 0, 0, 0x01, 0, 0]
        );
        // L = gear 1
        assert_eq!(
            ButtonsReport::new(state(Position::Gear(1))).build(),
            [0x01, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn sequential() {
        // Pure seq uses neutral + request
        let s = GearState {
            seq_up: true,
            ..Default::default()
        };
        assert_eq!(ButtonsReport::new(s).build(), [0, 0, 0, 0x20, 0, 0]); // bit 29

        let s = GearState {
            seq_down: true,
            ..Default::default()
        };
        assert_eq!(ButtonsReport::new(s).build(), [0, 0, 0, 0x40, 0, 0]); // bit 30
    }

    #[test]
    fn drive_plus_sequential() {
        let s = GearState {
            position: Position::Drive,
            seq_up: true,
            ..Default::default()
        };
        let r = ButtonsReport::new(s).build();
        assert!(r[3] & 0x01 != 0); // drive bit 24
        assert!(r[3] & 0x20 != 0); // seq_up bit 29

        let s = GearState {
            position: Position::Drive,
            extra_buttons: 1 << BTN_RANGE_H,
            ..Default::default()
        };
        assert_eq!(ButtonsReport::new(s).build(), [0, 0, 0, 0x03, 0, 0]);
    }

    #[test]
    fn modifiers() {
        let s = GearState {
            position: Position::Gear(5),
            range_h: true,
            split_od: true,
            ..Default::default()
        };
        let r = ButtonsReport::new(s).build();
        assert!(r[0] & 0x10 != 0); // gear 5 bit 4
        assert!(r[3] & 0x02 != 0); // range_h bit 25
        assert!(r[3] & 0x08 != 0); // split_od bit 27
    }

    #[test]
    fn handbrake() {
        assert_eq!(
            ButtonsReport::new(state(Position::Handbrake)).build(),
            [0, 0, 0, 0x80, 0, 0]
        );
    }

    #[test]
    fn selector_tags_are_disjoint_from_gears() {
        for tag in [TAG_PARK, TAG_NEUTRAL, TAG_DRIVE, TAG_GEAR_SELECT] {
            assert_ne!(tag as u8, BTN_SEQ_UP, "{tag:#x} collides with BTN_SEQ_UP");
            assert_ne!(
                tag as u8, BTN_SEQ_DOWN,
                "{tag:#x} collides with BTN_SEQ_DOWN"
            );
            assert_ne!(tag, params::GEAR_BLOCKED);
            assert!(
                !(1..=22).contains(&tag),
                "{tag:#x} inside forward gear range"
            );
            assert!(
                !(-4..=-1).contains(&tag),
                "{tag:#x} inside reverse gear range"
            );
        }
    }

    #[test]
    fn handbrake_axis() {
        let s = GearState {
            position: Position::Handbrake,
            handbrake_axis: 0x1234,
            ..Default::default()
        };
        let r = ButtonsReport::new(s).build();
        assert_eq!(r[3], 0x80); // handbrake digital bit 31
        assert_eq!(r[4..6], 0x1234u16.to_le_bytes()); // hb axis
    }

    #[test]
    fn dev_info_set_name_truncates_on_char_boundary() {
        // 31 ASCII chars then U+00E9 (0xC3 0xA9) (splits at byte 32)
        let mut d = DevInfo::default();
        let s = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaé"; // 31 * 'a' + U+00E9
        assert_eq!(s.len(), 33);
        assert_eq!(s.as_bytes()[31], 0xC3);
        assert_eq!(s.as_bytes()[32], 0xA9);
        d.set_name(s);
        let name = d.name_str();
        assert!(core::str::from_utf8(d.name_str().as_bytes()).is_ok());
        assert_eq!(name, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); // 31 a's, no partial char
        assert_eq!(name.len(), 31);
    }

    #[test]
    fn dev_info_set_name_short_roundtrips() {
        let mut d = DevInfo::default();
        d.set_name("G29");
        assert_eq!(d.name_str(), "G29");
        let parsed = DevInfo::parse(&d.encode()).unwrap();
        assert_eq!(parsed.name_str(), "G29");
        assert_eq!(parsed, d);
    }

    #[test]
    fn dev_buttons_accessors() {
        let mut codes = [0u16; DEV_BUTTONS_MAX_PER_PKT];
        codes[..3].copy_from_slice(&[0x0123, 0x4567, 0xABCD]);
        // count = 3, bits 0 and 2 set
        // Bits 3 and 4 are past `count` and ignored
        let mut d = DevButtons {
            role: 2,
            idx: 0,
            total: 3,
            count: 3,
            codes,
            pressed: 0b11101,
        };
        assert_eq!(d.codes(), [0x0123, 0x4567, 0xABCD]);
        let pressed: [bool; 5] = core::array::from_fn(|i| d.is_pressed(i));
        assert_eq!(pressed, [true, false, true, false, false]);
        assert!(!d.is_pressed(99));

        // count 0xFF clamps to array bound
        d.count = 0xFF;
        d.pressed = 0;
        assert_eq!(d.codes().len(), DEV_BUTTONS_MAX_PER_PKT);
        assert!(!d.is_pressed(DEV_BUTTONS_MAX_PER_PKT));
    }
}
