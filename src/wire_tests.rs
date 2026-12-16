//! Wire-format and table tests
//!
//! Golden vectors pin byte layout of every packet of public API
//! Wire format change fails these tests and needs a `PROTO_VERSION` /
//! `XFER_PROTO_VERSION` bump

extern crate std;

use crate::params::*;
use crate::preset::*;
use crate::xfer::*;
use crate::*;

/// Expected leading bytes of each encoded packet, rest zero
fn golden(name: &str) -> &'static [u8] {
    match name {
        "p_blob" => &[
            0x50, 0x52, 0x53, 0x54, 0x01, 0x03, 0x02, 0x01, 0x00, 0x1f, 0xe1, 0x37, 0xd9, 0x61,
            0x62, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00, 0x20, 0x40,
        ],
        "p_begin" => &[0x06, 0x04, 0x01, 0x2a],
        "p_commit" => &[
            0x07, 0x04, 0x03, 0x01, 0x02, 0xef, 0xbe, 0xad, 0xde, 0x02, 0x61, 0x62, 0x11,
        ],
        "p_recall" => &[0x08, 0x04, 0x07, 0x33],
        "p_info" => &[0x09, 0x04, 0x0c, 0x44],
        "p_save" => &[0x0a, 0x04, 0x05, 0x02, 0x61, 0x62, 0x66],
        "p_status" => &[
            0x0b, 0x04, 0x05, 0x01, 0x07, 0x03, 0x06, 0x04, 0xbe, 0xba, 0xfe, 0xca, 0x02, 0x61,
            0x62, 0x88,
        ],
        "p_abort" => &[0x0f, 0x04, 0x5c],
        "p_reset_slot" => &[0x10, 0x04, 0xa7, 0x02, 0x5d],
        "p_clear_last" => &[0x11, 0x04, 0xc3],
        "p_delete_slot" => &[0x12, 0x04, 0xe1, 0x39],
        "p_state_get" => &[0x13, 0x04, 0xd4],
        "p_state" => &[0x14, 0x04, 0xff, 0xa5, 0x03, 0x0f, 0x73],
        "telemetry" => &[
            0x01, 0x04, 0xff, 0x11, 0x22, 0x33, 0xe8, 0x03, 0x02, 0x02, 0x01, 0x04, 0x03, 0xfe,
            0xff, 0x5c,
        ],
        "mode" => &[0x02, 0x04, 0x04],
        "param_set" => &[0x03, 0x04, 0x34, 0x12, 0x00, 0x00, 0x20, 0x40, 0x7a],
        "param_get" => &[0x04, 0x04, 0x34, 0x12, 0x55],
        "param_value" => &[0x05, 0x04, 0x42, 0x00, 0x00, 0x00, 0x48, 0xc1, 0x03, 0x99],
        "cmd" => &[0x0c, 0x04, 0x06, 0x7a, 0xef, 0xbe, 0xad, 0xde],
        "cmd_status" => &[0x0d, 0x04, 0x06, 0x7a, 0x01, 0x04, 0x03, 0x02, 0x01],
        "dev_info" => &[
            0x0e, 0x04, 0x02, 0x05, 0x07, 0x01, 0x03, 0x06, 0x34, 0x12, 0xcd, 0xab, 0x04, 0x03,
            0x02, 0x01, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
            0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
            0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        ],
        "dev_buttons" => &[
            0x15, 0x04, 0x02, 0x01, 0x03, 0x18, 0x00, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01,
            0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x07, 0x01, 0x08, 0x01, 0x09, 0x01, 0x0a, 0x01,
            0x0b, 0x01, 0x0c, 0x01, 0x0d, 0x01, 0x0e, 0x01, 0x0f, 0x01, 0x10, 0x01, 0x11, 0x01,
            0x12, 0x01, 0x13, 0x01, 0x14, 0x01, 0x15, 0x01, 0x16, 0x01, 0x17, 0x01, 0xef, 0xbe,
            0xad, 0xde,
        ],
        "x_open" => &[
            0x01, 0x04, 0x07, 0x00, 0x01, 0x02, 0x09, 0x04, 0x04, 0x03, 0x02, 0x01, 0xd4, 0xc3,
            0xb2, 0xa1, 0x08, 0x07, 0x06, 0x05, 0x20, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
            0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75,
            0x76, 0x77, 0x78, 0x79, 0x7a, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x11, 0x10,
        ],
        "x_ack" => &[
            0x03, 0x04, 0x09, 0x00, 0x03, 0x04, 0x03, 0x02, 0x01, 0x06, 0x05,
        ],
        "x_done" => &[0x04, 0x04, 0x03, 0x00, 0x06],
        "x_list_req" => &[0x05, 0x04, 0x00, 0x00, 0x01, 0x02, 0x01],
        "x_info_req" => &[0x06, 0x04, 0x00, 0x00, 0x02, 0x01],
        "x_list_reply" => &[
            0x05, 0x04, 0x00, 0x00, 0x02, 0x05, 0x01, 0x01, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03,
            0x20, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x61,
            0x62, 0x63, 0x64, 0x65, 0x66,
        ],
        "x_data" => &[
            0x02, 0x04, 0x09, 0x00, 0x04, 0x03, 0x02, 0x01, 0x03, 0x00, 0x78, 0x79, 0x7a,
        ],
        "x_info_chunk" => &[
            0x06, 0x04, 0x00, 0x00, 0x03, 0x02, 0x01, 0x04, 0x03, 0x03, 0x00, 0x01, 0x78, 0x79,
            0x7a,
        ],
        "x_cmd_req" => &[0x07, 0x04, 0x00, 0x00, 0x02, 0x00, 0x00],
        "x_cmd_req_arg" => &[0x07, 0x04, 0x00, 0x00, 0x0c, 0x03, 0x00, 0xaa, 0xbb, 0xcc],
        "x_cmd_reply" => &[
            0x07, 0x04, 0x00, 0x00, 0x03, 0x02, 0x03, 0x00, 0x78, 0x79, 0x7a,
        ],
        _ => panic!("no golden vector for {name}"),
    }
}

fn check_golden(name: &str, enc: &[u8]) {
    let g = golden(name);
    assert_eq!(&enc[..g.len()], g, "{name}: wire layout changed");
    assert!(enc[g.len()..].iter().all(|&b| b == 0), "{name}: padding");
}

/// Golden bytes, round-trip, rejections
/// one byte short, wrong type, wrong version, `min` parses
macro_rules! wire {
    ($name:literal, $ty:ty, $val:expr, $min:expr) => {{
        let v: $ty = $val;
        let enc = v.encode();
        check_golden($name, &enc);
        assert_eq!(<$ty>::parse(&enc), Some(v), "{}: round-trip", $name);
        assert!(<$ty>::parse(&enc[..$min]).is_some(), "{}: min len", $name);
        assert!(<$ty>::parse(&enc[..$min - 1]).is_none(), "{}: short", $name);
        let mut b = enc;
        b[0] ^= 0x80;
        assert!(<$ty>::parse(&b).is_none(), "{}: wrong type", $name);
        let mut b = enc;
        b[1] ^= 0xFF;
        assert!(<$ty>::parse(&b).is_none(), "{}: wrong version", $name);
    }};
}

fn nm<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut n = [0u8; N];
    n[..s.len()].copy_from_slice(s);
    n
}

fn full_name<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| b'a' + (i % 26) as u8)
}

#[test]
fn vendor_packets_wire_format() {
    wire!(
        "mode",
        ModeSelect,
        ModeSelect {
            mode: Mode::Handbrake
        },
        3
    );
    wire!(
        "param_set",
        ParamSet,
        ParamSet {
            id: 0x1234,
            value: 2.5,
            seq: 0x7A
        },
        9
    );
    wire!(
        "param_get",
        ParamGet,
        ParamGet {
            id: 0x1234,
            seq: 0x55
        },
        5
    );
    wire!(
        "param_value",
        ParamValue,
        ParamValue {
            id: 0x0042,
            value: -12.5,
            status: 3,
            seq: 0x99
        },
        10
    );
    wire!(
        "cmd",
        Cmd,
        Cmd {
            sub: CMD_DEV_SCAN,
            seq: 0x7A,
            arg: 0xDEAD_BEEF
        },
        8
    );
    wire!(
        "cmd_status",
        CmdStatus,
        CmdStatus {
            sub: CMD_DEV_SCAN,
            seq: 0x7A,
            status: 1,
            detail: 0x0102_0304
        },
        9
    );
    wire!(
        "dev_info",
        DevInfo,
        DevInfo {
            idx: 2,
            total: 5,
            event_num: 7,
            class: 1,
            bound_role: 3,
            flags: 6,
            vendor: 0x1234,
            product: 0xABCD,
            caps: 0x0102_0304,
            name: full_name(),
        },
        48
    );
    wire!(
        "dev_buttons",
        DevButtons,
        DevButtons {
            role: 2,
            idx: 1,
            total: 3,
            count: 24,
            codes: core::array::from_fn(|i| 0x0100 + i as u16),
            pressed: 0xDEAD_BEEF,
        },
        58
    );
}

#[test]
fn telemetry_wire_format() {
    let t = Telemetry {
        gear: -1,
        clutch: 0x11,
        throttle: 0x22,
        brake: 0x33,
        speed_kmh: 36.0,
        running: false,
        paused: true,
        rpm: 0x0102,
        wheel_rpm: 0x0304,
        accel_surge: -2,
        rpm_percent: 0x5C,
    };
    let enc = t.encode();
    check_golden("telemetry", &enc);
    let p = Telemetry::parse(&enc).unwrap();
    // Only speed quantized as u16 cm/s, other fields exact
    assert!((p.speed_kmh - t.speed_kmh).abs() < 0.04);
    assert_eq!(
        Telemetry {
            speed_kmh: t.speed_kmh,
            ..p
        },
        t
    );
    assert!(Telemetry::parse(&enc[..16]).is_some());
    assert!(Telemetry::parse(&enc[..15]).is_none());
    let mut b = enc;
    b[0] ^= 0x80;
    assert!(Telemetry::parse(&b).is_none());
    let mut b = enc;
    b[1] ^= 0xFF;
    assert!(Telemetry::parse(&b).is_none());
}

#[test]
fn preset_packets_wire_format() {
    wire!(
        "p_begin",
        PresetBegin,
        PresetBegin {
            mode: Mode::Truck,
            seq: 0x2A
        },
        4
    );
    wire!(
        "p_commit",
        PresetCommit,
        PresetCommit {
            slot: 3,
            count: 0x0201,
            crc32: 0xDEAD_BEEF,
            name_len: 2,
            name: nm(b"ab"),
            seq: 0x11,
        },
        13
    );
    wire!(
        "p_recall",
        PresetRecall,
        PresetRecall { slot: 7, seq: 0x33 },
        4
    );
    wire!(
        "p_info",
        PresetInfo,
        PresetInfo {
            slot: 12,
            seq: 0x44
        },
        4
    );
    wire!(
        "p_save",
        PresetSave,
        PresetSave {
            slot: 5,
            name_len: 2,
            name: nm(b"ab"),
            seq: 0x66
        },
        7
    );
    wire!(
        "p_status",
        PresetStatus,
        PresetStatus {
            slot: 5,
            event: PresetEvent::Applied,
            status: PresetStatusCode::BadSlot,
            mode: 3,
            count: 0x0406,
            crc32: 0xCAFE_BABE,
            name_len: 2,
            name: nm(b"ab"),
            seq: 0x88,
        },
        16
    );
    wire!("p_abort", PresetAbort, PresetAbort { seq: 0x5C }, 3);
    wire!(
        "p_reset_slot",
        PresetResetSlot,
        PresetResetSlot {
            slot: 0xA7,
            mode: Mode::Sequential,
            seq: 0x5D
        },
        5
    );
    wire!(
        "p_clear_last",
        PresetClearLast,
        PresetClearLast { seq: 0xC3 },
        3
    );
    wire!(
        "p_delete_slot",
        PresetDeleteSlot,
        PresetDeleteSlot {
            slot: 0xE1,
            seq: 0x39
        },
        4
    );
    wire!(
        "p_state_get",
        PresetStateGet,
        PresetStateGet { seq: 0xD4 },
        3
    );
    wire!(
        "p_state",
        PresetState,
        PresetState {
            active_slot: 0xFF,
            startup_slot: 0xA5,
            mode: Mode::PRNDL,
            flags: 0x0F,
            seq: 0x73,
        },
        7
    );
}

#[test]
fn preset_blob_wire_format() {
    let mut out = [0u8; preset_blob_len(1)];
    let n = encode_preset_blob(3, b"ab", &[(0x1234, 2.5)], &mut out).unwrap();
    check_golden("p_blob", &out[..n]);
    let blob = PresetBlob::parse(&out[..n]).unwrap();
    assert_eq!((blob.mode, blob.count, blob.name), (3, 1, &b"ab"[..]));
    assert!(blob.entries().eq([(0x1234, 2.5)]));
}

#[test]
fn preset_set_name_rejects_oversize() {
    macro_rules! check {
        ($p:expr) => {{
            let mut p = $p;
            assert!(p.set_name(b"abc"));
            assert_eq!((p.name(), p.name_len), (&b"abc"[..], 3));
            assert_eq!(p.name[3..], [0; PRESET_NAME_MAX - 3]);
            assert!(!p.set_name(&[b'x'; PRESET_NAME_MAX + 1]));
            assert_eq!(p.name(), b"abc");
            assert!(p.set_name(&[b'y'; PRESET_NAME_MAX]));
            assert_eq!(p.name(), [b'y'; PRESET_NAME_MAX]);
        }};
    }
    let name = [b'z'; PRESET_NAME_MAX];
    check!(PresetSave {
        slot: 0,
        name_len: 9,
        name,
        seq: 0,
    });
    check!(PresetCommit {
        slot: 0,
        count: 0,
        crc32: 0,
        name_len: 9,
        name,
        seq: 0,
    });
    check!(PresetStatus {
        slot: 0,
        event: PresetEvent::Info,
        status: PresetStatusCode::Ok,
        mode: 0,
        count: 0,
        crc32: 0,
        name_len: 9,
        name,
        seq: 0,
    });
}

#[test]
fn xfer_packets_wire_format() {
    wire!(
        "x_open",
        XferOpen,
        XferOpen {
            sid: 7,
            dir: XferDir::Pull,
            kind: XferKind::Log,
            flags: 9,
            status: XferStatus::NoSpace,
            total_len: 0x0102_0304,
            crc32: 0xA1B2_C3D4,
            offset: 0x0506_0708,
            name: full_name(),
            name_len: 32,
            credit: 0x1011,
        },
        XFER_OPEN_LEN
    );
    wire!(
        "x_ack",
        XferAck,
        XferAck {
            sid: 9,
            status: XferStatus::Busy,
            next: 0x0102_0304,
            credit: 0x0506
        },
        XFER_ACK_LEN
    );
    wire!(
        "x_done",
        XferDone,
        XferDone {
            sid: 3,
            status: XferStatus::CrcMismatch
        },
        XFER_DONE_LEN
    );
    wire!(
        "x_list_req",
        XferListReq,
        XferListReq {
            kind: XferKind::Calib,
            start_index: 0x0102
        },
        XFER_LIST_REQ_LEN
    );
    wire!(
        "x_info_req",
        XferInfoReq,
        XferInfoReq { offset: 0x0102 },
        XFER_INFO_REQ_LEN
    );
    // Unknown status byte
    let mut b = XferAck::default().encode();
    b[4] = 0xEE;
    assert!(XferAck::parse(&b).is_none());
    let mut b = XferDone::default().encode();
    b[4] = 0xEE;
    assert!(XferDone::parse(&b).is_none());
    let mut reply = XferListReply::new(XferKind::Log);
    reply.status = XferStatus::NotFound;
    reply.count = 1;
    reply.more = true;
    reply.entries[0] = XferListEntry {
        index: 0x0102,
        size: 0x0304_0506,
        name_len: 32,
        name: full_name(),
    };
    wire!(
        "x_list_reply",
        XferListReply,
        reply,
        XFER_LIST_HDR_LEN + XFER_LIST_ENTRY_LEN
    );

    let data = encode_xfer_data(9, 0x0102_0304, b"xyz");
    check_golden("x_data", &data);
    let d = XferDataRef::parse(&data).unwrap();
    assert_eq!((d.sid, d.seq, d.payload), (9, 0x0102_0304, &b"xyz"[..]));
    assert!(XferDataRef::parse(&data[..XFER_DATA_HDR_LEN + 3]).is_some());
    assert!(XferDataRef::parse(&data[..XFER_DATA_HDR_LEN + 2]).is_none());

    let chunk = XferInfoChunk {
        status: XferStatus::Busy,
        total_len: 0x0102,
        offset: 0x0304,
        more: true,
        text: b"xyz",
    };
    let enc = chunk.encode();
    check_golden("x_info_chunk", &enc);
    assert_eq!(XferInfoChunk::parse(&enc), Some(chunk));
    assert!(XferInfoChunk::parse(&enc[..XFER_INFO_HDR_LEN + 3]).is_some());
    assert!(XferInfoChunk::parse(&enc[..XFER_INFO_HDR_LEN + 2]).is_none());

    wire!(
        "x_cmd_req",
        XferCmdReq,
        XferCmdReq::new(XFER_CMD_DEV_ON),
        XFER_CMD_REQ_LEN
    );
    wire!(
        "x_cmd_req_arg",
        XferCmdReq,
        XferCmdReq::with_arg(XFER_CMD_PROV_ATTEST, b"\xaa\xbb\xcc").unwrap(),
        XFER_CMD_REQ_LEN + 3
    );
    let cmd = XferCmdReply {
        status: XferStatus::Busy,
        op: XFER_CMD_DEV_ON,
        text: b"xyz",
    };
    let enc = cmd.encode();
    check_golden("x_cmd_reply", &enc);
    assert_eq!(XferCmdReply::parse(&enc), Some(cmd));
    assert!(XferCmdReply::parse(&enc[..XFER_CMD_HDR_LEN + 3]).is_some());
    assert!(XferCmdReply::parse(&enc[..XFER_CMD_HDR_LEN + 2]).is_none());
    let mut b = enc;
    b[0] ^= 0x80;
    assert!(XferCmdReply::parse(&b).is_none());
    let mut b = enc;
    b[1] ^= 0xFF;
    assert!(XferCmdReply::parse(&b).is_none());
    // Text length over report bound
    let mut b = cmd.encode();
    b[6..8].copy_from_slice(&(XFER_CMD_TEXT_MAX as u16 + 1).to_le_bytes());
    assert!(XferCmdReply::parse(&b).is_none());
    assert_eq!(cmd_reply(XFER_CMD_STATUS, XferStatus::Ok, b"ok"), {
        XferCmdReply {
            status: XferStatus::Ok,
            op: XFER_CMD_STATUS,
            text: b"ok",
        }
        .encode()
    });

    // Busy OPEN echoes request with credit 0
    let mut open = XferOpen {
        sid: 7,
        dir: XferDir::Push,
        kind: XferKind::Calib,
        ..Default::default()
    };
    open.set_name(b"file");
    let busy = XferOpen::parse(&open.busy()).unwrap();
    assert_eq!(busy.status, XferStatus::Busy);
    assert_eq!(busy.credit, 0);
    assert_eq!(busy.name_bytes(), b"file");

    assert_eq!(INFO_KEY_APP, "APP");
    assert_eq!(INFO_KEY_APP_VERSION, "APP_VERSION");
    assert_eq!(APP_COGBOX, "cogbox");
    assert_eq!(APP_TIEROD, "tierod");
}

#[test]
fn xfer_cmd_arg_bound() {
    let full = XferCmdReq::with_arg(XFER_CMD_PROV_ATTEST, &[0x5a; XFER_CMD_ARG_MAX]).unwrap();
    let enc = full.encode();
    assert_eq!(XferCmdReq::parse(&enc), Some(full));
    assert!(XferCmdReq::with_arg(XFER_CMD_PROV_ATTEST, &[0; XFER_CMD_ARG_MAX + 1]).is_none());
    let mut over = enc;
    over[5..7].copy_from_slice(&(XFER_CMD_ARG_MAX as u16 + 1).to_le_bytes());
    assert!(XferCmdReq::parse(&over).is_none());
}

#[test]
fn mode_select_rejects_invalid_mode() {
    let mut b = ModeSelect { mode: Mode::Truck }.encode();
    b[2] = 5;
    assert_eq!(ModeSelect::parse(&b), None);
}

/// Literal discriminants, independent of `ALL`
/// dropped or reordered variant fails
#[test]
fn enum_discriminants_are_pinned() {
    macro_rules! pin {
        ($ty:ty, [$($n:literal => $v:expr),+ $(,)?]) => {{
            let known = [$($n as u8),+];
            $(
                assert_eq!(<$ty>::from_u8($n), Some($v));
                assert_eq!($v as u8, $n);
            )+
            for b in 0..=255u8 {
                if !known.contains(&b) {
                    assert_eq!(<$ty>::from_u8(b), None);
                }
            }
        }};
    }
    pin!(Mode, [
        0 => Mode::HPattern,
        1 => Mode::Truck,
        2 => Mode::Sequential,
        3 => Mode::PRNDL,
        4 => Mode::Handbrake,
    ]);
    pin!(ParamStatus, [
        0 => ParamStatus::Ok,
        1 => ParamStatus::UnknownId,
        3 => ParamStatus::OutOfRange,
    ]);
    pin!(CmdStatusCode, [
        0 => CmdStatusCode::Ok,
        1 => CmdStatusCode::Busy,
        2 => CmdStatusCode::Unsupported,
        3 => CmdStatusCode::Failed,
    ]);
    pin!(DevClass, [
        0 => DevClass::Other,
        1 => DevClass::MainCandidate,
        2 => DevClass::Accessory,
    ]);
    pin!(ParamKind, [
        0 => ParamKind::F32,
        1 => ParamKind::Bool,
        2 => ParamKind::U8,
        3 => ParamKind::U16,
        4 => ParamKind::I16,
        5 => ParamKind::I32,
        6 => ParamKind::DurationMs,
        7 => ParamKind::Enum,
    ]);
    pin!(ParamUnit, [
        0 => ParamUnit::Norm,
        1 => ParamUnit::Ms,
        2 => ParamUnit::Hz,
        4 => ParamUnit::Count,
        5 => ParamUnit::Raw,
    ]);
    pin!(PresetEvent, [
        0 => PresetEvent::Info,
        1 => PresetEvent::Applied,
        2 => PresetEvent::Persisted,
        3 => PresetEvent::Begun,
        4 => PresetEvent::Aborted,
    ]);
    pin!(PresetStatusCode, [
        0 => PresetStatusCode::Ok,
        1 => PresetStatusCode::Empty,
        2 => PresetStatusCode::Corrupt,
        3 => PresetStatusCode::IoError,
        4 => PresetStatusCode::NoStaging,
        5 => PresetStatusCode::StreamMismatch,
        6 => PresetStatusCode::InvalidParams,
        7 => PresetStatusCode::BadSlot,
        8 => PresetStatusCode::ModeUnavailable,
    ]);
    pin!(XferDir, [0 => XferDir::Push, 1 => XferDir::Pull]);
    pin!(XferKind, [
        0 => XferKind::Firmware,
        1 => XferKind::Calib,
        2 => XferKind::Log,
        3 => XferKind::Raw,
    ]);
    pin!(XferStatus, [
        0 => XferStatus::Ok,
        1 => XferStatus::BadRequest,
        2 => XferStatus::BadName,
        3 => XferStatus::Busy,
        4 => XferStatus::NoSpace,
        5 => XferStatus::NotFound,
        6 => XferStatus::CrcMismatch,
        7 => XferStatus::LenMismatch,
        8 => XferStatus::Io,
        9 => XferStatus::Aborted,
        10 => XferStatus::Version,
    ]);
}

/// Slugs key preset TOML `mode` and device spool dir names
#[test]
fn slugs_are_pinned() {
    let modes = [
        (Mode::HPattern, "H-Pattern"),
        (Mode::Truck, "Truck"),
        (Mode::Sequential, "Sequential"),
        (Mode::PRNDL, "PRNDL"),
        (Mode::Handbrake, "Handbrake"),
    ];
    for (m, s) in modes {
        assert_eq!(m.slug(), s);
        assert_eq!(Mode::from_slug(s), Some(m));
    }
    assert_eq!(Mode::from_slug("h-pattern"), None); // case-sensitive
    let kinds = [
        (XferKind::Firmware, "firmware"),
        (XferKind::Calib, "calib"),
        (XferKind::Log, "log"),
        (XferKind::Raw, "raw"),
    ];
    for (k, s) in kinds {
        assert_eq!(k.slug(), s);
        assert_eq!(XferKind::from_slug(s), Some(k));
    }
    assert_eq!(XferKind::from_slug("Firmware"), None);
}

#[test]
fn buttons_out_of_range_positions_report_neutral() {
    for p in [
        Position::Gear(0),
        Position::Gear(19),
        Position::Reverse(0),
        Position::Reverse(5),
    ] {
        let s = GearState {
            position: p,
            ..Default::default()
        };
        assert_eq!(ButtonsReport::new(s).build(), [0; 6], "{p:?}");
    }
}

fn unique<T: PartialEq + core::fmt::Debug>(what: &str, items: impl Iterator<Item = T> + Clone) {
    for (i, a) in items.clone().enumerate() {
        for b in items.clone().skip(i + 1) {
            assert_ne!(a, b, "duplicate {what}");
        }
    }
}

#[test]
fn param_tables_are_consistent() {
    unique("global id", GLOBAL_PARAMS.iter().map(|p| p.id));
    unique("global name", GLOBAL_PARAMS.iter().map(|p| p.name));
    for p in GLOBAL_PARAMS {
        assert!(p.min <= p.max, "{}", p.name);
        // Global id decodes to Global or Osc
        assert!(
            matches!(decode(p.id), ParamAddr::Global(_) | ParamAddr::Osc(_)),
            "{:#06x} {}",
            p.id,
            p.name
        );
    }
    for (what, table, nibble) in [
        ("lane field", LANE_FIELDS, false),
        ("detent field", DETENT_FIELDS, true),
        ("binding field", BINDING_FIELDS, true),
        ("function-input field", FUNCTION_INPUT_FIELDS, true),
    ] {
        unique(what, table.iter().map(|f| f.field));
        unique(what, table.iter().map(|f| f.name));
        for f in table {
            assert!(f.min <= f.max, "{what} {}", f.name);
            assert!(
                !nibble || f.field <= 0x0F,
                "{what} {} overflows its nibble",
                f.name
            );
        }
    }
    unique("function id", FUNCTIONS.iter().map(|f| f.id));
    assert!(FUNCTIONS.iter().all(|f| f.id != FN_NONE));
}

/// Every wire-valid address decodes back to itself
/// Out-of-range lanes and roles normalize to reserved 0x0F
#[test]
fn addressing_roundtrips_over_the_wire_domain() {
    for lane in 0..WIRE_MAX_LANES {
        for f in LANE_FIELDS {
            let field = f.field;
            assert_eq!(
                decode(lane_param(lane, field)),
                ParamAddr::Lane { lane, field }
            );
        }
        for detent in 0..WIRE_MAX_DETENTS {
            for f in DETENT_FIELDS {
                let field = f.field;
                assert_eq!(
                    decode(detent_param(lane, detent, field)),
                    ParamAddr::Detent {
                        lane,
                        detent,
                        field
                    }
                );
            }
        }
    }
    for role in 0..WIRE_MAX_ROLES {
        for f in BINDING_FIELDS {
            let field = f.field;
            assert_eq!(
                decode(binding_param(role, field)),
                ParamAddr::Binding { role, field }
            );
        }
        for slot in 0..WIRE_MAX_FUNCTION_INPUTS {
            assert_eq!(
                decode(function_input_param(role, slot)),
                ParamAddr::FunctionInput { role, slot }
            );
        }
    }
    for pocket in 0..16u8 {
        for combo in 0..WIRE_MAX_COMBOS {
            assert_eq!(
                decode(gear_map_input_param(pocket, combo)),
                ParamAddr::GearMapInput { pocket, combo }
            );
            assert_eq!(
                decode(gear_map_output_param(pocket, combo)),
                ParamAddr::GearMapOutput { pocket, combo }
            );
        }
    }
    for bad in [WIRE_MAX_LANES, 0x10, 0x12, 200] {
        assert_eq!(lane_param(bad, LF_WALL_K), lane_param(0x0F, LF_WALL_K));
        assert_eq!(
            detent_param(bad, 5, DF_KIND),
            detent_param(0x0F, 5, DF_KIND)
        );
    }
    for bad in [WIRE_MAX_ROLES, 0x10, 0x12, 200] {
        assert_eq!(binding_param(bad, BF_MATCH), binding_param(0x0F, BF_MATCH));
        assert_eq!(function_input_param(bad, 0), function_input_param(0x0F, 0));
    }
    // Detent, field and slot use their low nibble
    assert_eq!(
        detent_param(0, 200, DF_KIND),
        detent_param(0, 200 & 0x0F, DF_KIND)
    );
    assert_eq!(
        binding_param(0, 0xF0 | BF_VENDOR),
        binding_param(0, BF_VENDOR)
    );
    assert_eq!(
        function_input_param(0, 0xF0 | 3),
        function_input_param(0, 3)
    );
}
