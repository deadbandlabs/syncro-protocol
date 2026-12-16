//! Wire round-trip, rejection-table, and lossy-loopback engine tests

extern crate std;

use super::*;
use crate::preset::crc32;
use std::collections::VecDeque;
use std::vec; // vec! macro under #![no_std]
use std::vec::Vec;

const CFG: XferConfig = XferConfig {
    rto_ms: 50,
    stall_ms: 3000,
    credit: 16,
    ack_delay_ms: 5,
};

fn mkfile(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(2_654_435_761).wrapping_add(1);
            (s >> 24) as u8
        })
        .collect()
}

fn open_req(sid: u8, src: &[u8]) -> XferOpen {
    let mut o = XferOpen {
        sid,
        dir: XferDir::Push,
        kind: XferKind::Raw,
        flags: 0,
        status: XferStatus::Ok,
        total_len: src.len() as u32,
        crc32: crc32(src),
        offset: 0,
        name: [0; XFER_NAME_MAX],
        name_len: 0,
        credit: 0,
    };
    o.set_name(b"test.bin");
    o
}

// PACKETS

/// Note: type, version and length rejections covered by `wire_tests`
#[test]
fn open_rejects_bad_fields() {
    let o = open_req(7, &mkfile(10, 1));
    for (off, v) in [(4usize, 2u8), (5, 4), (7, 11)] {
        // bad dir / kind / status
        let mut b = o.encode();
        b[off] = v;
        assert_eq!(XferOpen::parse(&b), None, "bad field byte {off}");
    }
    let mut b = o.encode();
    b[20] = XFER_NAME_MAX as u8 + 1;
    assert_eq!(XferOpen::parse(&b), None);
}

#[test]
fn open_name_helpers() {
    let mut o = XferOpen::default();
    o.set_name(b"firmware.raucb");
    assert_eq!(o.name_bytes(), b"firmware.raucb");
    assert_eq!(o.name_len, 14);
    o.set_name(&[b'a'; 64]);
    assert_eq!(o.name_len, XFER_NAME_MAX as u8);
    assert_eq!(o.name_bytes().len(), XFER_NAME_MAX);
}

#[test]
fn name_validation() {
    assert!(valid_xfer_name(b"a"));
    assert!(valid_xfer_name(b"fw-0.6.0_raucb.img"));
    assert!(!valid_xfer_name(b""));
    assert!(!valid_xfer_name(b".hidden"));
    assert!(!valid_xfer_name(b"has space"));
    assert!(!valid_xfer_name(b"slash/inside"));
    assert!(!valid_xfer_name(&[b'a'; 33]));
}

#[test]
fn data_rejects_garbage() {
    assert!(XferDataRef::parse(&[0xFF; XFER_REPORT_LEN]).is_none());
    let mut b = encode_xfer_data(1, 0, &[0u8; 4]);
    b[8..10].copy_from_slice(&((XFER_DATA_MAX + 1) as u16).to_le_bytes());
    assert!(XferDataRef::parse(&b).is_none());
    // Declared len beyond the buffer
    let mut b = encode_xfer_data(1, 0, &[0u8; 8]);
    b[8..10].copy_from_slice(&100u16.to_le_bytes());
    assert!(XferDataRef::parse(&b[..XFER_DATA_HDR_LEN + 8]).is_none());
    // zero-length payload parses
    // engine drops payload short of remaining count
    let b = encode_xfer_data(1, 0, &[]);
    assert_eq!(XferDataRef::parse(&b).unwrap().payload.len(), 0);
}

#[test]
fn list_reply_full_page() {
    const {
        assert!(XFER_LIST_ENTRIES_PER_PKT == 26);
        assert!(
            XFER_LIST_HDR_LEN + XFER_LIST_ENTRIES_PER_PKT * XFER_LIST_ENTRY_LEN <= XFER_REPORT_LEN
        );
        assert!(
            XFER_LIST_HDR_LEN + (XFER_LIST_ENTRIES_PER_PKT + 1) * XFER_LIST_ENTRY_LEN
                > XFER_REPORT_LEN
        );
    }

    let mut r = XferListReply::new(XferKind::Log);
    for i in 0..XFER_LIST_ENTRIES_PER_PKT {
        let e = &mut r.entries[i];
        e.index = i as u16;
        e.size = i as u32 * 100;
        e.set_name(std::format!("log{i}.txt").as_bytes());
    }
    r.count = XFER_LIST_ENTRIES_PER_PKT as u8;
    r.more = true;
    let back = XferListReply::parse(&r.encode()).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.entries().len(), XFER_LIST_ENTRIES_PER_PKT);
    assert_eq!(back.entries()[25].name_bytes(), b"log25.txt");

    // count beyond one report rejected
    let mut b = r.encode();
    b[6] = XFER_LIST_ENTRIES_PER_PKT as u8 + 1;
    assert!(XferListReply::parse(&b).is_none());
}

/// IO-free loopback with requests and replies until `!more`
fn info_fetch_all(blob: &[u8]) -> Vec<u8> {
    let mut fetch = InfoFetch::new();
    let mut got = Vec::new();
    loop {
        let req = XferInfoReq::parse(&fetch.request()).unwrap();
        let reply = info_reply(&req, blob);
        match fetch.on_report(&reply) {
            InfoEvent::Text { bytes, more } => {
                got.extend_from_slice(bytes);
                if !more {
                    return got;
                }
            }
            e => panic!("info fetch event {e:?}"),
        }
    }
}

#[test]
fn info_loopback_large_blob() {
    let mut blob = Vec::new();
    for i in 0..300 {
        blob.extend_from_slice(std::format!("KEY{i}=value-{i}\n").as_bytes());
    }
    assert!(blob.len() > 2 * XFER_INFO_TEXT_MAX); // spans multiple chunks
    assert_eq!(info_fetch_all(&blob), blob);
}

#[test]
fn info_loopback_empty_blob() {
    assert_eq!(info_fetch_all(b""), b"");
}

#[test]
fn info_ignores_stale_and_duplicate_chunks() {
    let blob = mkfile(XFER_INFO_TEXT_MAX + 100, 9);
    let mut fetch = InfoFetch::new();
    let req = XferInfoReq::parse(&fetch.request()).unwrap();
    let first = info_reply(&req, &blob);
    // Duplicate of first chunk at expected offset ignored
    match fetch.on_report(&first) {
        InfoEvent::Text { bytes, more } => {
            assert_eq!(bytes.len(), XFER_INFO_TEXT_MAX);
            assert!(more);
        }
        e => panic!("first info chunk event {e:?}"),
    }
    assert_eq!(fetch.on_report(&first), InfoEvent::Ignored);
    // Chunk at unrelated offset ignored
    let odd = info_reply(&XferInfoReq { offset: 5 }, &blob);
    assert_eq!(fetch.on_report(&odd), InfoEvent::Ignored);
    let req = XferInfoReq::parse(&fetch.request()).unwrap();
    let second = info_reply(&req, &blob);
    match fetch.on_report(&second) {
        InfoEvent::Text { bytes, more } => {
            assert_eq!(bytes, &blob[XFER_INFO_TEXT_MAX..]);
            assert!(!more);
        }
        e => panic!("second info chunk event {e:?}"),
    }
}

#[test]
fn info_loopback_truncates_oversized_blob() {
    // Blob longer than u16::MAX
    // truncation caps fetch at 65535 bytes
    let blob = mkfile(70_000, 3);
    let got = info_fetch_all(&blob);
    assert_eq!(got, &blob[..u16::MAX as usize]);
}

#[test]
fn info_rejects_empty_nonfinal_chunk() {
    let blob = mkfile(XFER_INFO_TEXT_MAX + 100, 9);
    let mut fetch = InfoFetch::new();
    let mut reply = info_reply(&XferInfoReq { offset: 0 }, &blob);
    // Empty text with more set cannot advance offset
    reply[9..11].copy_from_slice(&0u16.to_le_bytes()); // len = 0
    assert_eq!(
        fetch.on_report(&reply),
        InfoEvent::Failed(XferStatus::LenMismatch)
    );
}

#[test]
fn info_rejects_final_chunk_off_total_len() {
    let blob = mkfile(XFER_INFO_TEXT_MAX + 100, 9);
    let mut fetch = InfoFetch::new();
    let mut reply = info_reply(&XferInfoReq { offset: 0 }, &blob);
    reply[11] = 0; // more false with bytes left
    assert_eq!(
        fetch.on_report(&reply),
        InfoEvent::Failed(XferStatus::LenMismatch)
    );
}

#[test]
fn info_rejects_total_len_change() {
    let blob = mkfile(XFER_INFO_TEXT_MAX + 100, 9);
    let mut fetch = InfoFetch::new();
    let req = XferInfoReq::parse(&fetch.request()).unwrap();
    let first = info_reply(&req, &blob);
    assert!(matches!(fetch.on_report(&first), InfoEvent::Text { .. }));
    // Next chunk total_len differs from first
    let shorter = &blob[..XFER_INFO_TEXT_MAX + 50];
    let req = XferInfoReq::parse(&fetch.request()).unwrap();
    let second = info_reply(&req, shorter);
    assert_eq!(
        fetch.on_report(&second),
        InfoEvent::Failed(XferStatus::BadRequest)
    );
}

#[test]
fn info_offset_past_end_is_bad_request() {
    let blob = b"short";
    let reply = info_reply(&XferInfoReq { offset: 6 }, blob);
    let mut fetch = InfoFetch::new();
    // Bad status checked before reply offset
    assert_eq!(
        fetch.on_report(&reply),
        InfoEvent::Failed(XferStatus::BadRequest)
    );
    // offset == len is a valid empty final chunk
    let reply = info_reply(&XferInfoReq { offset: 5 }, blob);
    let chunk = XferInfoChunk::parse(&reply).unwrap();
    assert_eq!(chunk.status, XferStatus::Ok);
    assert!(chunk.text.is_empty());
    assert!(!chunk.more);
}

/// IO-free LIST loopback, entries in listing order
fn list_fetch_all(kind: XferKind, files: &[(&[u8], u32)]) -> Vec<XferListEntry> {
    let mut fetch = ListFetch::new(kind);
    let mut got = Vec::new();
    loop {
        let req = XferListReq::parse(&fetch.request()).unwrap();
        let reply = list_reply(&req, files.iter().copied());
        match fetch.on_report(&reply) {
            ListEvent::Entries { entries, more } => {
                got.extend_from_slice(entries);
                if !more || entries.is_empty() {
                    return got;
                }
            }
            e => panic!("list page event {e:?}"),
        }
    }
}

fn mk_listing(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| std::format!("log{i}.txt").into_bytes())
        .collect()
}

fn listing_files(names: &[Vec<u8>]) -> Vec<(&[u8], u32)> {
    names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_slice(), i as u32 * 100))
        .collect()
}

fn check_list_page(n: usize) {
    let names = mk_listing(n);
    let files = listing_files(&names);
    let got = list_fetch_all(XferKind::Log, &files);
    assert_eq!(got.len(), n);
    for (i, e) in got.iter().enumerate() {
        assert_eq!(e.index, i as u16);
        assert_eq!(e.size, i as u32 * 100);
        assert_eq!(e.name_bytes(), std::format!("log{i}.txt").as_bytes());
    }
}

#[test]
fn list_loopback_page_boundaries() {
    check_list_page(0);
    check_list_page(XFER_LIST_ENTRIES_PER_PKT); // exactly one full page
    check_list_page(XFER_LIST_ENTRIES_PER_PKT + 1); // one entry spills
    check_list_page(2 * XFER_LIST_ENTRIES_PER_PKT + 1);
}

#[test]
fn list_error_propagates_as_failed() {
    let reply = list_error(XferKind::Log, XferStatus::NotFound);
    let mut fetch = ListFetch::new(XferKind::Log);
    assert_eq!(
        fetch.on_report(&reply),
        ListEvent::Failed(XferStatus::NotFound)
    );
}

#[test]
fn list_ignores_stale_page() {
    let names = mk_listing(XFER_LIST_ENTRIES_PER_PKT + 5);
    let files = listing_files(&names);
    let mut fetch = ListFetch::new(XferKind::Log);
    let req = XferListReq::parse(&fetch.request()).unwrap();
    let page0 = list_reply(&req, files.iter().copied());
    assert!(matches!(
        fetch.on_report(&page0),
        ListEvent::Entries { more: true, .. }
    ));
    // Late page 0 duplicate ignored for stale index
    assert_eq!(fetch.on_report(&page0), ListEvent::Ignored);
    // Reply for another kind ignored
    let wrong = list_reply(&req, files.iter().copied());
    let mut wrong = XferListReply::parse(&wrong).unwrap();
    wrong.kind = XferKind::Calib;
    assert_eq!(fetch.on_report(&wrong.encode()), ListEvent::Ignored);
}

/// XFER_PROTO_VERSION occupies byte 1
/// other versions rejected by receiver, sender, INFO parser
#[test]
fn bumped_xfer_version_rejected_everywhere() {
    let bad = XFER_PROTO_VERSION + 1;
    let src = mkfile(100, 11);

    // Receiver
    let mut r = receiver(100, crc32(&src));
    let mut b = encode_xfer_data(1, 0, &src);
    b[1] = bad;
    assert_eq!(r.on_report(&b, 0), ReceiverEvent::Ignored);

    // OPEN reply with right sid and status, wrong version
    let mut s = Sender::open(open_req(1, &src), 0, CFG).unwrap();
    let mut reply = open_req(1, &src).encode();
    reply[1] = bad;
    assert_eq!(s.on_report(&reply, 0), SenderEvent::Ignored);

    // INFO chunk parser
    let mut ib = info_reply(&XferInfoReq { offset: 0 }, &mkfile(XFER_INFO_TEXT_MAX, 12));
    ib[1] = bad;
    assert!(XferInfoChunk::parse(&ib).is_none());
}

// ENGINE UNIT

fn receiver(total: u32, crc: u32) -> Receiver {
    Receiver::new(1, total, crc, 0, 0, CFG)
}

#[test]
fn receiver_rejects_wrong_sid_and_garbage() {
    let data = mkfile(100, 5);
    let mut r = receiver(100, crc32(&data));
    let b = encode_xfer_data(2, 0, &data); // wrong sid
    assert_eq!(r.on_report(&b, 0), ReceiverEvent::Ignored);
    assert_eq!(r.on_report(&[0xFF; 64], 0), ReceiverEvent::Ignored);
}

#[test]
fn receiver_drops_short_nonfinal() {
    let mut r = receiver(2000, 0);
    let b = encode_xfer_data(1, 0, &mkfile(500, 7));
    assert_eq!(r.on_report(&b, 0), ReceiverEvent::Ignored);
    assert_eq!(r.next(), 0);
}

#[test]
fn receiver_rejects_bytes_past_total() {
    let mut r = receiver(100, 0);
    let b = encode_xfer_data(1, 0, &mkfile(200, 7));
    match r.on_report(&b, 0) {
        ReceiverEvent::Done {
            status: XferStatus::LenMismatch,
            reply: Some(_),
        } => {}
        other => panic!("bytes past total: {other:?}"),
    }
    assert_eq!(r.status(), Some(XferStatus::LenMismatch));
}

#[test]
fn receiver_gap_and_duplicate_ack_immediately() {
    let data = mkfile(XFER_DATA_MAX * 2, 11);
    let want = crc32(&data);
    let mut r = receiver(data.len() as u32, want);
    // gap seq 1 before seq 0
    let b = encode_xfer_data(1, 1, &data[XFER_DATA_MAX..]);
    match r.on_report(&b, 0) {
        ReceiverEvent::Reply(rep) => {
            let a = XferAck::parse(&rep).unwrap();
            assert_eq!(a.next, 0);
        }
        other => panic!("gap seq 1: {other:?}"),
    }
    // In-order seq 0
    let b = encode_xfer_data(1, 0, &data[..XFER_DATA_MAX]);
    assert!(matches!(r.on_report(&b, 0), ReceiverEvent::Data { .. }));
    // Duplicate seq 0
    match r.on_report(&b, 0) {
        ReceiverEvent::Reply(rep) => assert_eq!(XferAck::parse(&rep).unwrap().next, 1),
        other => panic!("duplicate seq 0: {other:?}"),
    }
}

#[test]
fn receiver_resends_done_for_finished_sid() {
    let r = &mut receiver(0, 0);
    assert_eq!(r.status(), Some(XferStatus::Ok));
    let done = r.poll(0).expect("terminal DONE");
    assert_eq!(XferDone::parse(&done).unwrap().status, XferStatus::Ok);
    assert!(r.poll(1).is_none());
    // Stray DATA for finished sid triggers DONE resend
    let b = encode_xfer_data(1, 0, &mkfile(4, 2));
    match r.on_report(&b, 10) {
        ReceiverEvent::Reply(rep) => {
            assert_eq!(XferDone::parse(&rep).unwrap().status, XferStatus::Ok)
        }
        other => panic!("stray DATA: {other:?}"),
    }
    // Wrong sid stays ignored
    let b = encode_xfer_data(9, 0, &mkfile(4, 2));
    assert_eq!(r.on_report(&b, 10), ReceiverEvent::Ignored);
}

// LOOPBACK

#[derive(Clone, Copy, Default)]
struct Loss {
    drop: u32,
    dup: u32,
    reorder: u32,
}

#[derive(Clone, Copy, Default)]
struct Sim {
    fwd: Loss,
    rev: Loss,
    seed: u64,
    abort_sender_at: Option<usize>,
    abort_receiver_at: Option<usize>,
    drop_first_done: bool,
    blackhole_after_open: bool,
}

type Rep = [u8; XFER_REPORT_LEN];

struct Chan {
    rng: u64,
    loss: Loss,
    hold: Option<Rep>,
    q: VecDeque<Rep>,
}

impl Chan {
    fn new(seed: u64, loss: Loss) -> Chan {
        Chan {
            rng: seed | 1,
            loss,
            hold: None,
            q: VecDeque::new(),
        }
    }

    fn roll(&mut self) -> u32 {
        let mut r = self.rng;
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        self.rng = r;
        (r % 100) as u32
    }

    fn put(&mut self, rep: Rep) {
        let p = self.roll();
        if p < self.loss.drop {
            return;
        }
        if p < self.loss.drop + self.loss.dup {
            self.q.push_back(rep);
            self.q.push_back(rep);
            return;
        }
        if let Some(h) = self.hold.take() {
            // Held report delivered after newer one (reorder)
            self.q.push_back(rep);
            self.q.push_back(h);
            return;
        }
        if p < self.loss.drop + self.loss.dup + self.loss.reorder {
            self.hold = Some(rep);
            return;
        }
        self.q.push_back(rep);
    }

    fn drain(&mut self) -> Vec<Rep> {
        let mut v: Vec<Rep> = self.q.drain(..).collect();
        if let Some(h) = self.hold.take() {
            v.push(h);
        }
        v
    }
}

struct Outcome {
    sender: Option<XferStatus>,
    receiver: Option<XferStatus>,
    out: Vec<u8>,
}

/// Drive `sender` <-> receiver over lossy channel, 1 ms/tick
///
/// `receiver` is `Some` for pull flows with OPEN done out of band
/// `None` routes OPEN from `sender` through the channel
/// `on_open` builds reply and Receiver on that path
fn pump(
    mut sender: Sender,
    src: &[u8],
    mut out: Vec<u8>,
    mut receiver: Option<Receiver>,
    sim: Sim,
    mut on_open: impl FnMut(&XferOpen, u32) -> (XferOpen, Receiver),
) -> Outcome {
    let mut s2r = Chan::new(sim.seed, sim.fwd);
    let mut r2s = Chan::new(sim.seed.wrapping_mul(0x9E37_79B9) | 1, sim.rev);
    let mut now: u32 = 0;
    let mut sender_done = None;
    let mut done_dropped = !sim.drop_first_done;
    let mut aborted_s = false;
    let mut aborted_r = false;
    const PUT_LIMIT: usize = 256;

    for _ in 0..200_000u32 {
        // Sender side of this millisecond
        let mut puts = 0;
        loop {
            let act = sender.poll(now);
            match act {
                SenderAction::Send(rep) => {
                    s2r.put(rep);
                    if let Some(st) = sender.result() {
                        sender_done = Some(st);
                        break;
                    }
                    puts += 1;
                    if puts >= PUT_LIMIT {
                        break;
                    }
                }
                SenderAction::SendData { seq, offset, len } => {
                    let end = (offset + len as u32) as usize;
                    let rep = sender.encode_data(seq, &src[offset as usize..end]);
                    s2r.put(rep);
                    puts += 1;
                    if puts >= PUT_LIMIT {
                        break;
                    }
                }
                SenderAction::Done(st) => {
                    sender_done = Some(st);
                    break;
                }
                SenderAction::Idle => break,
            }
        }

        let blackhole = sim.blackhole_after_open && receiver.is_some();

        // Deliver sender -> receiver
        for rep in s2r.drain() {
            if blackhole {
                continue;
            }
            if receiver.is_none() {
                if let Some(req) = XferOpen::parse(&rep) {
                    let (reply, r) = on_open(&req, now);
                    receiver = Some(r);
                    r2s.put(reply.encode());
                }
                continue;
            }
            let r = receiver.as_mut().unwrap();
            match r.on_report(&rep, now) {
                ReceiverEvent::Data { offset, bytes } => {
                    let end = offset as usize + bytes.len();
                    if out.len() < end {
                        out.resize(end, 0);
                    }
                    out[offset as usize..end].copy_from_slice(bytes);
                }
                ReceiverEvent::Reply(rep) => {
                    if !drop_first_done_filter(&rep, &mut done_dropped) {
                        r2s.put(rep);
                    }
                }
                ReceiverEvent::Done {
                    reply: Some(rep), ..
                } => {
                    if !drop_first_done_filter(&rep, &mut done_dropped) {
                        r2s.put(rep);
                    }
                }
                ReceiverEvent::Done { reply: None, .. } | ReceiverEvent::Ignored => {}
            }
        }

        // Receiver timed output
        if let Some(r) = receiver.as_mut()
            && let Some(rep) = r.poll(now)
            && !drop_first_done_filter(&rep, &mut done_dropped)
        {
            r2s.put(rep);
        }

        // Deliver receiver -> sender
        for rep in r2s.drain() {
            if blackhole {
                continue;
            }
            if let SenderEvent::Done(st) = sender.on_report(&rep, now) {
                sender_done = Some(st);
            }
        }

        // Abort hooks
        if let Some(at) = sim.abort_sender_at
            && !aborted_s
            && out.len() >= at
        {
            aborted_s = true;
            sender.abort();
        }
        if let Some(at) = sim.abort_receiver_at
            && !aborted_r
            && out.len() >= at
        {
            aborted_r = true;
            if let Some(r) = receiver.as_mut() {
                r.abort();
            }
        }

        if let Some(st) = sender_done {
            let receiver = receiver.as_ref().and_then(|r| r.status());
            return Outcome {
                sender: Some(st),
                receiver,
                out,
            };
        }
        now = now.wrapping_add(1);
    }
    Outcome {
        sender: sender_done,
        receiver: receiver.as_ref().and_then(|r| r.status()),
        out,
    }
}

fn drop_first_done_filter(rep: &Rep, dropped: &mut bool) -> bool {
    if !*dropped && rep[0] == XFER_DONE && rep[4] != XferStatus::Aborted as u8 {
        *dropped = true;
        return true;
    }
    false
}

fn no_loss() -> Sim {
    Sim {
        seed: 0x1234_5678,
        ..Sim::default()
    }
}

/// Push flow using `Sender::open`, device accepts via `on_open`
fn run_push(src: &[u8], sim: Sim) -> Outcome {
    let sender = Sender::open(open_req(42, src), 0, CFG).unwrap();
    pump(sender, src, Vec::new(), None, sim, |req, now| {
        let r = Receiver::new(req.sid, req.total_len, req.crc32, 0, now, CFG);
        let reply = XferOpen {
            status: XferStatus::Ok,
            credit: CFG.credit,
            ..*req
        };
        (reply, r)
    })
}

#[test]
fn push_clean() {
    let src = mkfile(10_000, 0xAAAA);
    let o = run_push(&src, no_loss());
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_open_retransmit_under_loss() {
    let src = mkfile(3_000, 0xBBBB);
    let sim = Sim {
        fwd: Loss {
            drop: 20,
            ..Loss::default()
        },
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_lossy_drop_dup_reorder_ack_loss() {
    let src = mkfile(40_000, 0xCCCC);
    let sim = Sim {
        fwd: Loss {
            drop: 10,
            dup: 5,
            reorder: 10,
        },
        rev: Loss {
            drop: 15,
            dup: 5,
            reorder: 5,
        },
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_zero_len() {
    let src = mkfile(0, 1);
    let o = run_push(&src, no_loss());
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_exact_report_multiple() {
    let src = mkfile(XFER_DATA_MAX * 2, 0xDD);
    let o = run_push(&src, no_loss());
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_report_multiple_plus_one() {
    let src = mkfile(XFER_DATA_MAX * 2 + 1, 0xEE);
    let o = run_push(&src, no_loss());
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_resume_nonaligned() {
    let src = mkfile(10_000, 0xF0F0);
    let resume_at = 1500u32; // unaligned to XFER_DATA_MAX
    assert_ne!(resume_at as usize % XFER_DATA_MAX, 0);
    let out = src[..resume_at as usize].to_vec();
    let prefix_crc = crc32(&out);
    // Device has matching partial with real prefix CRC
    // run_push closure uses prefix_crc = 0
    let r = Receiver::resume(
        42,
        src.len() as u32,
        crc32(&src),
        resume_at,
        prefix_crc,
        0,
        CFG,
    );
    assert_eq!(r.status(), None);
    // Full loopback over lossy link
    let sim = Sim {
        fwd: Loss {
            drop: 5,
            dup: 2,
            reorder: 5,
        },
        rev: Loss {
            drop: 5,
            ..Loss::default()
        },
        ..no_loss()
    };
    let mut req = open_req(42, &src);
    req.flags |= XFER_FLAG_RESUME;
    let sender = Sender::open(req, 0, CFG).unwrap();
    let o = pump(sender, &src, out, None, sim, move |req, now| {
        let r = Receiver::resume(
            req.sid,
            req.total_len,
            req.crc32,
            resume_at,
            prefix_crc,
            now,
            CFG,
        );
        let mut reply = *req;
        reply.status = XferStatus::Ok;
        reply.credit = CFG.credit;
        reply.offset = resume_at;
        (reply, r)
    });
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn push_crc_mismatch() {
    let src = mkfile(5_000, 0x123);
    let req = open_req(42, &src);
    let sender = Sender::open(req, 0, CFG).unwrap();
    let o = pump(
        sender,
        &src,
        Vec::new(),
        None,
        no_loss(),
        move |req, now| {
            // Device verifies against a wrong CRC
            let r = Receiver::new(req.sid, req.total_len, req.crc32 ^ 1, 0, now, CFG);
            let mut reply = *req;
            reply.status = XferStatus::Ok;
            reply.credit = CFG.credit;
            (reply, r)
        },
    );
    assert_eq!(o.sender, Some(XferStatus::CrcMismatch));
    assert_eq!(o.receiver, Some(XferStatus::CrcMismatch));
    assert_eq!(o.out, src); // all bytes delivered
}

#[test]
fn abort_from_sender() {
    let src = mkfile(20_000, 0x5151);
    let sim = Sim {
        abort_sender_at: Some(5_000),
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Aborted));
    assert_eq!(o.receiver, Some(XferStatus::Aborted));
    assert!(o.out.len() <= src.len());
}

#[test]
fn abort_from_receiver() {
    let src = mkfile(20_000, 0x5252);
    let sim = Sim {
        abort_receiver_at: Some(5_000),
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Aborted));
    assert_eq!(o.receiver, Some(XferStatus::Aborted));
}

#[test]
fn stall_timeout_aborts() {
    let src = mkfile(20_000, 0x5353);
    let sim = Sim {
        blackhole_after_open: true,
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Aborted));
}

#[test]
fn open_never_answered_stalls() {
    let src = mkfile(1_000, 0x5454);
    let sim = Sim {
        fwd: Loss {
            drop: 100,
            ..Loss::default()
        },
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Aborted));
}

#[test]
fn done_loss_recovers_via_probe() {
    let src = mkfile(8_000, 0x5555);
    let sim = Sim {
        drop_first_done: true,
        ..no_loss()
    };
    let o = run_push(&src, sim);
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn pull_clean_and_resume() {
    // Pull with device sending, host receiving, OPEN out of band
    let src = mkfile(25_000, 0x5656);
    let crc = crc32(&src);

    let sender = Sender::accepted(9, src.len() as u32, crc, 0, CFG.credit, 0, CFG);
    let r = Receiver::new(9, src.len() as u32, crc, 0, 0, CFG);
    let sim = Sim {
        fwd: Loss {
            drop: 10,
            dup: 5,
            reorder: 5,
        },
        rev: Loss {
            drop: 10,
            ..Loss::default()
        },
        ..no_loss()
    };
    let o = pump(
        sender,
        &src,
        Vec::new(),
        Some(r),
        sim,
        |_, _| unreachable!(),
    );
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);

    // Resume a partial pull mid-file
    let resume_at = 7_777u32;
    let out = src[..resume_at as usize].to_vec();
    let sender = Sender::accepted(10, src.len() as u32, crc, resume_at, CFG.credit, 0, CFG);
    let r = Receiver::resume(
        10,
        src.len() as u32,
        crc,
        resume_at,
        crc32(&src[..resume_at as usize]),
        0,
        CFG,
    );
    let o = pump(sender, &src, out, Some(r), no_loss(), |_, _| unreachable!());
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
    assert_eq!(o.out, src);
}

#[test]
fn pull_zero_len_via_accepted() {
    let src = mkfile(0, 1);
    let sender = Sender::accepted(9, 0, 0, 0, CFG.credit, 0, CFG);
    assert_eq!(sender.report_count(), 0);
    let r = Receiver::new(9, 0, 0, 0, 0, CFG);
    assert_eq!(r.status(), Some(XferStatus::Ok));
    let o = pump(
        sender,
        &src,
        Vec::new(),
        Some(r),
        no_loss(),
        |_, _| unreachable!(),
    );
    assert_eq!(o.sender, Some(XferStatus::Ok));
    assert_eq!(o.receiver, Some(XferStatus::Ok));
}

#[test]
fn wrap_safe_clock() {
    // Sender starts near u32 wrap to check timer arithmetic
    let src = mkfile(2_000, 0x77);
    let near_wrap = u32::MAX - 100;
    let mut s = Sender::open(open_req(1, &src), near_wrap, CFG).unwrap();
    match s.poll(near_wrap) {
        SenderAction::Send(_) => {}
        other => panic!("open near wrap: {other:?}"),
    }
    // Idle before RTO across wrap
    assert_eq!(s.poll(near_wrap.wrapping_add(10)), SenderAction::Idle);
    // Retransmit after RTO across wrap
    match s.poll(near_wrap.wrapping_add(60)) {
        SenderAction::Send(_) => {}
        other => panic!("open retransmit after RTO: {other:?}"),
    }
    assert_eq!(
        s.poll(near_wrap.wrapping_add(CFG.stall_ms + 1)),
        SenderAction::Send(s.abort_report())
    );
    assert_eq!(
        s.poll(near_wrap.wrapping_add(CFG.stall_ms + 2)),
        SenderAction::Done(XferStatus::Aborted)
    );
}

// PACING

/// Timed queue with fixed `LAT_MS` latency and seeded drop loss
struct LatChan {
    q: VecDeque<(u32, Rep)>,
    rng: u64,
    drop: u32,
}

const LAT_MS: u32 = 2;

impl LatChan {
    fn new(seed: u64, drop: u32) -> LatChan {
        LatChan {
            q: VecDeque::new(),
            rng: seed | 1,
            drop,
        }
    }

    fn put(&mut self, now: u32, rep: Rep) {
        let mut r = self.rng;
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        self.rng = r;
        if (r % 100) as u32 >= self.drop {
            self.q.push_back((now + LAT_MS, rep));
        }
    }

    fn deliver(&mut self, now: u32) -> Vec<Rep> {
        let mut v = Vec::new();
        while self.q.front().is_some_and(|(t, _)| *t <= now) {
            v.push(self.q.pop_front().unwrap().1);
        }
        v
    }
}

/// One sender action per 1 ms tick (blocking 1024-byte interrupt write)
/// `LAT_MS` latency each way
///
/// Returns (data reports sent, elapsed ms, terminal status, src, out)
fn pacing_run(
    len: usize,
    cfg: XferConfig,
    fwd_drop: u32,
    rev_drop: u32,
    seed: u64,
) -> (u32, u32, XferStatus, Vec<u8>, Vec<u8>) {
    let src = mkfile(len, 0xBEEF);
    let mut s = Sender::open(open_req(7, &src), 0, cfg).unwrap();
    let mut r: Option<Receiver> = None;
    let mut out = vec![0u8; len];
    let mut to_dev = LatChan::new(seed, fwd_drop);
    let mut to_host = LatChan::new(seed.rotate_left(23), rev_drop);
    let mut data_tx = 0u32;

    for now in 0..300_000u32 {
        // Device side
        for rep in to_dev.deliver(now) {
            if rep[0] == XFER_OPEN && r.is_none() {
                let o = XferOpen::parse(&rep).unwrap();
                r = Some(Receiver::new(o.sid, o.total_len, o.crc32, 0, now, cfg));
                let reply = XferOpen {
                    status: XferStatus::Ok,
                    credit: cfg.credit,
                    offset: 0,
                    ..o
                };
                to_host.put(now, reply.encode());
                continue;
            }
            if let Some(rx) = r.as_mut() {
                match rx.on_report(&rep, now) {
                    ReceiverEvent::Data { offset, bytes } => {
                        out[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    }
                    ReceiverEvent::Reply(rep) => to_host.put(now, rep),
                    ReceiverEvent::Done {
                        reply: Some(rep), ..
                    } => to_host.put(now, rep),
                    _ => {}
                }
            }
        }
        if let Some(rx) = r.as_mut()
            && let Some(rep) = rx.poll(now)
        {
            to_host.put(now, rep);
        }
        // Host side
        for rep in to_host.deliver(now) {
            s.on_report(&rep, now);
        }
        match s.poll(now) {
            SenderAction::Send(rep) => to_dev.put(now, rep),
            SenderAction::SendData { seq, offset, len } => {
                data_tx += 1;
                let rep = s.encode_data(seq, &src[offset as usize..offset as usize + len as usize]);
                to_dev.put(now, rep);
            }
            SenderAction::Done(st) => return (data_tx, now, st, src, out),
            SenderAction::Idle => {}
        }
    }
    (data_tx, 300_000, XferStatus::Aborted, src, out)
}

#[test]
fn pacing_clean() {
    let len = 4 << 20; // 4 MiB
    let need = (len as u32).div_ceil(XFER_DATA_MAX as u32);
    let (tx, ms, st, src, out) = pacing_run(len, CFG, 0, 0, 0xAAAA);
    assert_eq!(st, XferStatus::Ok);
    assert_eq!(out, src);
    // Zero drop, duplicates near zero, elapsed near report count
    assert!(tx <= need + need / 100, "dup reports: {tx} vs need {need}");
    assert!(ms <= need + 100, "elapsed {ms} ms vs need {need}");
}

#[test]
fn pacing_lossy_no_panic_low_dup() {
    let len = 512 << 10; // 512 KiB
    let need = (len as u32).div_ceil(XFER_DATA_MAX as u32);
    let (tx, _ms, st, src, out) = pacing_run(len, CFG, 3, 2, 0xBBBB);
    assert_eq!(st, XferStatus::Ok);
    assert_eq!(out, src);
    // Lost DATA stalls cumulative ACK, forcing sender rewind and resend
    // Receiver keeps no reorder buffer and discards out-of-order DATA
    // Duplicates track drop_events * credit at any retransmit speed
    // Bound (3% of need + 8) * credit covers drop clusters and ACK delay
    let extra = tx - need;
    let events_bound = (need * 3 / 100 + 8) * CFG.credit as u32;
    assert!(
        extra <= events_bound,
        "dup reports {extra} vs bound {events_bound} ({:.1}% of need)",
        100.0 * extra as f64 / need as f64
    );
}

// ENGINE EDGE CASES

/// Push sender into Transfer phase, credit 16
fn opened_sender(src: &[u8]) -> Sender {
    let mut s = Sender::open(open_req(1, src), 0, CFG).unwrap();
    assert!(matches!(s.poll(0), SenderAction::Send(_)));
    let reply = XferOpen {
        credit: 16,
        ..open_req(1, src)
    }
    .encode();
    assert_eq!(
        s.on_report(&reply, 0),
        SenderEvent::Opened {
            offset: 0,
            credit: 16
        }
    );
    s
}

fn ack(sid: u8, status: XferStatus, next: u32, credit: u16) -> Rep {
    XferAck {
        sid,
        status,
        next,
        credit,
    }
    .encode()
}

#[test]
fn late_ack_after_rto_rewind() {
    let src = mkfile(XFER_DATA_MAX * 40, 1);
    let mut s = Sender::accepted(1, src.len() as u32, crc32(&src), 0, 16, 0, CFG);
    for _ in 0..16 {
        assert!(matches!(s.poll(0), SenderAction::SendData { .. }));
    }
    assert_eq!(s.poll(0), SenderAction::Idle);
    assert!(matches!(
        s.poll(CFG.rto_ms),
        SenderAction::SendData { seq: 0, .. }
    ));
    let late = ack(1, XferStatus::Ok, 16, 16);
    assert_eq!(
        s.on_report(&late, CFG.rto_ms + 1),
        SenderEvent::Acked { next: 16 }
    );
    assert!(matches!(
        s.poll(CFG.rto_ms + 1),
        SenderAction::SendData { seq: 16, .. }
    ));
}

#[test]
fn open_reply_handling() {
    let src = mkfile(100, 1);
    let reply = |f: fn(&mut XferOpen)| {
        let mut r = XferOpen {
            credit: 16,
            ..open_req(1, &src)
        };
        f(&mut r);
        r.encode()
    };
    // Replies require matching sid and nonzero credit
    let mut s = Sender::open(open_req(1, &src), 0, CFG).unwrap();
    assert_eq!(s.on_report(&reply(|r| r.sid = 2), 0), SenderEvent::Ignored);
    assert_eq!(
        s.on_report(&reply(|r| r.credit = 0), 0),
        SenderEvent::Ignored
    );
    assert_eq!(s.result(), None);
    assert!(matches!(
        s.on_report(&reply(|_| {}), 0),
        SenderEvent::Opened { .. }
    ));
    // Error status and offset past end are terminal
    let mut s = Sender::open(open_req(1, &src), 0, CFG).unwrap();
    assert_eq!(
        s.on_report(&reply(|r| r.status = XferStatus::Busy), 0),
        SenderEvent::Done(XferStatus::Busy)
    );
    let mut s = Sender::open(open_req(1, &src), 0, CFG).unwrap();
    assert_eq!(
        s.on_report(&reply(|r| r.offset = 101), 0),
        SenderEvent::Done(XferStatus::BadRequest)
    );
    assert_eq!(
        Receiver::new(1, 100, 0, 101, 0, CFG).status(),
        Some(XferStatus::BadRequest)
    );
}

#[test]
fn sender_ack_and_done_handling() {
    let src = mkfile(XFER_DATA_MAX * 4, 1);
    let mut s = opened_sender(&src);
    assert!(matches!(s.poll(0), SenderAction::SendData { seq: 0, .. }));
    // Other sessions' traffic and ACK past last report ignored
    assert_eq!(
        s.on_report(&ack(2, XferStatus::Ok, 1, 16), 0),
        SenderEvent::Ignored
    );
    let done = XferDone {
        sid: 2,
        status: XferStatus::Ok,
    }
    .encode();
    assert_eq!(s.on_report(&done, 0), SenderEvent::Ignored);
    assert_eq!(
        s.on_report(&ack(1, XferStatus::Ok, 5, 16), 0),
        SenderEvent::Ignored
    );
    assert_eq!((s.acked(), s.result()), (0, None));
    // Error ACK is terminal
    assert_eq!(
        s.on_report(&ack(1, XferStatus::NoSpace, 0, 16), 0),
        SenderEvent::Done(XferStatus::NoSpace)
    );
}

#[test]
fn ack_credit_resizes_window() {
    let src = mkfile(XFER_DATA_MAX * 40, 1);
    let mut s = opened_sender(&src);
    for _ in 0..16 {
        assert!(matches!(s.poll(0), SenderAction::SendData { .. }));
    }
    assert_eq!(s.poll(0), SenderAction::Idle);
    assert_eq!(
        s.on_report(&ack(1, XferStatus::Ok, 16, 4), 1),
        SenderEvent::Acked { next: 16 }
    );
    let mut sent = 0;
    while matches!(s.poll(1), SenderAction::SendData { .. }) {
        sent += 1;
    }
    assert_eq!(sent, 4);
}

#[test]
fn receiver_ignores_other_sessions_done() {
    let mut r = receiver(2000, 0);
    let done = XferDone {
        sid: 2,
        status: XferStatus::Aborted,
    }
    .encode();
    assert_eq!(r.on_report(&done, 0), ReceiverEvent::Ignored);
    assert_eq!(r.status(), None);
}

/// Fast retransmit rewinds on gap ACK before RTO
#[test]
fn pacing_lossy_recovers_without_waiting_for_rto() {
    let len = 512 << 10;
    let need = (len as u32).div_ceil(XFER_DATA_MAX as u32);
    let (_tx, ms, st, src, out) = pacing_run(len, CFG, 3, 2, 0xBBBB);
    assert_eq!(st, XferStatus::Ok);
    assert_eq!(out, src);
    assert!(ms <= need * 3 / 2 + 100, "elapsed {ms} ms vs need {need}");
}

#[test]
fn peer_done_cannot_report_success() {
    let mut r = receiver(2000, 0x1234);
    let done = XferDone {
        sid: 1,
        status: XferStatus::Ok,
    }
    .encode();
    assert_eq!(
        r.on_report(&done, 0),
        ReceiverEvent::Done {
            status: XferStatus::Aborted,
            reply: None
        }
    );
    assert_eq!(r.status(), Some(XferStatus::Aborted));
}

#[test]
fn push_open_reply_offset_past_own_length_is_rejected() {
    let src = mkfile(100, 1);
    let mut s = Sender::open(open_req(1, &src), 0, CFG).unwrap();
    let reply = XferOpen {
        credit: 16,
        offset: 200,
        total_len: 300,
        ..open_req(1, &src)
    }
    .encode();
    assert_eq!(
        s.on_report(&reply, 0),
        SenderEvent::Done(XferStatus::BadRequest)
    );
}

#[test]
fn sender_open_rejects_pull() {
    let req = XferOpen {
        dir: XferDir::Pull,
        ..open_req(1, &[])
    };
    assert!(Sender::open(req, 0, CFG).is_none());
}
