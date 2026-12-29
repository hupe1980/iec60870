//! The TCP streams of a classic pcap file, for the tests that read captures.

use std::collections::BTreeMap;

/// The octets of each direction of each connection, reassembled: retransmitted octets are
/// dropped, and so is everything after a gap.
pub fn tcp_streams(pcap: &[u8]) -> Vec<Vec<u8>> {
    let mut streams: BTreeMap<(u32, u16, u32, u16), (u32, Vec<u8>)> = BTreeMap::new();
    for (key, seq, payload) in tcp_payloads(pcap) {
        let (next, buf) = streams.entry(key).or_insert((seq, Vec::new()));
        let skip = next.wrapping_sub(seq) as usize;
        if seq.wrapping_sub(*next) as i32 > 0 || skip >= payload.len() {
            continue; // a gap (not in this capture) or a pure retransmission
        }
        buf.extend_from_slice(&payload[skip..]);
        *next = seq.wrapping_add(payload.len() as u32);
    }
    streams.into_values().map(|(_, octets)| octets).collect()
}

/// The TCP payloads of a classic pcap of Ethernet frames, in capture order, with their
/// direction and sequence number.
fn tcp_payloads(pcap: &[u8]) -> Vec<((u32, u16, u32, u16), u32, Vec<u8>)> {
    let magic = u32::from_le_bytes(pcap[0..4].try_into().unwrap());
    let le = match magic {
        0xA1B2_C3D4 | 0xA1B2_3C4D => true,
        0xD4C3_B2A1 | 0x4D3C_B2A1 => false,
        other => panic!("not a classic pcap: magic {other:#x}"),
    };
    let u32_at = |b: &[u8], at: usize| {
        let a: [u8; 4] = b[at..at + 4].try_into().unwrap();
        if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    };
    assert_eq!(u32_at(pcap, 20), 1, "link type must be Ethernet");
    let mut out = Vec::new();
    let mut at = 24;
    while at + 16 <= pcap.len() {
        let caplen = u32_at(pcap, at + 8) as usize;
        let frame = &pcap[at + 16..at + 16 + caplen];
        at += 16 + caplen;
        let mut eth = 12;
        let mut ethertype = u16::from_be_bytes([frame[eth], frame[eth + 1]]);
        if ethertype == 0x8100 {
            eth += 4;
            ethertype = u16::from_be_bytes([frame[eth], frame[eth + 1]]);
        }
        if ethertype != 0x0800 {
            continue;
        }
        let ip = &frame[eth + 2..];
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ip[9] != 6 {
            continue;
        }
        let src = u32::from_be_bytes(ip[12..16].try_into().unwrap());
        let dst = u32::from_be_bytes(ip[16..20].try_into().unwrap());
        let tcp = &ip[ihl..total];
        let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let offset = usize::from(tcp[12] >> 4) * 4;
        let payload = tcp[offset..].to_vec();
        if !payload.is_empty() {
            out.push(((src, sport, dst, dport), seq, payload));
        }
    }
    out
}
