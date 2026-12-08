//! Allocation-free admission gate for guest Ethernet frames.
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use pw_errs::{Error, Result};

use crate::flow::{FlowKey, Transport};

pub const MTU: usize = 1500;
pub const FRAME_CAPACITY: usize = 1514;

#[derive(Clone, Debug)]
pub struct LinkConfig {
    pub guest_mac: [u8; 6],
    pub gateway_mac: [u8; 6],
    pub guest_v4: Ipv4Addr,
    pub gateway_v4: Ipv4Addr,
    pub guest_v6: Ipv6Addr,
    pub gateway_v6: Ipv6Addr,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            guest_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            gateway_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            guest_v4: Ipv4Addr::new(192, 168, 254, 2),
            gateway_v4: Ipv4Addr::new(192, 168, 254, 1),
            guest_v6: Ipv6Addr::new(0xfd00, 0x5747, 0x4553, 0x5400, 0, 0, 0, 2),
            gateway_v6: Ipv6Addr::new(0xfd00, 0x5747, 0x4553, 0x5400, 0, 0, 0, 1),
        }
    }
}

impl LinkConfig {
    pub fn validate(&self) -> Result<()> {
        const KERNEL_PORT_MACS: [[u8; 6]; 3] = [
            [0x06, 0xff, 0xff, 0xff, 0xff, 0x10],
            [0x06, 0xff, 0xff, 0xff, 0xff, 0x11],
            [0x06, 0xff, 0xff, 0xff, 0xff, 0x12],
        ];
        if !valid_mac(self.guest_mac) || !valid_mac(self.gateway_mac)
            || self.guest_mac == self.gateway_mac
            || KERNEL_PORT_MACS.contains(&self.guest_mac)
            || KERNEL_PORT_MACS.contains(&self.gateway_mac) {
            return Err(Error::BadParameter("invalid link MACs".to_owned()));
        }
        let guest4 = self.guest_v4.octets();
        let gateway4 = self.gateway_v4.octets();
        if !self.guest_v4.is_private() || !self.gateway_v4.is_private()
            || self.guest_v4 == self.gateway_v4
            || guest4[0..3] != gateway4[0..3]
            || guest4[3] == 0 || guest4[3] == 255
            || gateway4[3] == 0 || gateway4[3] == 255 {
            return Err(Error::BadParameter("invalid private IPv4 link addresses".to_owned()));
        }
        if self.guest_v6.is_unspecified() || self.gateway_v6.is_unspecified()
            || self.guest_v6.is_multicast() || self.gateway_v6.is_multicast()
            || self.guest_v6 == self.gateway_v6
            || !is_ula(self.guest_v6) || !is_ula(self.gateway_v6)
            || self.guest_v6.segments()[..4] != self.gateway_v6.segments()[..4] {
            return Err(Error::BadParameter("invalid private IPv6 link addresses".to_owned()));
        }
        Ok(())
    }

    pub fn guest_link_local(&self) -> Ipv6Addr { link_local(self.guest_mac) }
    pub fn gateway_link_local(&self) -> Ipv6Addr { link_local(self.gateway_mac) }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PacketKind {
    Tcp { key: FlowKey, initial_syn: Option<u32> },
    Udp { key: FlowKey },
    Gateway,
}

pub fn classify_frame(frame: &[u8], link: &LinkConfig) -> Option<PacketKind> {
    if frame.len() < 14 || frame.len() > FRAME_CAPACITY || frame.len() > 14 + MTU { return None; }
    if frame[6..12] != link.guest_mac { return None; }
    let eth_dst = &frame[0..6];
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    match et {
        0x0806 => classify_arp(frame, link, eth_dst),
        0x0800 => classify_v4(frame, link, eth_dst),
        0x86dd => classify_v6(frame, link, eth_dst),
        _ => None,
    }
}

fn classify_arp(frame: &[u8], link: &LinkConfig, destination: &[u8]) -> Option<PacketKind> {
    if !(42..=60).contains(&frame.len())
        || frame[14..20] != [0, 1, 8, 0, 6, 4]
        || frame[22..28] != link.guest_mac
        || frame[28..32] != link.guest_v4.octets()
        || frame[38..42] != link.gateway_v4.octets() {
        return None;
    }
    match u16::from_be_bytes([frame[20], frame[21]]) {
        1 if destination == [255; 6] || destination == link.gateway_mac => Some(PacketKind::Gateway),
        2 if destination == link.gateway_mac && frame[32..38] == link.gateway_mac => Some(PacketKind::Gateway),
        _ => None,
    }
}

fn classify_v4(f: &[u8], l: &LinkConfig, d: &[u8]) -> Option<PacketKind> {
    if d != l.gateway_mac || f.len() < 34 { return None; }
    let ihl = (f[14] & 0x0f) as usize;
    if (f[14] >> 4) != 4 || ihl != 5 { return None; }
    let h = ihl * 4; if f.len() < 14 + h { return None; }
    let total = u16::from_be_bytes([f[16], f[17]]) as usize;
    if total < h || total > MTU || f.len() != 14 + total || checksum(&f[14..14+h]) != 0 { return None; }
    if (u16::from_be_bytes([f[20], f[21]]) & 0xbfff) != 0 { return None; }
    let src = Ipv4Addr::new(f[26], f[27], f[28], f[29]);
    let dst = Ipv4Addr::new(f[30], f[31], f[32], f[33]);
    if src != l.guest_v4 || dst.is_unspecified() || dst.is_multicast() || dst == Ipv4Addr::BROADCAST { return None; }
    let p = &f[14+h..];
    match f[23] {
        6 => if checksum_ipv4(src, dst, p, 6) == 0 { classify_tcp(p, src, dst) } else { None },
        17 => if (p.len() >= 8 && p[6] == 0 && p[7] == 0) || checksum_ipv4(src, dst, p, 17) == 0 { classify_udp(p, src, dst, false) } else { None },
        _ => None,
    }
}

fn classify_v6(f: &[u8], l: &LinkConfig, d: &[u8]) -> Option<PacketKind> {
    if f.len() < 14 + 40 || f[14] >> 4 != 6 { return None; }
    let is_ndp = f[20] == 58;
    if !is_ndp && d != l.gateway_mac { return None; }
    let plen = u16::from_be_bytes([f[18], f[19]]) as usize;
    if plen > MTU - 40 || f.len() != 14 + 40 + plen { return None; }
    let src = Ipv6Addr::from([f[22],f[23],f[24],f[25],f[26],f[27],f[28],f[29],f[30],f[31],f[32],f[33],f[34],f[35],f[36],f[37]]);
    let dst = Ipv6Addr::from([f[38],f[39],f[40],f[41],f[42],f[43],f[44],f[45],f[46],f[47],f[48],f[49],f[50],f[51],f[52],f[53]]);
    if src.is_unspecified() || (if is_ndp { src != l.guest_link_local() && src != l.guest_v6 } else { src != l.guest_v6 }) || dst.is_unspecified() || (!is_ndp && dst.is_multicast()) { return None; }
    if is_ndp { return classify_ndp(f, l, src, dst, plen); }
    let p = &f[54..];
    match f[20] {
        6 => if checksum_ipv6(&f[22..38], &f[38..54], p, 6) == 0 { classify_tcp(p, src, dst) } else { None },
        17 => if checksum_ipv6(&f[22..38], &f[38..54], p, 17) == 0 { classify_udp(p, src, dst, true) } else { None },
        _ => None,
    }
}

fn classify_tcp<A: Into<std::net::IpAddr> + Copy>(p: &[u8], src: A, dst: A) -> Option<PacketKind> {
    if p.len() < 20 { return None; }
    let sport = u16::from_be_bytes([p[0],p[1]]); let dport = u16::from_be_bytes([p[2],p[3]]);
    let off = (p[12] >> 4) as usize * 4;
    if sport == 0 || dport == 0 || off < 20 || off > p.len() { return None; }
    let flags = p[13];
    if (flags & 0x03) == 0x03 || (flags & 0x06) == 0x06 || (flags & 0x05) == 0x05 { return None; }
    if (flags & 0x02) != 0 && (flags & 0x10) == 0 && (flags & 0x01) != 0 { return None; }
    let mut i = 20;
    while i < off {
        let kind = p[i];
        if kind == 0 {
            if i + 1 < off && p[i + 1..off].iter().any(|&b| b != 0) { return None; }
            break;
        }
        if kind == 1 { i += 1; continue; }
        if i + 1 >= off { return None; }
        let n = p[i + 1] as usize;
        if n < 2 || i + n > off { return None; }
        let valid = match kind {
            2 => n == 4,
            3 => n == 3,
            4 => n == 2,
            5 => n >= 10 && (n - 2).is_multiple_of(8),
            8 => n == 10,
            _ => true,
        };
        if !valid { return None; }
        i += n;
    }
    let payload = p.len() - off;
    let key = FlowKey { transport: Transport::Tcp, guest: SocketAddr::new(src.into(), sport), destination: SocketAddr::new(dst.into(), dport) };
    let initial_syn = if flags & 0x02 != 0 && flags & 0x10 == 0 && flags & 0x01 == 0 && payload == 0 { Some(u32::from_be_bytes([p[4],p[5],p[6],p[7]])) } else { None };
    Some(PacketKind::Tcp { key, initial_syn })
}

fn classify_udp(p: &[u8], src: impl Into<std::net::IpAddr> + Copy, dst: impl Into<std::net::IpAddr> + Copy, v6: bool) -> Option<PacketKind> {
    if p.len() < 8 { return None; } let sl = u16::from_be_bytes([p[0],p[1]]); let dl = u16::from_be_bytes([p[2],p[3]]); let n = u16::from_be_bytes([p[4],p[5]]) as usize;
    if sl == 0 || dl == 0 || n != p.len() || (!v6 && n < 8) || (v6 && u16::from_be_bytes([p[6],p[7]]) == 0) { return None; }
    let key = FlowKey { transport: Transport::Udp, guest: SocketAddr::new(src.into(), sl), destination: SocketAddr::new(dst.into(), dl) }; Some(PacketKind::Udp { key })
}

fn classify_ndp(f: &[u8], l: &LinkConfig, src: Ipv6Addr, dst: Ipv6Addr, plen: usize) -> Option<PacketKind> {
    if f[21] != 255 || plen < 24 || checksum_ipv6(&f[22..38], &f[38..54], &f[54..], 58) != 0 { return None; }
    let p = &f[54..]; if p[1] != 0 || (p[0] != 135 && p[0] != 136) || p.len() < 24 { return None; }
    let target = Ipv6Addr::from([p[8],p[9],p[10],p[11],p[12],p[13],p[14],p[15],p[16],p[17],p[18],p[19],p[20],p[21],p[22],p[23]]);
    let flags = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    let option = if p[0] == 135 {
        if flags != 0 || (target != l.gateway_v6 && target != l.gateway_link_local()) { return None; }
        if dst == solicited_node(target) {
            let octets = target.octets();
            if f[..6] != [0x33, 0x33, 0xff, octets[13], octets[14], octets[15]] { return None; }
        } else if dst != target || f[..6] != l.gateway_mac { return None; }
        1
    } else {
        if flags & 0x40000000 == 0 || flags & 0x9fffffff != 0
            || (target != l.guest_v6 && target != l.guest_link_local())
            || src != target || (dst != l.gateway_v6 && dst != l.gateway_link_local())
            || f[..6] != l.gateway_mac { return None; }
        2
    };
    if p.len() != 32 || p[24] != option || p[25] != 1 || p[26..32] != l.guest_mac { return None; }
    Some(PacketKind::Gateway)
}
fn checksum_ipv4(src: Ipv4Addr, dst: Ipv4Addr, p: &[u8], next: u8) -> u16 {
    let mut s = 0u32;
    for x in [src.octets(), dst.octets()] {
        s += u16::from_be_bytes([x[0], x[1]]) as u32;
        s += u16::from_be_bytes([x[2], x[3]]) as u32;
    }
    s += next as u32 + p.len() as u32 + checksum_sum(p);
    while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); }
    !(s as u16)
}
fn solicited_node(a: Ipv6Addr) -> Ipv6Addr {
    let s = a.segments();
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | (s[6] & 0xff), s[7])
}
fn valid_mac(m: [u8;6]) -> bool { m[0] & 1 == 0 && m[0] & 2 != 0 && m != [0;6] }
fn is_ula(a: Ipv6Addr) -> bool { (a.segments()[0] & 0xfe00) == 0xfc00 }
fn link_local(m: [u8;6]) -> Ipv6Addr { Ipv6Addr::new(0xfe80,0,0,0, ((m[0]^2) as u16)<<8|m[1] as u16, (m[2] as u16)<<8|0xff, 0xfe00|m[3] as u16, (m[4] as u16)<<8|m[5] as u16) }
fn checksum(b: &[u8]) -> u16 { let mut s=0u32; let mut i=0; while i+1<b.len(){s+=u16::from_be_bytes([b[i],b[i+1]]) as u32;i+=2;} if i<b.len(){s+=(b[i] as u32)<<8;} while s>>16!=0{s=(s&0xffff)+(s>>16);} !(s as u16) }
fn checksum_ipv6(src:&[u8],dst:&[u8],p:&[u8],next:u8)->u16 { let mut s=0u32; for x in [src,dst].into_iter(){let mut i=0;while i+1<x.len(){s+=u16::from_be_bytes([x[i],x[i+1]]) as u32;i+=2;}} let n=p.len() as u32;s+=(n>>16)+(n&0xffff)+next as u32;s+=checksum_sum(p);while s>>16!=0{s=(s&0xffff)+(s>>16);}!(s as u16) }
fn checksum_sum(b:&[u8])->u32 { let mut s=0;let mut i=0;while i+1<b.len(){s+=u16::from_be_bytes([b[i],b[i+1]]) as u32;i+=2;}if i<b.len(){s+=(b[i] as u32)<<8;}s }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn link_validation_rejects_reserved_ports_and_host_addresses() {
        let mut link = LinkConfig::default();
        for mac in [[0x06, 0xff, 0xff, 0xff, 0xff, 0x10],
                    [0x06, 0xff, 0xff, 0xff, 0xff, 0x11],
                    [0x06, 0xff, 0xff, 0xff, 0xff, 0x12]] {
            link.guest_mac = mac;
            assert!(link.validate().is_err());
            link = LinkConfig::default();
            link.gateway_mac = mac;
            assert!(link.validate().is_err());
            link = LinkConfig::default();
        }
        link.guest_v4 = Ipv4Addr::new(192, 168, 254, 0);
        assert!(link.validate().is_err());
        link.guest_v4 = Ipv4Addr::new(192, 168, 254, 255);
        assert!(link.validate().is_err());
    }

    fn ethernet(link: &LinkConfig, protocol: u16, size: usize) -> Vec<u8> {
        let mut frame = vec![0; size];
        frame[..6].copy_from_slice(&link.gateway_mac);
        frame[6..12].copy_from_slice(&link.guest_mac);
        frame[12..14].copy_from_slice(&protocol.to_be_bytes());
        frame
    }

    fn udp4(link: &LinkConfig, flags: u16) -> Vec<u8> {
        let mut frame = ethernet(link, 0x0800, 42);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&28u16.to_be_bytes());
        frame[20..22].copy_from_slice(&flags.to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&link.guest_v4.octets());
        frame[30..34].copy_from_slice(&[198, 51, 100, 7]);
        frame[34..36].copy_from_slice(&49152u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443u16.to_be_bytes());
        frame[38..40].copy_from_slice(&8u16.to_be_bytes());
        let sum = checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&sum.to_be_bytes());
        frame
    }

    #[test]
    fn dont_fragment_is_allowed_but_every_fragment_form_is_denied() {
        let link = LinkConfig::default();
        let expected = Some(PacketKind::Udp { key: FlowKey { transport: Transport::Udp,
            guest: SocketAddr::new(link.guest_v4.into(), 49152),
            destination: SocketAddr::from(([198, 51, 100, 7], 443)) } });
        assert_eq!(classify_frame(&udp4(&link, 0x4000), &link), expected);
        for flags in [0x2000, 0x0001, 0x1fff, 0x6001, 0x8000] {
            assert_eq!(classify_frame(&udp4(&link, flags), &link), None, "flags {flags:x}");
        }
    }

    #[test]
    fn arp_is_bound_to_both_configured_endpoints() {
        let link = LinkConfig::default();
        let mut frame = ethernet(&link, 0x0806, 42);
        frame[..6].fill(255);
        frame[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        frame[22..28].copy_from_slice(&link.guest_mac);
        frame[28..32].copy_from_slice(&link.guest_v4.octets());
        frame[38..42].copy_from_slice(&link.gateway_v4.octets());
        assert_eq!(classify_frame(&frame, &link), Some(PacketKind::Gateway));
        // RFC 826 leaves the request's target hardware address unspecified.
        // smoltcp emits broadcast; Linux commonly emits zero.
        frame[32..38].fill(255);
        assert_eq!(classify_frame(&frame, &link), Some(PacketKind::Gateway));
        frame[..6].copy_from_slice(&link.gateway_mac);
        assert_eq!(classify_frame(&frame, &link), Some(PacketKind::Gateway));
        frame[41] ^= 1;
        assert_eq!(classify_frame(&frame, &link), None);
        frame[41] ^= 1;
        frame[20..22].copy_from_slice(&2u16.to_be_bytes());
        frame[..6].copy_from_slice(&link.gateway_mac);
        frame[32..38].copy_from_slice(&link.gateway_mac);
        assert_eq!(classify_frame(&frame, &link), Some(PacketKind::Gateway));
        frame[27] ^= 1;
        assert_eq!(classify_frame(&frame, &link), None);
    }

    fn ndp(link: &LinkConfig, advertisement: bool) -> Vec<u8> {
        let mut frame = ethernet(link, 0x86dd, 86);
        let (source, destination, target, kind, option) = if advertisement {
            (link.guest_v6, link.gateway_v6, link.guest_v6, 136, 2)
        } else {
            (link.guest_link_local(), solicited_node(link.gateway_v6), link.gateway_v6, 135, 1)
        };
        frame[14] = 0x60;
        frame[18..20].copy_from_slice(&32u16.to_be_bytes());
        frame[20] = 58; frame[21] = 255;
        frame[22..38].copy_from_slice(&source.octets());
        frame[38..54].copy_from_slice(&destination.octets());
        frame[54] = kind;
        if advertisement { frame[58] = 0x60; }
        else { frame[..6].copy_from_slice(&[0x33, 0x33, 0xff, target.octets()[13], target.octets()[14], target.octets()[15]]); }
        frame[62..78].copy_from_slice(&target.octets());
        frame[78] = option; frame[79] = 1;
        frame[80..86].copy_from_slice(&link.guest_mac);
        ndp_checksum(&mut frame);
        frame
    }

    fn ndp_checksum(frame: &mut [u8]) {
        frame[56..58].fill(0);
        let sum = checksum_ipv6(&frame[22..38], &frame[38..54], &frame[54..], 58);
        frame[56..58].copy_from_slice(&sum.to_be_bytes());
    }

    #[test]
    fn ndp_accepts_solicitation_and_advertisement_without_proxying_other_targets() {
        let link = LinkConfig::default();
        for advertisement in [false, true] {
            let mut frame = ndp(&link, advertisement);
            assert_eq!(classify_frame(&frame, &link), Some(PacketKind::Gateway));
            frame[77] ^= 16; ndp_checksum(&mut frame);
            assert_eq!(classify_frame(&frame, &link), None);
        }
        let mut frame = ndp(&link, true);
        frame[78] = 1; ndp_checksum(&mut frame);
        assert_eq!(classify_frame(&frame, &link), None);
        let mut frame = ndp(&link, false);
        frame[5] ^= 1;
        assert_eq!(classify_frame(&frame, &link), None);
    }

    #[test]
    fn link_local_addresses_use_standard_modified_eui64() {
        assert_eq!(link_local([2, 0x11, 0x22, 0x33, 0x44, 0x55]),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0x11, 0x22ff, 0xfe33, 0x4455));
    }
}
