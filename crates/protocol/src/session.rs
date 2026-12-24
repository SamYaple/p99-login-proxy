use crate::combined::CombinedPacket;
use crate::fragment::FragmentAssembler;
use crate::login::AppOp;
use crate::server_list::{build_server_list_response, parse_server_list, P99_SERVER_PREFIXES};
use crate::soe::{build_ack, get_sequence, set_sequence, TransportOp};

/// Whether sequence `a` comes after `b`. Sequences are 16-bit and wrap at
/// 65,536; a difference of up to half the range counts forward, as the
/// Titanium client compares them (from the program: titanium-login-l1-part1,
/// T-d).
fn seq_is_after(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) <= 0x7fff
}

/// What a numbered packet from the login server is to the proxy.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerPacket {
    /// The next one.
    Next,
    /// One the proxy has taken before, and the ACK the server still waits for.
    /// The client can't give it: it never sees the repeat.
    Repeated([u8; 4]),
    /// One behind a missing one. The server sends both again.
    Early,
}

#[derive(Debug, Default)]
pub struct ProxySessionState {
    pub seq_to_client: u16,
    pub seq_from_server: u16,
    pub cs_offset: u16,
    fragment_assembler: FragmentAssembler,
    pending_app_opcode: Option<u16>,
}

impl ProxySessionState {
    pub fn reset(&mut self) {
        self.seq_to_client = 0;
        self.seq_from_server = 0;
        self.cs_offset = 0;
        self.fragment_assembler.reset();
        self.pending_app_opcode = None;
    }

    pub fn adjust_combined(&self, buf: &mut [u8]) {
        if let Ok(combined) = CombinedPacket::parse(buf, 0, None) {
            for sub in &combined.subs {
                match sub.transport_op {
                    x if x == TransportOp::Ack as u16 => self.rewrite_ack(buf, sub.offset),
                    x if x == TransportOp::Packet as u16 && self.cs_offset != 0 => {
                        self.shift_packet_seq(buf, sub.offset, self.cs_offset);
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn adjust_ack(&self, buf: &mut [u8], offset: usize) {
        self.rewrite_ack(buf, offset);
    }

    pub fn adjust_client_packet(&self, buf: &mut [u8], offset: usize) {
        if self.cs_offset != 0 {
            self.shift_packet_seq(buf, offset, self.cs_offset);
        }
    }

    pub fn adjust_server_ack(&self, buf: &mut [u8], offset: usize) {
        if self.cs_offset == 0 {
            return;
        }
        let cur = get_sequence(buf, offset);
        let new_seq = cur.wrapping_sub(self.cs_offset);
        set_sequence(buf, offset, new_seq);
    }

    fn rewrite_ack(&self, buf: &mut [u8], offset: usize) {
        let new_seq = self.seq_from_server.wrapping_sub(1);
        set_sequence(buf, offset, new_seq);
    }

    fn shift_packet_seq(&self, buf: &mut [u8], offset: usize, delta: u16) {
        let cur = get_sequence(buf, offset);
        set_sequence(buf, offset, cur.wrapping_add(delta));
    }

    /// Takes the login server's packets once and in order. The server sends a
    /// packet again until it is acknowledged, and EQEmu's sends all that wait
    /// for that again after every ACK, so most arrive more than once.
    pub fn receive(&mut self, server_seq: u16) -> ServerPacket {
        if server_seq == self.seq_from_server {
            self.seq_from_server = server_seq.wrapping_add(1);
            ServerPacket::Next
        } else if seq_is_after(server_seq, self.seq_from_server) {
            ServerPacket::Early
        } else {
            ServerPacket::Repeated(build_ack(self.seq_from_server.wrapping_sub(1)))
        }
    }

    pub fn note_injected_client_packet(&mut self) {
        self.cs_offset = self.cs_offset.wrapping_add(1);
    }

    /// Gives a packet from the server its number for the client.
    pub fn number_for_client(&mut self, packet: &mut [u8]) {
        set_sequence(packet, 0, self.seq_to_client);
        self.seq_to_client = self.seq_to_client.wrapping_add(1);
    }

    /// Adds the server's next fragment. Returns the filtered server list for
    /// the client with the last one.
    pub fn recv_fragment(&mut self, raw: &[u8]) -> Option<Vec<u8>> {
        if !self.fragment_assembler.is_active() && raw.len() >= 10 {
            self.pending_app_opcode = Some(u16::from_le_bytes([raw[8], raw[9]]));
        }

        if let Some(assembled) = self.fragment_assembler.add(get_sequence(raw, 0), raw) {
            let app_opcode = self.pending_app_opcode.take();
            self.fragment_assembler.reset();
            if app_opcode != Some(AppOp::ServerListResponse as u16) {
                return None;
            }
            return Some(self.filter_and_build_server_list(&assembled));
        }
        None
    }

    fn filter_and_build_server_list(&mut self, app_payload: &[u8]) -> Vec<u8> {
        let (servers, header) = parse_server_list(app_payload).unwrap_or((Vec::new(), [0u8; 16]));
        let filtered: Vec<_> = servers
            .into_iter()
            .filter(|s| {
                let lower = s.name.to_lowercase();
                P99_SERVER_PREFIXES.iter().any(|p| lower.starts_with(p))
            })
            .collect();
        let rebuilt = build_server_list_response(&filtered, &header);
        let mut out = Vec::new();
        out.extend_from_slice(&(TransportOp::Packet as u16).to_be_bytes());
        out.extend_from_slice(&self.seq_to_client.to_be_bytes());
        out.extend_from_slice(&rebuilt);
        self.seq_to_client = self.seq_to_client.wrapping_add(1);
        out
    }
}
