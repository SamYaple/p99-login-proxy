//! Sequence numbers are 16-bit and wrap at 65,536, with a half window, as the
//! Titanium client compares them (from the program: titanium-login-l1-part1,
//! T-d). These tests cross 65,535 in both directions.

use protocol::session::ServerPacket;
use protocol::soe::get_sequence;
use protocol::{build_ack, wrap_app_packet, ProxySessionState};

#[test]
fn server_packets_and_client_acks_cross_the_wrap() {
    let mut state = ProxySessionState::default();
    state.seq_to_client = 65_535;
    state.seq_from_server = 65_535;

    for sequence in [65_535, 0] {
        assert_eq!(state.receive(sequence), ServerPacket::Next);
        let mut packet = wrap_app_packet(1, &[0x16, 0x00]);
        state.number_for_client(&mut packet);
        assert_eq!(get_sequence(&packet, 0), sequence);
    }
    assert_eq!(state.seq_to_client, 1);
    assert_eq!(state.seq_from_server, 1);

    let mut ack = build_ack(0);
    state.adjust_ack(&mut ack, 0);
    assert_eq!(get_sequence(&ack, 0), 0);
}

#[test]
fn client_packets_and_server_acks_cross_the_wrap() {
    let mut state = ProxySessionState::default();
    state.note_injected_client_packet();

    let mut packet = wrap_app_packet(65_535, &[0x04, 0x00]);
    state.adjust_client_packet(&mut packet, 0);
    assert_eq!(get_sequence(&packet, 0), 0);

    let mut ack = build_ack(0);
    state.adjust_server_ack(&mut ack, 0);
    assert_eq!(get_sequence(&ack, 0), 65_535);
}

#[test]
fn repeated_and_early_packets_across_the_wrap_change_nothing() {
    let mut state = ProxySessionState::default();
    state.seq_from_server = 3;
    let repeated = ServerPacket::Repeated(build_ack(2));
    assert_eq!(state.receive(65_535), repeated);
    assert_eq!(state.receive(2), repeated);
    assert_eq!(state.receive(4), ServerPacket::Early);
    assert_eq!(state.seq_from_server, 3);

    state.seq_from_server = 65_535;
    assert_eq!(state.receive(1), ServerPacket::Early);
    assert_eq!(state.seq_from_server, 65_535);
}

#[test]
fn an_ack_before_any_server_packet_names_the_one_before_zero() {
    let state = ProxySessionState::default();
    let mut ack = build_ack(0);
    state.adjust_ack(&mut ack, 0);
    assert_eq!(get_sequence(&ack, 0), 65_535);
}
