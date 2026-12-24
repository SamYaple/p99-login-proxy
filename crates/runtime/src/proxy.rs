//! Bidirectional EQ login UDP proxy engine.

use std::net::SocketAddr;

use protocol::crc::{append_crc, strip_crc};
use protocol::login::app_opcode;
use protocol::session::ServerPacket;
use protocol::soe::{get_sequence, parse_session_response, transport_opcode};
use protocol::{
    try_intercept_bad_password, AppOp, CombinedPacket, LoginPacket, ProxySessionState,
    RetryOutcome, SsoRetryNotice, SsoRetryState, TransportOp,
};
use proxy_core::decision::{CredentialDecision, CredentialRouter};
use secrecy::ExposeSecret;
use tracing::{debug, error, info, warn};

use crate::config::{ProxyLocalData, ProxyRuntimeConfig};
use crate::upstream::is_upstream_peer;
use crate::websocket::SsoClient;

pub struct LoginProxyEngine {
    config: ProxyRuntimeConfig,
    local: ProxyLocalData,
    session: ProxySessionState,
    retry: SsoRetryState,
    client: Option<SocketAddr>,
    in_session: bool,
    /// The login server's answer that started the session.
    session_response: Vec<u8>,
    /// EQ's number for its login, and what the proxy sent for it. That is
    /// empty while the SSO server is asked.
    login: Option<(u16, Vec<u8>)>,
    sso: Option<SsoClient>,
    crc_bytes: u8,
    crc_key: u32,
}

impl LoginProxyEngine {
    pub fn new(config: ProxyRuntimeConfig, local: ProxyLocalData) -> Self {
        Self::with_sso(config, local, None)
    }

    pub fn with_sso(
        config: ProxyRuntimeConfig,
        local: ProxyLocalData,
        sso: Option<SsoClient>,
    ) -> Self {
        Self {
            config,
            local,
            session: ProxySessionState::default(),
            retry: SsoRetryState::default(),
            client: None,
            in_session: false,
            session_response: Vec::new(),
            login: None,
            sso,
            crc_bytes: 0,
            crc_key: 0,
        }
    }

    pub fn client_addr(&self) -> Option<SocketAddr> {
        self.client
    }

    pub fn set_local_data(&mut self, local: ProxyLocalData) {
        self.local = local;
    }

    pub fn set_sso_client(&mut self, sso: Option<SsoClient>) {
        self.sso = sso;
    }

    fn packet_uses_crc(data: &[u8]) -> bool {
        !matches!(
            transport_opcode(data),
            x if x == TransportOp::SessionRequest as u16
                || x == TransportOp::SessionResponse as u16
        )
    }

    fn strip_wire_crc<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        if self.crc_bytes == 0 || !Self::packet_uses_crc(data) {
            data
        } else {
            strip_crc(data, self.crc_bytes)
        }
    }

    /// Restore the negotiated SOE CRC after all packet rewrites are complete.
    pub fn finalize_actions(&self, actions: &mut ProxyActions) {
        if self.crc_bytes == 0 {
            return;
        }
        for packet in actions
            .send_client
            .iter_mut()
            .chain(actions.send_upstream.iter_mut())
        {
            if Self::packet_uses_crc(packet) {
                *packet = append_crc(packet, self.crc_key, self.crc_bytes);
            }
        }
    }

    fn session_free(&mut self) {
        self.session.reset();
        self.retry.clear();
        self.login = None;
    }

    /// Handle a datagram received on the proxy socket.
    pub fn on_datagram(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        upstream: SocketAddr,
    ) -> ProxyActions {
        if is_upstream_peer(from, upstream) {
            let mut actions = ProxyActions::default();
            self.handle_server_packet(self.strip_wire_crc(data), &mut actions);
            return actions;
        }

        // Python always updates client_addr on every non-upstream datagram.
        if self.client != Some(from) {
            if let Some(old) = self.client.replace(from) {
                info!(old = %old, new = %from, "EQ client address updated");
            } else {
                info!(%from, "EQ client connected");
            }
        }
        let connection_started = !self.in_session;
        let packet = self.strip_wire_crc(data);
        let mut actions = self.handle_client_packet(packet, from);
        actions.connection_started = connection_started;
        actions
    }

    fn handle_client_packet(&mut self, data: &[u8], from: SocketAddr) -> ProxyActions {
        self.client = Some(from);
        let mut actions = ProxyActions::default();
        let mut outbound = data.to_vec();
        let opcode = transport_opcode(&outbound);
        debug!(%from, len = data.len(), opcode = %opcode_name(opcode), "client packet");

        let number = login_number(data);
        let known = self.login.as_ref();
        if let Some((_, sent)) = known.filter(|(known, _)| Some(*known) == number) {
            info!("EQ sent its login again");
            outbound.clone_from(sent);
        } else if opcode == TransportOp::Combined as u16 {
            self.session.adjust_combined(&mut outbound);
            if let Some(login) = LoginPacket::parse(&outbound, self.config.des_key_iv) {
                outbound = self.rewrite_client_login(outbound, &login, &mut actions);
                self.login = number.map(|number| (number, outbound.clone()));
            }
        } else if opcode == TransportOp::SessionDisconnect as u16 {
            self.in_session = false;
            self.session_free();
            actions.client_disconnected = true;
            actions.connection_completed = true;
        } else if opcode == TransportOp::Ack as u16 {
            self.session.adjust_ack(&mut outbound, 0);
        } else if opcode == TransportOp::Packet as u16 {
            self.session.adjust_client_packet(&mut outbound, 0);
        }

        if actions.sso_pending.is_none() && !outbound.is_empty() {
            actions.send_upstream.push(outbound);
        }
        actions
    }

    /// Apply SSO auth result and queue the (possibly rewritten) login packet for upstream.
    pub fn complete_sso_auth(
        &mut self,
        pending: SsoAuthPending,
        real_user: Option<String>,
        encrypted: Option<Vec<u8>>,
        error: Option<String>,
        actions: &mut ProxyActions,
    ) {
        let username = pending.username.clone();
        let mut outbound = pending.packet;

        if let Some(detail) = error {
            warn!(username = %username, %detail, "SSO login rejected");
            actions.login_method = Some("sso_rejected".into());
        } else if let (Some(real_user), Some(enc)) = (real_user, encrypted) {
            info!(username = %username, rewrite_as = %real_user, "SSO auth rewrite");
            match pending.login.splice_encrypted_credentials(&enc) {
                Ok(buf) => {
                    self.retry.arm(pending.original_packet);
                    outbound = buf;
                    actions.login_method = Some("sso".into());
                    actions.login_proxied =
                        Some((username.clone(), real_user.clone(), "sso".into()));
                }
                Err(e) => {
                    warn!(username = %username, "SSO credential splice failed: {e}");
                    actions.login_method = Some("sso_splice_failed".into());
                }
            }
        }

        if let Some((_, sent)) = &mut self.login {
            sent.clone_from(&outbound);
        }
        actions.sso_username = Some(username);
        actions.send_upstream.push(outbound);
    }

    fn rewrite_client_login(
        &mut self,
        packet: Vec<u8>,
        login: &LoginPacket,
        actions: &mut ProxyActions,
    ) -> Vec<u8> {
        let cache = self
            .sso
            .as_ref()
            .map(|s| s.cache())
            .and_then(|c| c.try_read().ok().map(|g| g.clone()))
            .unwrap_or_default();
        let has_token = self
            .sso
            .as_ref()
            .is_some_and(|s| s.has_credentials() && s.is_connected());
        let router = CredentialRouter {
            proxy_only: self.config.proxy_only,
            skip_sso_accounts: &self.config.skip_sso_accounts,
            has_token,
            accounts: &self.local.accounts,
            characters: &self.local.characters,
            cached_names: &cache,
        };
        let decision = router.decide(login.username(), login.password(), None);
        info!(
            username = %login.username(),
            proxy_only = self.config.proxy_only,
            "login combined packet"
        );
        match decision {
            CredentialDecision::Passthrough if self.config.proxy_only => {
                info!(username = %login.username(), "credentials passthrough (proxy only)");
                actions.login_method = Some("proxy_only".into());
                let alias = login.username().to_owned();
                actions.login_proxied = Some((alias.clone(), alias, "proxy_only".into()));
                packet
            }
            CredentialDecision::SkipSsoPassthrough => {
                info!(username = %login.username(), "credentials passthrough (skip SSO list)");
                actions.login_method = Some("skip_sso".into());
                let alias = login.username().to_owned();
                actions.login_proxied = Some((alias.clone(), alias, "skip_sso".into()));
                packet
            }
            CredentialDecision::Passthrough => {
                info!(username = %login.username(), "credentials passthrough");
                actions.login_method = Some("passthrough".into());
                let alias = login.username().to_owned();
                actions.login_proxied = Some((alias.clone(), alias, "passthrough".into()));
                packet
            }
            CredentialDecision::LocalRewrite { username, password } => {
                info!(username = %login.username(), rewrite_as = %username, "local account rewrite");
                let alias = login.username().to_owned();
                let method = if self.local.characters.contains_name(&alias)
                    && alias.to_lowercase() != username.to_lowercase()
                {
                    "local_char"
                } else {
                    "local"
                };
                actions.login_method = Some(method.into());
                actions.login_proxied = Some((alias, username.clone(), method.into()));
                match login.rewrite_credentials(
                    &username,
                    password.expose_secret(),
                    self.config.des_key_iv,
                ) {
                    Ok(buf) => buf,
                    Err(e) => {
                        warn!("credential rewrite failed: {e}");
                        packet
                    }
                }
            }
            CredentialDecision::SsoAuth { username } => {
                actions.login_method = Some("sso_pending".into());
                actions.sso_username = Some(username.clone());
                let original_packet = packet.clone();
                actions.sso_pending = Some(SsoAuthPending {
                    username,
                    packet,
                    original_packet,
                    login: login.clone(),
                });
                Vec::new()
            }
        }
    }

    fn handle_server_packet(&mut self, data: &[u8], actions: &mut ProxyActions) {
        let opcode = transport_opcode(data);

        if opcode != TransportOp::Fragment as u16 {
            debug!(len = data.len(), opcode = %opcode_name(opcode), "server packet");
        }

        match opcode {
            x if x == TransportOp::SessionResponse as u16 => {
                actions.send_client.push(data.to_vec());
                if self.in_session && self.session_response == data {
                    // EQ asked twice. The numbers of the session go on.
                    return;
                }
                self.session_response = data.to_vec();
                if let Ok(response) = parse_session_response(data) {
                    self.crc_bytes = response.crc_bytes;
                    self.crc_key = response.encode_key;
                    info!(
                        crc_bytes = response.crc_bytes,
                        crc_key = response.encode_key,
                        max_packet_size = response.max_packet_size,
                        "login server session parameters"
                    );
                }
                info!("session established with login server");
                self.in_session = true;
                self.session_free();
            }
            x if x == TransportOp::Combined as u16 => {
                // The client may need one part and not another, so each goes on
                // its own.
                let parts = CombinedPacket::parse(data, 0, None).map(|combined| combined.subs);
                for part in parts.unwrap_or_default() {
                    self.handle_server_packet(&data[part.offset..][..part.length], actions);
                }
            }
            x if x == TransportOp::Packet as u16 || x == TransportOp::Fragment as u16 => {
                if data.len() < 4 {
                    return;
                }
                match self.session.receive(get_sequence(data, 0)) {
                    ServerPacket::Next if x == TransportOp::Packet as u16 => {
                        self.pass_on(data, actions);
                    }
                    ServerPacket::Next => {
                        actions.send_client.extend(self.session.recv_fragment(data));
                    }
                    ServerPacket::Repeated(ack) => actions.send_upstream.push(ack.to_vec()),
                    ServerPacket::Early => {}
                }
            }
            x if x == TransportOp::Ack as u16 => {
                let mut ack = data.to_vec();
                self.session.adjust_server_ack(&mut ack, 0);
                actions.send_client.push(ack);
            }
            _ => actions.send_client.push(data.to_vec()),
        }
    }

    /// Sends the server's next message to the client, unless it refuses a
    /// password that the client's own can replace.
    fn pass_on(&mut self, data: &[u8], actions: &mut ProxyActions) {
        let outcome = try_intercept_bad_password(
            data,
            &mut self.retry,
            &mut self.session,
            self.config.des_key_iv,
        );
        if outcome.is_some_and(|outcome| apply_sso_retry_outcome(outcome, actions)) {
            return;
        }
        let mut packet = data.to_vec();
        self.session.number_for_client(&mut packet);
        actions.send_client.push(packet);
    }
}

/// EQ's number for the login in a datagram, alone or in a Combined packet.
fn login_number(data: &[u8]) -> Option<u16> {
    let opcode = transport_opcode(data);
    if opcode == TransportOp::Combined as u16 {
        let parts = CombinedPacket::parse(data, 0, None).ok()?;
        let numbers = |part| login_number(parts.sub_bytes(data, part));
        return parts.subs.iter().find_map(numbers);
    }
    let app = data.get(4..)?;
    (opcode == TransportOp::Packet as u16 && app_opcode(app) == AppOp::Login as u16)
        .then(|| get_sequence(data, 0))
}

fn opcode_name(op: u16) -> &'static str {
    TransportOp::from_u16(op)
        .map(|t| t.name())
        .unwrap_or("unknown")
}

/// Apply SSO bad-password intercept. Returns ``true`` when the caller should stop processing.
fn apply_sso_retry_outcome(outcome: RetryOutcome, actions: &mut ProxyActions) -> bool {
    let RetryOutcome {
        server_messages,
        notice,
        ..
    } = outcome;

    if let Some(SsoRetryNotice::MissingOriginalLogin { server_seq }) = notice {
        error!(
            server_seq,
            "SSO bad-password detected but no original Login captured; cannot retry, forwarding instead"
        );
        return false;
    }

    if let Some(SsoRetryNotice::Retried { server_seq }) = notice {
        warn!(
            server_seq,
            "SSO password rejected by server; retrying with original client credentials"
        );
    }

    actions.send_upstream.extend(server_messages);
    actions.sso_retry_fired = true;
    true
}

/// Pending async SSO credential resolution.
#[derive(Debug, Clone)]
pub struct SsoAuthPending {
    pub username: String,
    pub packet: Vec<u8>,
    pub original_packet: Vec<u8>,
    pub login: LoginPacket,
}

/// Side effects produced by processing one datagram.
#[derive(Debug, Default)]
pub struct ProxyActions {
    pub send_client: Vec<Vec<u8>>,
    pub send_upstream: Vec<Vec<u8>>,
    pub client_disconnected: bool,
    pub login_method: Option<String>,
    pub login_proxied: Option<(String, String, String)>,
    pub sso_username: Option<String>,
    pub sso_retry_fired: bool,
    pub sso_pending: Option<SsoAuthPending>,
    pub connection_started: bool,
    pub connection_completed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::login::build_login_accepted_combined;
    use protocol::soe::{
        build_ack, build_disconnect, build_keepalive, build_session_request, build_session_response,
    };
    use protocol::{
        build_combined, build_login_combined, encrypt_login_credentials, wrap_app_packet,
        LOGIN_RESULT_FAILURE_STATUS,
    };

    #[test]
    fn client_keepalive_forwards_upstream() {
        let upstream: SocketAddr = "127.0.0.1:6001".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        let ka = build_keepalive().to_vec();
        let actions = engine.on_datagram(&ka, client, upstream);
        assert_eq!(actions.send_upstream.len(), 1);
        assert_eq!(actions.send_upstream[0], ka);
        assert!(actions.send_client.is_empty());
    }

    #[test]
    fn local_data_can_be_hot_swapped_without_resetting_session() {
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        engine.in_session = true;

        engine.set_local_data(ProxyLocalData::with_account("alias", "account", "secret"));

        assert!(engine.local.accounts.resolve("alias").is_some());
        assert!(engine.in_session);
    }

    #[test]
    fn session_request_forwards_and_response_returns_to_client() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());

        let req = build_session_request().to_vec();
        let client_actions = engine.on_datagram(&req, client, upstream);
        assert_eq!(client_actions.send_upstream, vec![req]);
        assert!(client_actions.send_client.is_empty());

        let resp = build_session_response();
        let server_actions = engine.on_datagram(&resp, upstream, upstream);
        assert_eq!(server_actions.send_client, vec![resp]);
        assert!(server_actions.send_upstream.is_empty());
    }

    #[test]
    fn negotiated_crc_is_stripped_before_processing_and_restored_afterward() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        let key = 0x1234_5678u32;
        let mut response = build_session_response();
        response[6..10].copy_from_slice(&key.to_be_bytes());
        response[10] = 2;
        engine.on_datagram(&response, upstream, upstream);

        let keepalive = build_keepalive().to_vec();
        let wire_packet = append_crc(&keepalive, key, 2);
        let mut actions = engine.on_datagram(&wire_packet, client, upstream);

        assert_eq!(actions.send_upstream, vec![keepalive]);
        engine.finalize_actions(&mut actions);
        assert_eq!(actions.send_upstream, vec![wire_packet]);
    }

    #[test]
    fn first_client_packet_counts_connection_started() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        let ka = build_keepalive().to_vec();
        let actions = engine.on_datagram(&ka, client, upstream);
        assert!(actions.connection_started);
        assert_eq!(actions.send_upstream.len(), 1);
    }

    #[test]
    fn session_disconnect_counts_connection_completed() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        engine.on_datagram(build_keepalive().as_ref(), client, upstream);
        let actions = engine.on_datagram(build_disconnect().as_ref(), client, upstream);
        assert!(actions.connection_completed);
        assert_eq!(actions.send_upstream.len(), 1);
    }

    #[test]
    fn short_seq_bearing_datagrams_do_not_panic() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());

        // 2-byte Ack, Packet, and Fragment opcodes are too short to carry a
        // sequence field; they must not panic the seq rewrite helpers.
        for opcode in [TransportOp::Ack, TransportOp::Packet, TransportOp::Fragment] {
            let short = (opcode as u16).to_be_bytes().to_vec();
            let client_actions = engine.on_datagram(&short, client, upstream);
            assert!(client_actions.send_client.is_empty());
            let server_actions = engine.on_datagram(&short, upstream, upstream);
            assert!(server_actions.send_upstream.is_empty());
        }
    }

    fn new_engine() -> LoginProxyEngine {
        LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default())
    }

    fn from_server(engine: &mut LoginProxyEngine, datagram: &[u8]) -> ProxyActions {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        engine.on_datagram(datagram, upstream, upstream)
    }

    /// Two messages and the first three server lists of a captured session.
    fn server_packets() -> Vec<Vec<u8>> {
        let capture = include_str!("../../protocol/tests/fixtures/server_list_fragments.hexlist");
        let byte = |hex| u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap();
        let fragments = capture.lines().take(3 * 15);
        let mut packets = vec![
            wrap_app_packet(0, &[0x16, 0x00]),
            wrap_app_packet(1, &[0x17, 0x00]),
        ];
        packets.extend(fragments.map(|line| line.as_bytes().chunks(2).map(byte).collect()));
        packets
    }

    #[test]
    fn a_disturbed_connection_changes_nothing_for_the_client() {
        let client_gets = |packets: &[Vec<u8>]| {
            let mut engine = new_engine();
            let sent = packets
                .iter()
                .map(|packet| from_server(&mut engine, packet));
            sent.flat_map(|actions| actions.send_client)
                .collect::<Vec<_>>()
        };
        let packets = server_packets();
        let messages = client_gets(&packets);
        assert_eq!(messages.len(), 5);

        // The messages and the first list.
        let start = &packets[..17];
        for at in 0..start.len() {
            let mut lost = start.to_vec();
            lost.remove(at);
            let mut late = start.to_vec();
            late[at..].rotate_left(1);
            let repeated = [start, &start[at..]].concat();
            for start in [lost, late, repeated] {
                // The server sends what it has no ACK for again.
                assert_eq!(client_gets(&[start, packets.clone()].concat()), messages);
            }
        }
    }

    #[test]
    fn the_proxy_acknowledges_what_the_server_repeats() {
        let mut engine = new_engine();
        let packets = server_packets();
        let (last, before) = packets.split_last().unwrap();
        for packet in before {
            assert!(from_server(&mut engine, packet).send_upstream.is_empty());
        }
        for packet in before {
            let actions = from_server(&mut engine, packet);
            assert_eq!(actions.send_upstream, [build_ack(45)]);
            assert!(actions.send_client.is_empty());
        }
        assert_eq!(from_server(&mut engine, last).send_client.len(), 1);
    }

    #[test]
    fn a_packet_behind_a_missing_one_is_left_to_the_server() {
        let mut engine = new_engine();
        let actions = from_server(&mut engine, &wrap_app_packet(1, &[0x17, 0x00]));
        assert!(actions.send_client.is_empty());
        assert!(actions.send_upstream.is_empty());
    }

    #[test]
    fn the_parts_of_a_combined_packet_go_on_one_by_one() {
        let mut engine = new_engine();
        let packets = server_packets();
        for packet in &packets[..16] {
            from_server(&mut engine, packet);
        }
        // An ACK, a repeat, the end of the first list and one more message.
        let ack = build_ack(3);
        let message = wrap_app_packet(17, &[0x21, 0x00]);
        let combined = build_combined(&[&ack, &packets[1], &packets[16], &message]).unwrap();
        let actions = from_server(&mut engine, &combined);
        assert_eq!(actions.send_client.len(), 3);
        assert_eq!(actions.send_client[0], ack);
        assert_eq!(actions.send_client[1][..6], [0, 9, 0, 2, 0x18, 0]);
        assert_eq!(actions.send_client[2], wrap_app_packet(3, &[0x21, 0x00]));
        assert_eq!(actions.send_upstream, [build_ack(15)]);
    }

    #[test]
    fn a_repeated_refusal_does_not_disturb_the_retry() {
        let key = ProxyRuntimeConfig::default().des_key_iv;
        let mut engine = new_engine();
        from_server(&mut engine, &wrap_app_packet(0, &[0x16, 0x00]));
        let login = build_login_combined("user", "userpass", key).unwrap();
        engine.retry.arm(login);

        // An ACK and the refusal of the SSO password.
        let refusal =
            build_login_accepted_combined(27392, LOGIN_RESULT_FAILURE_STATUS, 1, key).unwrap();
        let actions = from_server(&mut engine, &refusal);
        assert_eq!(actions.send_client.len(), 1);
        assert_eq!(transport_opcode(&actions.send_client[0]), 0x15);
        assert_eq!(actions.send_upstream.len(), 2);
        assert!(actions.sso_retry_fired);

        let actions = from_server(&mut engine, &refusal);
        assert_eq!(actions.send_client.len(), 1);
        assert_eq!(actions.send_upstream, [build_ack(1)]);

        let answer = wrap_app_packet(2, &[0x17, 0x00]);
        let actions = from_server(&mut engine, &answer);
        assert_eq!(actions.send_client, [wrap_app_packet(1, &[0x17, 0x00])]);
    }

    #[test]
    fn only_a_new_session_starts_new_numbers() {
        let mut engine = new_engine();
        let mut response = build_session_response();
        from_server(&mut engine, &response);
        let packets = server_packets();
        from_server(&mut engine, &packets[0]);

        // EQ asked for this session twice.
        assert_eq!(
            from_server(&mut engine, &response).send_client,
            [response.clone()]
        );
        assert_eq!(
            from_server(&mut engine, &packets[1]).send_client,
            [packets[1].clone()]
        );

        // The server's key for the next one.
        response[9] ^= 1;
        from_server(&mut engine, &response);
        assert_eq!(
            from_server(&mut engine, &packets[0]).send_client,
            [packets[0].clone()]
        );
    }

    /// EQ's login under the alias of a local or an SSO account, and the two
    /// ways to send it again: with an ACK or alone.
    fn login_and_repeats() -> (Vec<u8>, [Vec<u8>; 2]) {
        let key = ProxyRuntimeConfig::default().des_key_iv;
        let login = build_login_combined("alias", "typed", key).unwrap();
        let parts = CombinedPacket::parse(&login, 0, None).unwrap();
        let alone = parts.sub_bytes(&login, &parts.subs[1]).to_vec();
        (login.clone(), [login, alone])
    }

    #[test]
    fn a_repeated_login_is_sent_as_the_first_time() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let config = ProxyRuntimeConfig::default();
        let key = config.des_key_iv;
        let local = ProxyLocalData::with_account("alias", "account", "secret");
        let mut engine = LoginProxyEngine::new(config, local);
        let (login, repeats) = login_and_repeats();
        let first = engine.on_datagram(&login, client, upstream);
        assert!(first.login_proxied.is_some());
        let sent = LoginPacket::parse(&first.send_upstream[0], key).unwrap();
        assert_eq!((sent.username(), sent.password()), ("account", "secret"));

        for repeat in repeats {
            let actions = engine.on_datagram(&repeat, client, upstream);
            assert_eq!(actions.send_upstream, first.send_upstream);
            assert!(actions.login_proxied.is_none(), "counted twice");
        }
    }

    #[test]
    fn a_repeated_login_does_not_ask_the_sso_server_again() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let key = ProxyRuntimeConfig::default().des_key_iv;
        let (login, repeats) = login_and_repeats();
        let pending = SsoAuthPending {
            username: "alias".into(),
            packet: login.clone(),
            original_packet: login.clone(),
            login: LoginPacket::parse(&login, key).unwrap(),
        };
        let encrypted = encrypt_login_credentials("account", "secret", key);
        for (account, error) in [
            (Some("account".to_string()), None),
            (None, Some("no".into())),
        ] {
            let mut engine = new_engine();
            engine.login = Some((1, Vec::new()));
            for repeat in &repeats {
                let actions = engine.on_datagram(repeat, client, upstream);
                assert!(actions.send_upstream.is_empty(), "sent before the answer");
            }
            let mut answer = ProxyActions::default();
            let encrypted = account.is_some().then(|| encrypted.clone());
            engine.complete_sso_auth(pending.clone(), account, encrypted, error, &mut answer);
            for repeat in &repeats {
                let actions = engine.on_datagram(repeat, client, upstream);
                assert_eq!(actions.send_upstream, answer.send_upstream);
                assert!(actions.sso_pending.is_none());
            }
        }
    }

    #[test]
    fn a_new_login_or_session_is_not_a_repeat() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let local = ProxyLocalData::with_account("alias", "account", "secret");
        let mut engine = LoginProxyEngine::new(ProxyRuntimeConfig::default(), local);
        let (login, _) = login_and_repeats();
        engine.on_datagram(&login, client, upstream);

        let mut next = login.clone();
        next[11] += 1;
        let actions = engine.on_datagram(&next, client, upstream);
        assert!(actions.login_proxied.is_some());

        engine.on_datagram(&build_disconnect(), client, upstream);
        let actions = engine.on_datagram(&next, client, upstream);
        assert!(actions.login_proxied.is_some());
    }

    #[test]
    fn non_upstream_datagram_updates_client_address() {
        let upstream: SocketAddr = "127.0.0.1:5998".parse().unwrap();
        let client_a: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let client_b: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let mut engine =
            LoginProxyEngine::new(ProxyRuntimeConfig::default(), ProxyLocalData::default());
        let ka = build_keepalive().to_vec();

        engine.on_datagram(&ka, client_a, upstream);
        let actions = engine.on_datagram(&ka, client_b, upstream);
        assert_eq!(engine.client_addr(), Some(client_b));
        assert_eq!(actions.send_upstream.len(), 1);
    }
}
