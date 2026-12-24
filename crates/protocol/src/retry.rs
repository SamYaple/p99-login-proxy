use crate::crypto::DesKeyIv;
use crate::login::{app_opcode, is_bad_password_login_result, AppOp};
use crate::session::ProxySessionState;
use crate::soe::{build_ack, get_sequence};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginAcceptedClass {
    Good,
    Bad,
}

pub fn classify_login_accepted(
    data: &[u8],
    start: usize,
    length: usize,
    key_iv: DesKeyIv,
) -> Option<LoginAcceptedClass> {
    if length < 6 {
        return None;
    }
    let app_payload = &data[start + 4..start + length];
    if app_payload.len() < 2 || app_opcode(app_payload) != AppOp::LoginAccepted as u16 {
        return None;
    }
    if is_bad_password_login_result(app_payload, key_iv) {
        Some(LoginAcceptedClass::Bad)
    } else {
        Some(LoginAcceptedClass::Good)
    }
}

#[derive(Debug, Default)]
pub struct SsoRetryState {
    pub original_login: Option<Vec<u8>>,
    pub armed: bool,
    pub fired: bool,
}

impl SsoRetryState {
    pub fn arm(&mut self, original: Vec<u8>) {
        self.original_login = Some(original);
        self.armed = true;
        self.fired = false;
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }

    pub fn clear(&mut self) {
        self.original_login = None;
        self.armed = false;
        self.fired = false;
    }
}

pub struct RetryOutcome {
    pub suppress_original: bool,
    pub server_messages: Vec<Vec<u8>>,
    pub notice: Option<SsoRetryNotice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoRetryNotice {
    Retried { server_seq: u16 },
    MissingOriginalLogin { server_seq: u16 },
}

pub fn try_intercept_bad_password(
    data: &[u8],
    retry: &mut SsoRetryState,
    session: &mut ProxySessionState,
    key_iv: DesKeyIv,
) -> Option<RetryOutcome> {
    if !retry.armed || retry.fired {
        return None;
    }
    match classify_login_accepted(data, 0, data.len(), key_iv) {
        None => None,
        Some(LoginAcceptedClass::Good) => {
            retry.disarm();
            None
        }
        Some(LoginAcceptedClass::Bad) => {
            retry.disarm();
            let server_seq = get_sequence(data, 0);
            let Some(server_messages) = fire_sso_retry(server_seq, retry, session) else {
                return Some(RetryOutcome {
                    suppress_original: false,
                    server_messages: Vec::new(),
                    notice: Some(SsoRetryNotice::MissingOriginalLogin { server_seq }),
                });
            };
            Some(RetryOutcome {
                suppress_original: true,
                server_messages,
                notice: Some(SsoRetryNotice::Retried { server_seq }),
            })
        }
    }
}

pub fn fire_sso_retry(
    server_seq_to_ack: u16,
    retry: &mut SsoRetryState,
    session: &mut ProxySessionState,
) -> Option<Vec<Vec<u8>>> {
    let original = retry.original_login.clone()?;
    let mut messages = Vec::new();
    messages.push(build_ack(server_seq_to_ack).to_vec());
    session.note_injected_client_packet();
    let mut replay = original;
    session.adjust_combined(&mut replay);
    retry.fired = true;
    messages.push(replay);
    Some(messages)
}
