//! End-to-end session tests against an in-process russh server.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};

use super::*;
use crate::store::known_hosts::KnownHost;
use crate::store::secrets::{MemoryKeyring, SecretId};
use crate::terminal::{Snapshot, new_term};

const PASSWORD: &str = "secret";

#[derive(Clone)]
struct TestServer {
    methods: Vec<MethodKind>,
    allowed_key: Option<PublicKey>,
}

impl TestServer {
    /// Like OpenSSH, keep offering every method after a failed attempt.
    fn reject(&self) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(self.methods.as_slice())),
            partial_success: false,
        }
    }
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == PASSWORD {
            Auth::Accept
        } else {
            self.reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let accepted = self
            .allowed_key
            .as_ref()
            .is_some_and(|allowed| allowed.key_data() == key.public_key.key_data());
        Ok(if accepted {
            Auth::Accept
        } else {
            self.reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Login"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), true)]),
            }),
            Some(mut answers) => {
                let code = answers.next().map(|b| b.to_vec()).unwrap_or_default();
                Ok(if code == b"424242" {
                    Auth::Accept
                } else {
                    self.reject()
                })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"welcome\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if data == b"exit\r" {
            session.exit_status_request(channel, 3)?;
            session.close(channel)?;
        } else {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, format!("resized {cols}x{rows}\r\n").into_bytes())?;
        Ok(())
    }
}

pub(crate) struct Fixture {
    pub port: u16,
    pub host_key: PublicKey,
}

pub(crate) fn start_server(methods: &[MethodKind], allowed_key: Option<PublicKey>) -> Fixture {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let public = host_key.public_key().clone();
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        methods: MethodSet::from(methods),
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = runtime()
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = TestServer {
        methods: methods.to_vec(),
        allowed_key,
    };
    runtime().spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let config = config.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, socket, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    Fixture {
        port,
        host_key: public,
    }
}

fn params(port: u16) -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port,
        username: "tester".into(),
        host_id: None,
        password_saved: false,
        key: None,
        use_agent: false,
        try_default_keys: false,
        keepalive: None,
        known_hosts: Vec::new(),
        openssh_known_hosts: None,
        connect_timeout: Duration::from_secs(5),
    }
}

struct Run {
    handle: SessionHandle,
    term: SharedTerm,
    rx: async_channel::Receiver<()>,
}

fn connect(params: ConnectParams, secrets: Secrets) -> Run {
    let (term, term_events) = new_term(80, 24, 100);
    let (wake, rx) = Wake::channel();
    let handle = SessionHandle::spawn(
        params,
        term.clone(),
        term_events,
        Geometry::default(),
        secrets,
        wake,
    );
    Run { handle, term, rx }
}

fn keyring() -> Secrets {
    Arc::new(MemoryKeyring::default())
}

impl Run {
    /// Waits for the next session event.
    fn next(&self) -> SessionEvent {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(event) = self.handle.try_event() {
                return event;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for a session event"
            );
            let _ = runtime().block_on(async {
                tokio::time::timeout(Duration::from_millis(50), self.rx.recv()).await
            });
        }
    }

    /// Answers prompts with `respond` until the session connects or fails.
    fn until_settled(
        &self,
        mut respond: impl FnMut(&SessionEvent) -> Option<Reply>,
    ) -> Result<Vec<String>, Failure> {
        let mut seen = Vec::new();
        loop {
            let event = self.next();
            let reply = respond(&event);
            match event {
                SessionEvent::Connected => return Ok(seen),
                SessionEvent::Failed(failure) => return Err(failure),
                SessionEvent::HostKey(prompt) => {
                    seen.push(format!("hostkey:{}", prompt.previous.is_some()));
                    let decision = match reply {
                        Some(Reply::HostKey(decision)) => decision,
                        _ => HostKeyDecision::Reject,
                    };
                    let _ = prompt.reply.send(decision);
                }
                SessionEvent::Prompt(prompt) => {
                    seen.push(format!("prompt:{}", prompt.fields[0].label));
                    if let Some(Reply::Answer(values, save)) = reply {
                        let _ = prompt.reply.send(PromptAnswer {
                            values: values.into_iter().map(Zeroizing::new).collect(),
                            save,
                        });
                    }
                }
                SessionEvent::TrustHostKey(_) => seen.push("trusted".into()),
                SessionEvent::PasswordSaved => seen.push("saved".into()),
                _ => {}
            }
        }
    }

    fn screen_contains(&self, needle: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let snapshot = Snapshot::take(&self.term.lock());
            let text: String = (0..snapshot.rows)
                .map(|row| {
                    (0..snapshot.cols)
                        .map(|col| snapshot.cell(row, col).c)
                        .collect::<String>()
                        + "\n"
                })
                .collect();
            if text.contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

enum Reply {
    HostKey(HostKeyDecision),
    Answer(Vec<String>, bool),
}

fn accept_and_password(event: &SessionEvent) -> Option<Reply> {
    match event {
        SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptAndSave)),
        SessionEvent::Prompt(_) => Some(Reply::Answer(vec![PASSWORD.into()], false)),
        _ => None,
    }
}

#[test]
fn password_login_shell_resize_and_exit() {
    let server = start_server(&[MethodKind::Password], None);
    let run = connect(params(server.port), keyring());
    let seen = run.until_settled(accept_and_password).unwrap();
    assert_eq!(seen, ["hostkey:false", "trusted", "prompt:Password"]);

    assert!(run.screen_contains("welcome"));
    run.handle.send(SessionCmd::Input(b"hello".to_vec()));
    assert!(run.screen_contains("$ hello"));

    run.handle.send(SessionCmd::Resize(Geometry {
        cols: 100,
        rows: 30,
        ..Default::default()
    }));
    assert!(run.screen_contains("resized 100x30"));

    run.handle.send(SessionCmd::Input(b"exit\r".to_vec()));
    loop {
        if let SessionEvent::Closed { exit_status, .. } = run.next() {
            assert_eq!(exit_status, Some(3));
            break;
        }
    }
}

#[test]
fn wrong_password_is_retried() {
    let server = start_server(&[MethodKind::Password], None);
    let run = connect(params(server.port), keyring());
    let mut attempts = 0;
    let seen = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            SessionEvent::Prompt(prompt) => {
                attempts += 1;
                assert_eq!(prompt.retry, attempts > 1);
                let password = if attempts == 1 { "wrong" } else { PASSWORD };
                Some(Reply::Answer(vec![password.into()], false))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(attempts, 2);
    assert!(!seen.contains(&"trusted".to_string()));
}

#[test]
fn known_keys_skip_the_prompt_and_changed_keys_warn() {
    let server = start_server(&[MethodKind::Password], None);
    let mut p = params(server.port);
    p.known_hosts = vec![KnownHost::new("127.0.0.1", server.port, &server.host_key)];
    let run = connect(p, keyring());
    let seen = run.until_settled(accept_and_password).unwrap();
    assert_eq!(seen, ["prompt:Password"]);

    let other = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut p = params(server.port);
    p.known_hosts = vec![KnownHost::new("127.0.0.1", server.port, other.public_key())];
    let run = connect(p, keyring());
    let failure = run.until_settled(|_| None).unwrap_err();
    assert_eq!(failure.title, "Host key not accepted");
}

#[test]
fn saved_password_is_used_and_new_ones_are_saved() {
    let server = start_server(&[MethodKind::Password], None);
    let secrets = keyring();
    let host_id = Uuid::new_v4();
    let mut p = params(server.port);
    p.host_id = Some(host_id);

    let run = connect(p.clone(), secrets.clone());
    let seen = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            SessionEvent::Prompt(prompt) => {
                assert!(prompt.can_save);
                Some(Reply::Answer(vec![PASSWORD.into()], true))
            }
            _ => None,
        })
        .unwrap();
    assert!(seen.contains(&"saved".to_string()));
    let stored = secrets
        .load(SecretId::HostPassword(host_id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.as_str(), PASSWORD);

    p.password_saved = true;
    let run = connect(p, secrets);
    let seen = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            _ => None,
        })
        .unwrap();
    assert_eq!(seen, ["hostkey:false"]);
}

#[test]
fn keychain_key_with_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let generated =
        crate::store::keychain::generate(crate::store::keychain::KeyKind::Ed25519, "t", Some("pw"))
            .unwrap();
    let path = dir.path().join("key");
    std::fs::write(&path, generated.private_pem.as_bytes()).unwrap();
    let public = PublicKey::from_openssh(&generated.entry.public_key).unwrap();

    let server = start_server(&[MethodKind::PublicKey], Some(public));
    let mut p = params(server.port);
    p.key = Some(KeySource {
        id: Uuid::new_v4(),
        label: "t".into(),
        path,
        encrypted: true,
    });
    let run = connect(p, keyring());
    let mut tries = 0;
    let seen = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            SessionEvent::Prompt(_) => {
                tries += 1;
                let passphrase = if tries == 1 { "nope" } else { "pw" };
                Some(Reply::Answer(vec![passphrase.into()], false))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        seen,
        ["hostkey:false", "prompt:Passphrase", "prompt:Passphrase"]
    );
}

#[test]
fn keyboard_interactive_prompts() {
    let server = start_server(&[MethodKind::KeyboardInteractive], None);
    let run = connect(params(server.port), keyring());
    let seen = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            SessionEvent::Prompt(prompt) => {
                assert!(prompt.fields[0].echo);
                assert!(matches!(prompt.kind, PromptKind::Interactive { .. }));
                Some(Reply::Answer(vec!["424242".into()], false))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(seen, ["hostkey:false", "prompt:Verification code"]);
}

#[test]
fn rejecting_the_host_key_fails_and_cancelling_a_prompt_cancels() {
    let server = start_server(&[MethodKind::Password], None);
    let run = connect(params(server.port), keyring());
    let failure = run.until_settled(|_| None).unwrap_err();
    assert_eq!(failure.title, "Host key not accepted");

    let run = connect(params(server.port), keyring());
    let failure = run
        .until_settled(|event| match event {
            SessionEvent::HostKey(_) => Some(Reply::HostKey(HostKeyDecision::AcceptOnce)),
            _ => None, // dropping the password prompt's reply cancels
        })
        .unwrap_err();
    assert!(failure.cancelled);
}

#[test]
fn refused_connections_explain_themselves() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let run = connect(params(port), keyring());
    let failure = run.until_settled(|_| None).unwrap_err();
    assert_eq!(failure.title, "Connection refused");
}
