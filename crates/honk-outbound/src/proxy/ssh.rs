//! SSH direct-tcpip outbound. Each TCP flow owns its SSH connection.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::{Node, SshConfig};
use makiko::{Client, ClientConfig, ClientEvent, TunnelStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::{ProbeableOutbound, ProxyStream, TargetFailure, TcpOutbound};
use crate::runtime::flow_observation::{Milestone, milestone};

const MAX_KEY_BYTES: u64 = 64 * 1024;
const MAX_KEY_ROUNDS: u32 = 64;
const MAX_WRITE: usize = 32 * 1024;

// Key decoding is bounded independently of the number of SSH dials. Started
// blocking jobs remain registered even if the dial that requested one ends.
static KEY_JOBS: LazyLock<Arc<crate::runtime::TaskOwner>> =
    LazyLock::new(|| Arc::new(crate::runtime::TaskOwner::production()));
static KEY_SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));

#[derive(Default)]
pub struct SshHandler;

impl SshHandler {
    pub fn new() -> Self {
        Self
    }

    async fn connect(
        &self,
        config: &SshConfig,
        tcp: TcpStream,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> anyhow::Result<ProxyStream> {
        let username = config
            .username
            .as_deref()
            .filter(|name| !name.trim().is_empty() && !name.contains('\0'))
            .ok_or_else(|| anyhow::anyhow!("SSH requires a username"))?;
        let pin = config
            .host_key
            .as_ref()
            .filter(|key| key.as_str() == "insecure" || config.host_key_sha256().is_some())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "SSH requires a valid host-key fingerprint or explicit insecure mode"
                )
            })?
            .clone();
        let destination = target_domain.unwrap_or_default();
        if target_domain.is_some()
            && (destination.is_empty() || destination.len() > 255 || destination.contains('\0'))
        {
            anyhow::bail!("SSH target domain is invalid");
        }
        if config.password.is_some() == config.private_key_path.is_some() {
            anyhow::bail!("SSH requires exactly one authentication method");
        }

        let (client, mut events, driver) = Client::open(tcp, ClientConfig::default())
            .map_err(|_| anyhow::anyhow!("SSH client initialization failed"))?;
        let (verified, verification) = tokio::sync::oneshot::channel();
        let owner = Arc::new(crate::runtime::TaskOwner::production());
        let task = crate::runtime::spawn_joinable(Some(&owner), async move {
            let mut verified = Some(verified);
            tokio::pin!(driver);
            loop {
                tokio::select! {
                    _ = &mut driver => break,
                    event = events.recv() => match event {
                        Ok(Some(ClientEvent::ServerPubkey(key, decision))) => {
                            if pin == "insecure" || key.fingerprint() == pin {
                                decision.accept();
                                if let Some(verified) = verified.take() {
                                    let _ = verified.send(true);
                                }
                            } else {
                                decision.reject(io::Error::other("SSH host key mismatch"));
                                if let Some(verified) = verified.take() {
                                    let _ = verified.send(false);
                                }
                                break;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        })?;
        let driver = DriverGuard {
            task,
            _owner: owner,
        };
        if verification.await != Ok(true) {
            anyhow::bail!("SSH host-key verification failed");
        }

        if let Some(password) = &config.password {
            client
                .auth_password(username.to_owned(), password.clone())
                .await
                .map_err(|_| anyhow::anyhow!("SSH authentication failed"))?
                .success_or_error()
                .map_err(|_| anyhow::anyhow!("SSH authentication failed"))?;
        } else {
            let path = config.private_key_path.as_deref().unwrap();
            if !std::path::Path::new(path).is_absolute() {
                anyhow::bail!("SSH private-key path must be absolute");
            }
            let key = load_private_key(
                path.to_owned(),
                config.private_key_passphrase.clone().unwrap_or_default(),
            )
            .await?;
            let public = key.pubkey();
            let algorithm = public
                .algos()
                .iter()
                .copied()
                .find(|algo| algo.name != "ssh-rsa")
                .ok_or_else(|| anyhow::anyhow!("SSH private-key algorithm is unsupported"))?;
            client
                .auth_pubkey(username.to_owned(), key, algorithm)
                .await
                .map_err(|_| anyhow::anyhow!("SSH authentication failed"))?
                .success_or_error()
                .map_err(|_| anyhow::anyhow!("SSH authentication failed"))?;
        }
        milestone(Milestone::TransportReady);

        let host = target_domain
            .map(str::to_owned)
            .unwrap_or_else(|| target.ip().to_string());
        let result = client
            .connect_tunnel(
                makiko::ChannelConfig::default(),
                (host, target.port()),
                ("0.0.0.0".to_owned(), 0),
            )
            .await;
        let (tunnel, receiver) = match result {
            Ok(result) => {
                milestone(Milestone::TargetRequestSent);
                milestone(Milestone::TargetConfirmed);
                result
            }
            Err(makiko::Error::ChannelOpen(error))
                if matches!(
                    error.reason_code,
                    makiko::codes::open::ADMINISTRATIVELY_PROHIBITED
                        | makiko::codes::open::CONNECT_FAILED
                ) =>
            {
                milestone(Milestone::TargetRequestSent);
                return Err(TargetFailure(anyhow::anyhow!("SSH target connection refused")).into());
            }
            Err(_) => anyhow::bail!("SSH tunnel open failed"),
        };
        Ok(ProxyStream {
            stream: Box::new(SshStream {
                inner: TunnelStream::new(tunnel, receiver),
                _driver: driver,
            }),
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

#[async_trait]
impl TcpOutbound for SshHandler {
    fn confirms_target_on_open(&self) -> bool {
        true
    }

    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .ssh()
            .ok_or_else(|| anyhow::anyhow!("SSH configuration missing"))?;
        let host = node.host();
        let addr = match host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]:{}", node.port),
            Err(_) => format!("{host}:{}", node.port),
        };
        tokio::time::timeout(connect_timeout, async {
            let tcp = crate::util::connect_proxy(&addr, connect_timeout).await?;
            self.connect(config, tcp, target, target_domain).await
        })
        .await
        .map_err(|_| anyhow::anyhow!("SSH connection timed out"))?
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .ssh()
            .ok_or_else(|| anyhow::anyhow!("SSH configuration missing"))?;
        tokio::time::timeout(
            connect_timeout,
            self.connect(config, tcp, target, target_domain),
        )
        .await
        .map_err(|_| anyhow::anyhow!("SSH connection timed out"))?
    }
}

#[async_trait]
impl ProbeableOutbound for SshHandler {}

struct DriverGuard {
    task: crate::runtime::SharedTask,
    _owner: Arc<crate::runtime::TaskOwner>,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct SshStream {
    inner: TunnelStream,
    _driver: DriverGuard,
}

impl std::fmt::Debug for SshStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshStream").finish_non_exhaustive()
    }
}

fn io_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), "SSH tunnel I/O failed")
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_read(cx, buf)
            .map_err(io_error)
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let buf = &buf[..buf.len().min(MAX_WRITE)];
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(io_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(io_error)
    }
}

async fn load_private_key(path: String, passphrase: String) -> anyhow::Result<makiko::Privkey> {
    let permit = Arc::clone(&KEY_SLOTS)
        .acquire_owned()
        .await
        .map_err(|_| anyhow::anyhow!("SSH private-key loader unavailable"))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    KEY_JOBS
        .spawn_blocking(move || {
            let _permit = permit;
            let result = read_private_key(&path, &passphrase);
            let _ = sender.send(result);
        })
        .ok_or_else(|| anyhow::anyhow!("SSH private-key loader unavailable"))?;
    receiver
        .await
        .map_err(|_| anyhow::anyhow!("SSH private-key loader failed"))?
}

fn read_private_key(path: &str, passphrase: &str) -> anyhow::Result<makiko::Privkey> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| anyhow::anyhow!("SSH private key could not be opened"))?;
    let metadata = file
        .metadata()
        .map_err(|_| anyhow::anyhow!("SSH private key could not be inspected"))?;
    if !metadata.is_file() || metadata.len() > MAX_KEY_BYTES {
        anyhow::bail!("SSH private key must be a regular file of at most 64 KiB");
    }
    let mut bytes = Vec::new();
    file.take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow::anyhow!("SSH private key could not be read"))?;
    if bytes.len() as u64 > MAX_KEY_BYTES {
        anyhow::bail!("SSH private key exceeds 64 KiB");
    }
    let pem = makiko::pem::parse(&bytes)
        .map_err(|_| anyhow::anyhow!("SSH private key format is invalid"))?;
    if pem.tag() != "OPENSSH PRIVATE KEY" {
        anyhow::bail!("SSH requires an OpenSSH private key");
    }
    let mut data = makiko::PacketDecode::new(pem.into_contents().into());
    let parsed = (|| -> makiko::Result<()> {
        if data.get_raw(15)?.as_ref() != b"openssh-key-v1\0" {
            return Err(makiko::Error::Decode("invalid OpenSSH key"));
        }
        let cipher = data.get_string()?;
        let kdf = data.get_string()?;
        let options = data.get_bytes()?;
        match (cipher.as_str(), kdf.as_str()) {
            ("none", "none") if options.is_empty() => Ok(()),
            (_, "bcrypt") if cipher != "none" => {
                let mut options = makiko::PacketDecode::new(options);
                let salt = options.get_bytes()?;
                let rounds = options.get_u32()?;
                if salt.is_empty()
                    || salt.len() > 64
                    || !(1..=MAX_KEY_ROUNDS).contains(&rounds)
                    || options.remaining_len() != 0
                {
                    return Err(makiko::Error::Decode("invalid OpenSSH key KDF"));
                }
                Ok(())
            }
            _ => Err(makiko::Error::Decode("unsupported OpenSSH key KDF")),
        }
    })();
    parsed.map_err(|_| anyhow::anyhow!("SSH private-key encryption parameters are unsupported"))?;
    makiko::keys::decode_pem_privkey(&bytes, passphrase.as_bytes())
        .map_err(|_| anyhow::anyhow!("SSH private key could not be decoded"))
}

#[cfg(test)]
mod tests;
