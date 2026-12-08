use super::*;
use honk_config::node::OutboundConfig;
use honk_config::types::NodeProtocol;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TEST_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn node(config: SshConfig) -> Node {
    Node {
        outbound: OutboundConfig::Ssh(config),
        ..Node::default()
    }
}

fn password_config(pin: &str, password: &str) -> SshConfig {
    SshConfig {
        username: Some("honk-test".into()),
        password: Some(password.into()),
        host_key: Some(pin.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn registry_declares_only_direct_tcp_for_ssh() {
    let registry = crate::proxy::ProxyRegistry::default_resolver().unwrap();
    let entry = registry.find(NodeProtocol::Ssh).unwrap();
    let node = node(password_config(TEST_PIN, "secret"));
    assert!(!(entry.descriptor.supports_udp)(&node));
    assert!(!(entry.descriptor.pool_ready_streams)(&node));
    assert!(!(entry.descriptor.pool_bare_tcp)(&node));
    assert!(entry.packet.is_none());
    assert!(!registry.has_shared_source(NodeProtocol::Ssh));
    assert!(!node.supports_tunneled_dial());
    assert!(!node.supports_tunneled_udp());
}

#[tokio::test]
async fn cancelling_handshake_closes_the_physical_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let node = node(password_config(TEST_PIN, "secret"));
    let task = tokio::spawn(async move {
        SshHandler::new()
            .dial_with_tcp(
                &node,
                "127.0.0.1:1234".parse().unwrap(),
                None,
                tcp,
                Duration::from_secs(30),
            )
            .await
    });

    let mut identification = [0; 4];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut identification))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&identification, b"SSH-");
    task.abort();
    let _ = task.await;
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
    })
    .await
    .expect("cancelled SSH handshake left its socket open");
}

#[tokio::test]
async fn handshake_timeout_closes_the_physical_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let node = node(password_config(TEST_PIN, "secret"));
    let error = SshHandler::new()
        .dial_with_tcp(
            &node,
            "127.0.0.1:1234".parse().unwrap(),
            None,
            tcp,
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("timed out"));
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
    })
    .await
    .expect("timed-out SSH handshake left its socket open");
}

#[test]
fn private_key_loader_rejects_large_files_and_excessive_kdf_cost() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![b'x'; MAX_KEY_BYTES as usize + 1]).unwrap();
    let error = read_private_key(file.path().to_str().unwrap(), "secret")
        .err()
        .expect("invalid private key must be rejected");
    assert!(!error.to_string().contains("secret"));

    let mut options = makiko::PacketEncode::new();
    options.put_bytes(b"salt");
    options.put_u32(MAX_KEY_ROUNDS + 1);
    let mut key = makiko::PacketEncode::new();
    key.put_raw(b"openssh-key-v1\0");
    key.put_str("aes256-ctr");
    key.put_str("bcrypt");
    key.put_bytes(&options.finish());
    let pem = makiko::pem::Pem::new("OPENSSH PRIVATE KEY", key.finish().to_vec());
    std::fs::write(file.path(), makiko::pem::encode(&pem)).unwrap();
    let error = read_private_key(file.path().to_str().unwrap(), "secret")
        .err()
        .expect("invalid private key must be rejected");
    assert!(error.to_string().contains("encryption parameters"));
}

// Run explicitly against an isolated OpenSSH server with a short RekeyLimit:
// HONK_SSH_TEST_ADDR, HONK_SSH_TEST_PIN, HONK_SSH_TEST_USER,
// HONK_SSH_TEST_PASSWORD and HONK_SSH_TEST_KEY must be set.
#[tokio::test]
#[ignore = "requires the isolated OpenSSH interoperability fixture"]
async fn openssh_interoperability_password_key_rekey_and_half_close() {
    let addr: SocketAddr = std::env::var("HONK_SSH_TEST_ADDR")
        .unwrap()
        .parse()
        .unwrap();
    let pin = std::env::var("HONK_SSH_TEST_PIN").unwrap();
    let username = std::env::var("HONK_SSH_TEST_USER").unwrap();
    let password = std::env::var("HONK_SSH_TEST_PASSWORD").unwrap();
    let key = std::env::var("HONK_SSH_TEST_KEY").unwrap();
    let passphrase = std::env::var("HONK_SSH_TEST_KEY_PASSPHRASE").ok();
    let mut password_auth = password_config(&pin, &password);
    password_auth.username = Some(username.clone());
    let key_auth = SshConfig {
        username: Some(username),
        private_key_path: Some(key),
        private_key_passphrase: passphrase,
        host_key: Some(pin),
        ..Default::default()
    };

    let insecure_auth = SshConfig {
        host_key: Some("insecure".into()),
        ..password_auth.clone()
    };

    for config in [password_auth, key_auth, insecure_auth] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let payload = vec![0x5a; 2 * 1024 * 1024];
        let echo = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = SshHandler::new()
            .dial_with_tcp(
                &node(config),
                target,
                Some("localhost"),
                tcp,
                Duration::from_secs(15),
            )
            .await
            .unwrap()
            .stream;
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
        echo.await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires the isolated OpenSSH interoperability fixture"]
async fn openssh_rejects_bad_pin_authentication_and_target() {
    let addr: SocketAddr = std::env::var("HONK_SSH_TEST_ADDR")
        .unwrap()
        .parse()
        .unwrap();
    let pin = std::env::var("HONK_SSH_TEST_PIN").unwrap();
    let username = std::env::var("HONK_SSH_TEST_USER").unwrap();
    let password = std::env::var("HONK_SSH_TEST_PASSWORD").unwrap();
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable = target_listener.local_addr().unwrap();
    drop(target_listener);
    let mut valid = password_config(&pin, &password);
    valid.username = Some(username);

    for (config, target_refusal) in [
        (
            SshConfig {
                host_key: Some(TEST_PIN.into()),
                ..valid.clone()
            },
            false,
        ),
        (
            SshConfig {
                password: Some("incorrect-test-password".into()),
                ..valid.clone()
            },
            false,
        ),
        (valid, true),
    ] {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let error = SshHandler::new()
            .dial_with_tcp(
                &node(config),
                unavailable,
                None,
                tcp,
                Duration::from_secs(15),
            )
            .await
            .unwrap_err();
        assert_eq!(crate::proxy::target_failure(&error), target_refusal);
        assert!(!format!("{error:#}").contains(&password));
    }
}
