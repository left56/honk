use honk_config::node::Node;

const PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_PIN: &str = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn password_link(password: &str, pin: &str) -> String {
    format!("ssh://alice:{password}@ssh.example?host_key={pin}#ssh-node")
}

#[test]
fn ssh_password_link_uses_port_22_and_preserves_credentials() {
    let node = Node::from_share_link(&password_link("p%40ss%3Aword", PIN)).unwrap();
    let wire = serde_json::to_value(&node).unwrap();
    assert_eq!(node.protocol().as_str(), "ssh");
    assert_eq!(node.host(), "ssh.example");
    assert_eq!(node.port, 22);
    assert_eq!(wire["username"], "alice");
    assert_eq!(wire["password"], "p@ss:word");
    assert_eq!(wire["ssh_host_key"], PIN);
}

#[test]
fn ssh_private_key_link_and_structured_node_round_trip() {
    let link = format!(
        "ssh://alice@ssh.example:2222?host_key={PIN}&private_key_path=%2Fetc%2Fhonk%2Fid_ed25519&passphrase=p%40ss"
    );
    let node = Node::from_share_link(&link).unwrap();
    let wire = serde_json::to_value(&node).unwrap();
    assert_eq!(node.port, 2222);
    assert_eq!(wire["ssh_host_key"], PIN);
    assert_eq!(wire["ssh_private_key_path"], "/etc/honk/id_ed25519");
    assert_eq!(wire["ssh_private_key_passphrase"], "p@ss");
    assert_eq!(serde_json::from_value::<Node>(wire).unwrap(), node);
}

#[test]
fn ssh_identity_tracks_authentication_and_host_key() {
    let original = Node::from_share_link(&password_link("first", PIN)).unwrap();
    let renamed = Node::from_share_link(&format!(
        "ssh://alice:first@ssh.example:22?host_key={PIN}#another-name"
    ))
    .unwrap();
    let changed_password = Node::from_share_link(&password_link("second", PIN)).unwrap();
    let changed_pin = Node::from_share_link(&password_link("first", OTHER_PIN)).unwrap();
    assert_eq!(original.id, renamed.id);
    assert_ne!(original.id, changed_password.id);
    assert_ne!(original.id, changed_pin.id);
}

#[test]
fn ssh_explicit_insecure_mode_round_trips_and_changes_identity() {
    let node = Node::from_share_link(&password_link("password", "insecure")).unwrap();
    let pinned = Node::from_share_link(&password_link("password", PIN)).unwrap();
    assert_ne!(node.id, pinned.id);
    let wire = serde_json::to_value(&node).unwrap();
    assert_eq!(wire["ssh_host_key"], "insecure");
    assert_eq!(serde_json::from_value::<Node>(wire).unwrap(), node);
    assert!(Node::from_share_link(&password_link("password", "INSECURE")).is_err());
}

#[test]
fn ssh_identity_tracks_private_key_path_and_passphrase() {
    let link = |path: &str, passphrase: &str| {
        format!(
            "ssh://alice@ssh.example?host_key={PIN}&private_key_path={path}&passphrase={passphrase}"
        )
    };
    let original = Node::from_share_link(&link("%2Fkeys%2Fone", "first")).unwrap();
    let other_path = Node::from_share_link(&link("%2Fkeys%2Ftwo", "first")).unwrap();
    let other_passphrase = Node::from_share_link(&link("%2Fkeys%2Fone", "second")).unwrap();
    assert_ne!(original.id, other_path.id);
    assert_ne!(original.id, other_passphrase.id);
    assert!(!format!("{original:?}").contains("first"));
}

#[test]
fn ssh_refuses_missing_ambiguous_or_unsafe_configuration() {
    for link in [
        "ssh://alice:password@ssh.example",
        "ssh://:password@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "ssh://alice:password@ssh.example?host_key=not-a-fingerprint",
        "ssh://alice:password@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&insecure=1",
        "ssh://alice:password@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&private_key_path=%2Ftmp%2Fkey",
        "ssh://alice@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&private_key_path=relative",
        "ssh://alice@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&passphrase=secret",
        "ssh://alice:password@ssh.example?host_key=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&host_key=SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
    ] {
        assert!(Node::from_share_link(link).is_err(), "accepted {link}");
    }
}

#[test]
fn ssh_debug_does_not_reveal_authentication_material() {
    let node = Node::from_share_link(&password_link("private-password", PIN)).unwrap();
    assert!(!format!("{node:?}").contains("private-password"));
}

#[test]
fn ssh_can_start_a_tcp_chain_but_cannot_be_a_later_hop() {
    let ssh = Node::from_share_link(&password_link("password", PIN)).unwrap();
    let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
    assert!(!ssh.supports_tunneled_dial());
    assert!(!ssh.supports_tunneled_udp());
    assert!(Node::chain_from_nodes("via-ssh", &[&ssh, &socks]).is_ok());
    assert!(Node::chain_from_nodes("to-ssh", &[&socks, &ssh]).is_err());
}

#[test]
fn structured_ssh_rejects_incompatible_tls_settings() {
    let node = Node::from_share_link(&password_link("password", PIN)).unwrap();
    let mut wire = serde_json::to_value(node).unwrap();
    wire["skip_cert_verify"] = true.into();
    assert!(serde_json::from_value::<Node>(wire).is_err());
}

#[test]
fn structured_ssh_rejects_incompatible_transport_settings() {
    let node = Node::from_share_link(&password_link("password", PIN)).unwrap();
    for (field, value) in [
        ("ws_path", serde_json::json!("/proxy")),
        ("grpc_service", serde_json::json!("service")),
        ("quic_mtu", serde_json::json!(1200)),
        ("network", serde_json::json!("udp")),
    ] {
        let mut wire = serde_json::to_value(&node).unwrap();
        wire[field] = value;
        assert!(
            serde_json::from_value::<Node>(wire).is_err(),
            "accepted SSH {field}"
        );
    }
}
