//! Config validation tests.

use crate::config::*;

#[test]
fn empty_interfaces_rejected() {
    let config = ReticulumTransportConfig::default();
    assert!(config.validate().is_err());
}

#[test]
fn valid_config_accepted() {
    let config = ReticulumTransportConfig {
        interfaces: vec![ReticulumInterfaceConfig::TcpClient {
            target: "127.0.0.1:4242".to_string(),
        }],
        ..Default::default()
    };
    assert!(config.validate().is_ok());
}

#[test]
fn max_frame_bytes_too_large() {
    let config = ReticulumTransportConfig {
        interfaces: vec![ReticulumInterfaceConfig::TcpClient {
            target: "127.0.0.1:4242".to_string(),
        }],
        max_frame_bytes: 17 * 1024 * 1024,
        ..Default::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn identity_path_missing_parent() {
    let config = ReticulumTransportConfig {
        interfaces: vec![ReticulumInterfaceConfig::TcpClient {
            target: "127.0.0.1:4242".to_string(),
        }],
        identity_path: Some(std::path::PathBuf::from(
            "/nonexistent/path/identity",
        )),
        ..Default::default()
    };
    assert!(config.validate().is_err());
}

/// A config written before `broadcast` moved from Beechat's
/// `TransportConfig` to its UDP interfaces still parses, and the value
/// reaches the UDP interface builder.
#[test]
fn old_config_with_broadcast_still_parses() {
    let yaml = r#"
interfaces:
  - type: udp
    bind: "0.0.0.0:4242"
    group: "10.0.0.2:4242"
  - type: udp
    bind: "0.0.0.0:0"
    group: "224.0.0.224:4243"
beechat:
  broadcast: true
"#;
    let config: ReticulumTransportConfig = yaml_serde::from_str(yaml).unwrap();
    assert_eq!(config.beechat.broadcast, Some(true));
    config.validate().unwrap();

    #[cfg(feature = "backend-beechat")]
    {
        let plans: Vec<_> = config
            .interfaces
            .iter()
            .map(|iface| match iface {
                ReticulumInterfaceConfig::Udp { bind, group } => {
                    crate::backend_beechat::plan_udp_interface(
                        bind,
                        group.as_deref(),
                        &config.beechat,
                    )
                }
                other => panic!("unexpected interface {other:?}"),
            })
            .collect();
        assert!(!plans[0].multicast);
        assert!(plans[1].multicast);
        assert!(plans.iter().all(|p| p.broadcast), "{plans:?}");
    }
}

/// `lxmf.transportEnabled` parses and reaches the LXMF-rs transport.
#[test]
fn lxmf_transport_enabled_parses() {
    let yaml = r#"
interfaces:
  - type: tcpServer
    bind: "127.0.0.1:4242"
lxmf:
  transportEnabled: true
"#;
    let config: ReticulumTransportConfig = yaml_serde::from_str(yaml).unwrap();
    assert_eq!(config.lxmf.transport_enabled, Some(true));
    config.validate().unwrap();
}

/// A config written before the `lxmf` section existed still parses,
/// and leaves the LXMF-rs default in place.
#[test]
fn config_without_lxmf_section_parses() {
    let yaml = r#"
interfaces:
  - type: tcpClient
    target: "127.0.0.1:4242"
beechat:
  retransmit: true
"#;
    let config: ReticulumTransportConfig = yaml_serde::from_str(yaml).unwrap();
    assert_eq!(config.lxmf, ReticulumLxmfConfig::default());
    assert_eq!(config.lxmf.transport_enabled, None);
    config.validate().unwrap();
}

/// The `lxmf.transport_enabled` value reaches the LXMF-rs `Transport`,
/// and `None` keeps the LXMF-rs default (off).
#[cfg(all(feature = "backend-lxmf", not(feature = "backend-beechat")))]
#[tokio::test]
async fn lxmf_transport_enabled_reaches_transport() {
    use rand_core::OsRng;
    use rns_transport::identity::PrivateIdentity;

    async fn enabled(value: Option<bool>) -> bool {
        let config = ReticulumTransportConfig {
            lxmf: ReticulumLxmfConfig {
                transport_enabled: value,
            },
            ..Default::default()
        };
        let identity = PrivateIdentity::new_from_rand(OsRng);
        let tc =
            crate::backend_lxmf::build_transport_config(&config, &identity);
        rns_transport::transport::Transport::new(tc)
            .transport_enabled()
            .await
    }

    assert!(enabled(Some(true)).await);
    assert!(!enabled(Some(false)).await);
    assert!(!enabled(None).await);
}
