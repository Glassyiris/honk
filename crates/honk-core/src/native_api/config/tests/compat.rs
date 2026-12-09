use super::*;
use crate::native_api::config::CompatReport;
use honk_config::parser::{
    SourceAccess, load_indexed_dae_sources, source_edit::compat::CompatProfile,
};

#[tokio::test]
async fn full_valid_gate_and_winning_ids_match_accepted_sources() {
    let fixture = Fixture::new_custom(Access::Admin,false,|_, files| {
        files.get_mut("main.dae").unwrap().push_str("global { utls_imitate: firefox }\n");
        files.insert("editable.dae", "global { utls_imitate: 'SECRET-value-sentinel' }\ngroup { SECRET_name { check_url: 'https://name:SECRET-password@example.test/SECRET-path' } }\n".into());
    }).await;
    let before = fixture.get(CONFIG).await;
    let active = &before["x-honk"]["compatibility"];
    assert_eq!(active["total_count"], 2);
    let editable = source(&before, &fixture.originals["editable.dae"]);
    assert_eq!(
        active["by_source"],
        json!([{"source_id":editable["id"],"skipped_count":1,"partially_applied_count":1,"total_count":2}])
    );
    assert!(!active.to_string().contains("SECRET"));
    let request = |mode: &str, content: &str| {
        fixture.request(Method::POST, VALIDATE).json(&json!({"mode":mode,"sources":[{"id":"main","path":"main.dae","content":content},{"id":"orphan","path":"orphan.dae","content":"global { mptcp: true }"}]}))
    };
    for (mode, content, valid) in [
        ("full", fixture.originals["main.dae"].as_str(), true),
        ("syntax", "global { pprof_port: 0 }", true),
        ("full", "global { nfqueue_enable: INVALID }", false),
    ] {
        let value = ok(request(mode, content).send().await.unwrap()).await;
        assert_eq!(value["valid"], valid, "{value}");
        if mode == "full" && valid {
            assert_eq!(value.pointer("/x-honk/compatibility"), Some(active));
        } else {
            assert!(value.get("x-honk").is_none(), "{value}");
        }
    }
    fixture
        .reject_reloads
        .store(ReloadBehavior::Reject as u8, Ordering::SeqCst);
    let operation = accepted(
        fixture
            .replace(editable, "global { mptcp: true }\n")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        fixture.terminal(&operation).await["error"]["code"],
        "reload_rejected"
    );
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["compatibility"],
        *active
    );
    fixture.shutdown().await;
}

#[test]
fn restart_flags_follow_the_real_effective_value_classifier() {
    let entry = Path::new("/tree/main.dae");
    let load = |text: &str| {
        load_indexed_dae_sources(
            entry,
            &HashMap::from([(entry.to_owned(), Arc::from(text))]),
            SourceAccess::Memory,
            SourceLimits::DEFAULT,
            &mut vec![],
        )
        .unwrap()
    };
    for (before, after, setting) in [
        (
            "global { pprof_port: 0 }",
            "global { pprof_port: 5 }",
            "global.pprof_port",
        ),
        (
            "global { tproxy_port_protect: true }",
            "global { tproxy_port_protect: false }",
            "global.tproxy_port_protect",
        ),
        (
            "global { tproxy_port: 8 }",
            "global { tproxy_port: 9 }",
            "global.tproxy_port",
        ),
        (
            "global { so_mark_from_dae: 17 }",
            "global { so_mark_from_dae: 18 }",
            "global.so_mark_from_dae",
        ),
        (
            "global { log_file: '' }",
            "global { log_file: '/tmp/not-opened' }",
            "global.log_file",
        ),
        (
            "global { shutdown_wait_connections: true }",
            "global { shutdown_wait_connections: false }",
            "global.shutdown_wait_connections",
        ),
        (
            "global { tcp_check_url: a.test, b.test }",
            "global { tcp_check_url: a.test, c.test }",
            "global.tcp_check_url",
        ),
        (
            "global { mptcp: true }",
            "global { mptcp: false }",
            "global.mptcp",
        ),
        (
            "dns { bind: 'udp://127.0.0.1:53' }",
            "dns { bind: 'tcp://127.0.0.1:53' }",
            "dns.bind",
        ),
        (
            "experimental { native_api { listen: '127.0.0.1:1234' } }",
            "experimental { native_api { listen: '127.0.0.1:1235' } }",
            "experimental.native_api.listen",
        ),
        (
            "experimental { clash_api { secret: a } }",
            "experimental { clash_api { secret: b } }",
            "experimental.clash_api.secret",
        ),
    ] {
        let (old, _) = load(before);
        let (new, index) = load(after);
        // The public-to-the-crate policy entry calls restart_required_changes after resolving the log path.
        let files = crate::control::LogFiles {
            effective: crate::resolved_log_file_path(&old.config, None),
            cli_override: None,
        };
        let changes = crate::control::restart_required_fields(
            &old.config,
            &new.config,
            &files,
            &Default::default(),
        );
        let report = CompatReport::new(&index.compatibility, CompatProfile::EmbeddedBareTun)
            .project(&["main"]);
        assert_eq!(report["items"][0]["setting"], setting);
        assert_eq!(
            report["items"][0]["requires_restart_to_change"],
            !changes.is_empty(),
            "{setting}"
        );
    }
    let (old, _) = load("global { udp_check_dns: a.test, 192.0.2.1 }");
    for (last, expected) in [("a.test, 192.0.2.2", true), ("z.test, 192.0.2.1", false)] {
        let (new, index) = load(&format!("global {{ udp_check_dns: {last} }}"));
        let report =
            CompatReport::new(&index.compatibility, CompatProfile::Daemon).project(&["main"]);
        assert_eq!(
            report["items"][0].get("requires_restart_to_change"),
            Some(&Value::Null)
        );
        let fields = crate::control::restart_required_fields(
            &old.config,
            &new.config,
            &Default::default(),
            &Default::default(),
        );
        assert_eq!(!fields.is_empty(), expected);
    }
}

#[test]
fn wire_counts_and_privacy_survive_truncation() {
    for n in [128, 129] {
        let groups=(0..n).map(|i|format!("private_name_{i} {{ check_url: 'https://private_user:private_pwd@private_host/private_path' }}\n")).collect::<String>();
        let entry = Path::new("/private_directory/private_file.dae");
        let (_, index) = load_indexed_dae_sources(
            entry,
            &HashMap::from([(entry.to_owned(), Arc::from(format!("group {{\n{groups}}}")))]),
            SourceAccess::Memory,
            SourceLimits::DEFAULT,
            &mut vec![],
        )
        .unwrap();
        let report =
            CompatReport::new(&index.compatibility, CompatProfile::Daemon).project(&["id-1"]);
        assert_eq!(report["items"].as_array().unwrap().len(), 128);
        assert_eq!(report["truncated"], n > 128);
        assert_eq!(report["total_count"], n);
        assert_eq!(report["by_source"][0]["total_count"], n);
        assert!(!report.to_string().contains("private_"));
    }
}
