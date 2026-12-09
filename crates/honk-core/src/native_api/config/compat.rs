use super::*;
use honk_config::parser::source_edit::compat::{
    CompatFacts, CompatProfile, CompatReport as Analysis, MAX_COMPAT_ITEMS,
};
use honk_config::parser::{LoadedConfig, SourceAccess, load_indexed_dae_sources};
use std::sync::LazyLock;

impl From<crate::native_api::AdmissionProfile> for CompatProfile {
    fn from(profile: crate::native_api::AdmissionProfile) -> Self {
        use crate::native_api::AdmissionProfile;
        match profile {
            AdmissionProfile::Daemon => Self::Daemon,
            #[cfg(all(feature = "embedded", packet_datapath))]
            AdmissionProfile::EmbeddedBareTun => Self::EmbeddedBareTun,
        }
    }
}

// Exercise the real effective-value classifier once. This is a set of distinct inputs,
// not a second list of which settings require a restart.
static RESTART_PATHS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let current = Config::default();
    let mut candidate = current.clone();
    let g = &mut candidate.global;
    g.tproxy_port ^= 1;
    g.tproxy_port_protect ^= true;
    g.pprof_port ^= 1;
    g.so_mark_from_dae ^= 1;
    g.auto_config_kernel_parameter ^= true;
    g.disable_waiting_network ^= true;
    g.shutdown_wait_connections ^= true;
    g.allow_insecure ^= true;
    g.sniffing_timeout_ms ^= 1;
    g.tls_fragment ^= true;
    g.mptcp ^= true;
    for s in [
        &mut g.tls_fragment_interval,
        &mut g.tls_fragment_length,
        &mut g.bandwidth_max_tx,
        &mut g.bandwidth_max_rx,
        &mut g.fallback_resolver,
        &mut g.utls_imitate,
    ] {
        s.push('x');
    }
    g.log_file = "/compat-log".into();
    candidate.dns.bind = "127.0.0.1:5353".into();
    candidate.datapath = Some(honk_config::datapath::DatapathConfig {
        backend: honk_config::datapath::Backend::Tun,
        ..Default::default()
    });
    candidate.experimental.native_api.enabled ^= true;
    let clash = &mut candidate.experimental.clash_api;
    for s in [
        &mut clash.external_controller,
        &mut clash.external_ui,
        &mut clash.external_ui_download_url,
        &mut clash.external_ui_download_detour,
        &mut clash.secret,
        &mut clash.default_mode,
    ] {
        s.push('x');
    }
    crate::control::restart_required_fields(
        &current,
        &candidate,
        &Default::default(),
        &Default::default(),
    )
    .into_iter()
    .map(|field| field.path)
    .collect()
});

fn restart(setting: &str) -> Option<bool> {
    match setting {
        // Only the ignored suffix is being reported. Changing the selected target can require a restart.
        "global.tcp_check_url" => Some(false),
        "global.udp_check_dns" => None,
        _ => Some(RESTART_PATHS.iter().any(|path| {
            setting == *path
                || setting
                    .strip_prefix(path)
                    .is_some_and(|suffix| suffix.starts_with('.'))
        })),
    }
}

#[derive(Debug)]
pub(crate) struct CompatReport {
    analysis: Analysis,
    restart: Vec<Option<bool>>,
}

impl CompatReport {
    pub(crate) fn new(facts: &CompatFacts, profile: CompatProfile) -> Self {
        let analysis = facts.report(profile);
        let restart = analysis
            .items
            .iter()
            .map(|row| restart(row.setting))
            .collect();
        Self { analysis, restart }
    }

    pub(super) fn project(&self, ids: &[&str]) -> Value {
        let report = &self.analysis;
        let counts = &report.counts;
        let by_source: Vec<_> = report.by_source.iter().map(|(&i,c)| json!({"source_id":ids[i],"total_count":c.total(),"skipped_count":c.skipped_count,"partially_applied_count":c.partially_applied_count})).collect();
        let items: Vec<_> = report.items.iter().zip(&self.restart).map(|(item,restart)| json!({"setting":item.setting,"effect":item.effect,"code":item.code,"message":item.message,"requires_restart_to_change":restart,"source_id":ids[item.source_index],"line":item.span.start_line,"column":item.span.start_column,"span":item.span})).collect();
        json!({"total_count":counts.total(),"skipped_count":counts.skipped_count,"partially_applied_count":counts.partially_applied_count,"truncated":counts.total()>MAX_COMPAT_ITEMS,"max_items":MAX_COMPAT_ITEMS,"by_source":by_source,"items":items})
    }
}

pub(super) fn validation(
    response: &mut Value,
    mode: &str,
    valid: bool,
    report: Option<&CompatReport>,
    sources: &[SourceSnapshot],
    ids: &HashMap<PathBuf, String>,
    accepted: Option<&Accepted>,
) {
    if mode != "full" || !valid {
        return;
    }
    let report = report.expect("successful full validation indexed its source tree");
    // Submitted IDs win. For implicitly loaded files reuse the accepted ID, unless the
    // request claimed it elsewhere. Newly discovered files get a request-local opaque ID.
    let mut used: HashSet<&str> = ids.values().map(String::as_str).collect();
    let mut resolved: Vec<Option<&str>> = sources
        .iter()
        .map(|s| {
            ids.get(&s.path).map(String::as_str).or_else(|| {
                let id = accepted?.ids.get(&s.path)?.as_str();
                used.insert(id).then_some(id)
            })
        })
        .collect();
    let mut serial = 0;
    let generated: Vec<_> = (0..resolved.iter().filter(|s| s.is_none()).count())
        .map(|_| {
            loop {
                serial += 1;
                let candidate = format!("included-{serial}");
                if !used.contains(candidate.as_str()) {
                    break candidate;
                }
            }
        })
        .collect();
    for (missing, id) in resolved.iter_mut().filter(|s| s.is_none()).zip(&generated) {
        *missing = Some(id);
    }
    response["x-honk"] = json!({"compatibility":report.project(&resolved.into_iter().flatten().collect::<Vec<_>>())});
}

/// Dry runs need the included documents' index as well as the decoded configuration.
pub(super) fn load_candidate(
    store: &SourceStore,
    mut overlay: HashMap<PathBuf, Arc<str>>,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<(LoadedConfig, SourceIndex), honk_config::error::DetailedConfigError> {
    let access = match store {
        SourceStore::File(_) => SourceAccess::File,
        SourceStore::Db(db) => {
            let unavailable = || {
                honk_config::error::DetailedConfigError::new(
                    honk_config::error::ErrorCategory::Io(std::io::ErrorKind::Other),
                    "config-store-unavailable",
                    honk_config::diagnostic::DiagnosticSources::new(None).root(),
                    honk_config::diagnostic::SettingPath::new("config"),
                    "configuration store is unavailable",
                )
            };
            let head = db.head().ok().flatten().ok_or_else(unavailable)?;
            let (_, files) = db
                .revision_detail(head)
                .ok()
                .flatten()
                .ok_or_else(unavailable)?;
            let root = db.entry().parent().expect("database entry is confined");
            for file in files {
                overlay
                    .entry(root.join(file.name))
                    .or_insert_with(|| Arc::from(file.content));
            }
            SourceAccess::Memory
        }
    };
    let (mut loaded, index) = load_indexed_dae_sources(
        store.entry(),
        &overlay,
        access,
        SourceLimits::DEFAULT,
        diagnostics,
    )?;
    if let SourceStore::Db(db) = store {
        let secrets = db.listener_secrets();
        loaded.config.experimental.native_api.secret = secrets.native_api;
        loaded.config.experimental.clash_api.secret = secrets.clash_api;
    }
    Ok((loaded, index))
}
