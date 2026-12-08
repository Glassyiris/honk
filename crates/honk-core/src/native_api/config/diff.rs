//! An offline comparison of two assembled configurations, never a serialization of either one.

use super::{Config, ListenerSecrets, SourceSnapshot};
use honk_config::{group::Group, node::OutboundConfig};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;
mod rules;

const MAX_ITEMS: usize = 64;
const MAX_NAME_BYTES: usize = 128;

struct Labels<'a> {
    active: &'a ListenerSecrets,
    candidate: ListenerSecrets,
    credentials: Option<aho_corasick::AhoCorasick>,
}

impl Labels<'_> {
    fn name(&self, text: &str) -> String {
        if text.len() > MAX_NAME_BYTES
            || text.chars().any(char::is_control)
            || text.contains("://")
            || text
                .split(|c: char| !(c.is_ascii_alphanumeric() || "+/_=-".contains(c)))
                .any(|token| token.len() >= 32)
            || self.credentials.as_ref().is_none_or(|m| m.is_match(text))
        {
            return "<redacted>".into();
        }
        // Match against the original spelling in both snapshots: masking one secret first
        // could expose part of an overlapping value from the other snapshot.
        let masked = self.active.mask_borrowed(text);
        let name = if self.candidate.contains(text) {
            if masked.as_ref() != text {
                return "<redacted>".into();
            }
            self.candidate.mask(text).0
        } else {
            masked.into_owned()
        };
        if name.len() <= MAX_NAME_BYTES {
            name
        } else {
            "<redacted>".into()
        }
    }
}

fn credential_patterns(configs: [&Config; 2]) -> Option<aho_corasick::AhoCorasick> {
    let mut values = HashSet::new();
    for c in configs {
        values.extend(c.subscriptions.iter().map(|s| s.url.as_str()));
        values.extend(c.dns.upstream.iter().map(|u| u.address.as_str()));
        for n in &c.nodes {
            let pair = match &n.outbound {
                OutboundConfig::Shadowsocks(o) => [o.password.as_deref(), None],
                OutboundConfig::Trojan(o) => [o.password.as_deref(), None],
                OutboundConfig::Vmess(o) => [o.uuid.as_deref(), None],
                OutboundConfig::Vless(o) => [o.uuid.as_deref(), o.encryption.as_deref()],
                OutboundConfig::Socks5(o) => [o.username.as_deref(), o.password.as_deref()],
                OutboundConfig::Hysteria2(o) => [o.auth.as_deref(), o.obfs.as_deref()],
                OutboundConfig::Tuic(o) => [o.uuid.as_deref(), o.password.as_deref()],
                OutboundConfig::Juicity(o) => [o.uuid.as_deref(), o.password.as_deref()],
                OutboundConfig::AnyTls(o) => [o.password.as_deref(), None],
                OutboundConfig::WireGuard(_)
                | OutboundConfig::Direct
                | OutboundConfig::Block
                | OutboundConfig::Chain(_) => [None, None],
            };
            values.extend(pair.into_iter().flatten());
            if let Some(tls) = n.tls() {
                values.extend(
                    [
                        tls.reality_public_key.as_deref(),
                        tls.reality_short_id.as_deref(),
                        tls.ech_config.as_deref(),
                        tls.pin_sha256.as_deref(),
                    ]
                    .into_iter()
                    .flatten(),
                );
            }
        }
    }
    values.retain(|s| !s.is_empty() && s.len() <= MAX_NAME_BYTES);
    aho_corasick::AhoCorasick::new(values).ok()
}

#[derive(Default, Serialize)]
struct Changes {
    added_count: usize,
    removed_count: usize,
    changed_count: usize,
    items: Vec<NamedItem>,
    truncated: bool,
}

impl Changes {
    fn changed(&self) -> bool {
        self.added_count + self.removed_count + self.changed_count != 0
    }
    fn item(&mut self, value: impl FnOnce() -> NamedItem) {
        if self.items.len() < MAX_ITEMS {
            self.items.push(value());
        } else {
            self.truncated = true;
        }
    }
}

#[derive(Serialize)]
struct NamedItem {
    kind: &'static str,
    name: String,
}

type Named<'a, T> = BTreeMap<&'a str, T>;

fn named<T>(
    before: Named<'_, T>,
    mut after: Named<'_, T>,
    equal: impl Fn(&T, &T) -> bool,
    labels: &Labels<'_>,
) -> Changes {
    let mut result = Changes::default();
    for (name, old) in before {
        let kind = match after.remove(name) {
            Some(new) if equal(&old, &new) => continue,
            Some(_) => {
                result.changed_count += 1;
                "changed"
            }
            None => {
                result.removed_count += 1;
                "removed"
            }
        };
        result.item(|| NamedItem {
            kind,
            name: labels.name(name),
        });
    }
    for name in after.keys() {
        result.added_count += 1;
        result.item(|| NamedItem {
            kind: "added",
            name: labels.name(name),
        });
    }
    result
}

// Several nodes or providers may have the same display name.
type NodeKey<'a> = (Uuid, Option<u32>, &'a [String], Option<&'a [String]>);
fn nodes(c: &Config) -> Named<'_, Vec<NodeKey<'_>>> {
    let mut names: Named<'_, Vec<_>> = BTreeMap::new();
    for n in c
        .nodes
        .iter()
        .filter(|n| super::super::catalog::is_inline_node(n))
    {
        names.entry(&n.name).or_default().push((
            n.derive_id(),
            n.mark,
            n.tags.as_slice(),
            n.chain_hops(),
        ));
    }
    names
}

fn providers(c: &Config) -> Named<'_, Vec<Vec<u8>>> {
    let mut names: Named<'_, Vec<_>> = BTreeMap::new();
    for s in &c.subscriptions {
        let key = serde_json::to_vec(&(
            &s.url,
            s.sub_type,
            &s.user_agent,
            &s.headers,
            s.update_interval,
            s.enabled,
            s.cache,
            &s.download_detour,
        ))
        .expect("subscription fetch options serialize");
        names.entry(&s.name).or_default().push(key);
    }
    names
}

fn occurrences<K: Ord>(
    before: Named<'_, Vec<K>>,
    mut after: Named<'_, Vec<K>>,
    labels: &Labels<'_>,
) -> Changes {
    let mut result = Changes::default();
    let mut emit = |name: &str, added: usize, removed: usize, changed: usize| {
        result.added_count += added;
        result.removed_count += removed;
        result.changed_count += changed;
        for (kind, n) in [("changed", changed), ("removed", removed), ("added", added)] {
            let limit = n.min(MAX_ITEMS - result.items.len());
            result.truncated |= limit < n;
            for _ in 0..limit {
                result.items.push(NamedItem {
                    kind,
                    name: labels.name(name),
                });
            }
        }
    };
    for (name, mut old) in before {
        let mut new = after.remove(name).unwrap_or_default();
        old.sort_unstable();
        new.sort_unstable();
        let (mut i, mut j, mut same) = (0, 0, 0);
        while i < old.len() && j < new.len() {
            match old[i].cmp(&new[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                    same += 1;
                }
            }
        }
        emit(
            name,
            new.len().saturating_sub(old.len()),
            old.len().saturating_sub(new.len()),
            old.len().min(new.len()) - same,
        );
    }
    for (name, new) in after {
        emit(name, new.len(), 0, 0);
    }
    result
}

fn filters_equal(a: &[String], b: &[String]) -> bool {
    use honk_config::{
        diagnostic::DiagnosticSources,
        parser::lexer::{Source, TokenKind},
    };
    fn normalized(filter: &str) -> String {
        let source = Source::new(filter, DiagnosticSources::new(None).root());
        let tokens = source.tokenize(&mut Vec::new());
        let mut result = String::with_capacity(filter.len());
        let mut whitespace = "";
        for t in tokens {
            let raw = source.raw(t.span);
            match t.kind {
                TokenKind::Comment => break,
                TokenKind::Whitespace | TokenKind::Newline => whitespace = raw,
                _ => {
                    if !result.ends_with(['(', ',', ':', '!', '&'])
                        && !raw.starts_with([')', ',', '&'])
                    {
                        result.push_str(whitespace);
                    }
                    result.push_str(raw);
                    whitespace = "";
                }
            }
        }
        result
    }
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a == b || normalized(a) == normalized(b))
}

fn groups_equal(a: &Group, b: &Group, a_ids: &HashSet<Uuid>, b_ids: &HashSet<Uuid>) -> bool {
    a.policy == b.policy
        && a.icon == b.icon
        && a.groups == b.groups
        && a.default == b.default
        && a.final_outbound == b.final_outbound
        && a.exit == b.exit
        && a.check_url == b.check_url
        && a.check_interval == b.check_interval
        && a.tolerance == b.tolerance
        && a.idle_timeout == b.idle_timeout
        && a.interrupt_connections == b.interrupt_connections
        && a.own == b.own
        && filters_equal(&a.filters, &b.filters)
        && a.nodes
            .iter()
            .filter(|id| a_ids.contains(*id))
            .eq(b.nodes.iter().filter(|id| b_ids.contains(*id)))
}

pub(super) fn compare(
    before: &Config,
    after: &Config,
    active_secrets: &ListenerSecrets,
    sources: &[SourceSnapshot],
    generation: &str,
    revision: Option<&str>,
) -> Value {
    let labels = Labels {
        active: active_secrets,
        candidate: ListenerSecrets::new(sources, &after.experimental.native_api.secret)
            .with_config(after),
        credentials: credential_patterns([before, after]),
    };
    let nodes = occurrences(nodes(before), nodes(after), &labels);
    let static_ids = |c: &Config| {
        c.nodes
            .iter()
            .filter(|n| n.subscription_id.is_none())
            .map(|n| n.id)
            .collect::<HashSet<_>>()
    };
    let ids_a = static_ids(before);
    let ids_b = static_ids(after);
    fn group_map(c: &Config) -> Named<'_, &Group> {
        c.groups.iter().map(|g| (g.name.as_str(), g)).collect()
    }
    fn upstream_map(c: &Config) -> Named<'_, &honk_config::dns::DnsUpstream> {
        c.dns
            .upstream
            .iter()
            .map(|u| (u.name.as_str(), u))
            .collect()
    }
    let groups = named(
        group_map(before),
        group_map(after),
        |a, b| groups_equal(a, b, &ids_a, &ids_b),
        &labels,
    );
    let providers = occurrences(providers(before), providers(after), &labels);
    let dns_upstreams = named(
        upstream_map(before),
        upstream_map(after),
        |a, b| a == b,
        &labels,
    );
    let routing = rules::traffic(&before.routing, &after.routing);
    let dns_request = rules::request(
        &before.dns.routing.effective_request(),
        &after.dns.routing.effective_request(),
    );
    let dns_response = rules::response(&before.dns.routing.response, &after.dns.routing.response);
    let global = before.global != after.global;
    let datapath = before.datapath != after.datapath;
    let assets = before.assets != after.assets;
    let changed = nodes.changed()
        || groups.changed()
        || providers.changed()
        || dns_upstreams.changed()
        || routing.changed
        || dns_request.changed
        || dns_response.changed
        || global
        || datapath
        || assets;
    let truncated = nodes.truncated
        || groups.truncated
        || providers.truncated
        || dns_upstreams.truncated
        || routing.truncated
        || dns_request.truncated
        || dns_response.truncated;
    json!({"base_generation_id":generation,"base_revision":revision,"changed":changed,"truncated":truncated,"nodes":nodes,"groups":groups,"providers":providers,"dns_upstreams":dns_upstreams,"routing":routing,"dns_request":dns_request,"dns_response":dns_response,"global":{"changed":global},"datapath":{"changed":datapath},"assets":{"changed":assets}})
}
