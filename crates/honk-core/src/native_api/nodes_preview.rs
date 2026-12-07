//! Parse share links without installing nodes, opening sockets or logging submitted text.

use axum::{
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use honk_config::node::{Node, OutboundConfig};
use serde::{Deserialize, Serialize};

use super::{ApiError, ErrorCode, body, config, secrets::ListenerSecrets};

pub(crate) const PATH: &str = "/api/v1/x-honk/nodes/preview";
pub(super) const MAX_PREVIEW_LINES: usize = 1024;
const WARNINGS_PER_LINE: usize = 8;
const MAX_WARNINGS: usize = 128;
const MAX_NAME_BYTES: usize = 128;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    text: String,
}

#[derive(Serialize)]
struct Importable {
    line: usize,
    name: String,
    protocol: &'static str,
    warnings: Vec<&'static str>,
}
#[derive(Serialize)]
struct Skipped {
    line: usize,
    code: &'static str,
}
#[derive(Default, Serialize)]
struct Preview {
    importable: Vec<Importable>,
    skipped: Vec<Skipped>,
    importable_count: usize,
    skipped_count: usize,
    warnings_truncated: bool,
}

fn safe_name(node: &Node, ordinal: usize, secrets: &ListenerSecrets) -> String {
    let masked = secrets.mask_borrowed(&node.name);
    let name = masked.trim();
    let credentials = match &node.outbound {
        OutboundConfig::Shadowsocks(o) => [o.password.as_deref(), None],
        OutboundConfig::Trojan(o) => [o.password.as_deref(), None],
        OutboundConfig::Vmess(o) => [o.uuid.as_deref(), None],
        OutboundConfig::Vless(o) => [o.uuid.as_deref(), None],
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
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || masked.chars().any(char::is_control)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
        || name.split_whitespace().any(|word| {
            word.is_ascii() && (word.len() >= 32 || super::geodata::looks_like_token(word))
        })
        || credentials
            .into_iter()
            .flatten()
            .any(|secret| !secret.is_empty() && name.contains(secret))
    {
        format!("{}-{ordinal}", node.protocol().as_str())
    } else {
        name.to_owned()
    }
}

fn preview(text: &str, secrets: &ListenerSecrets) -> Result<Preview, ApiError> {
    let mut result = Preview::default();
    let mut remaining = MAX_WARNINGS;
    for (index, text) in text.lines().enumerate() {
        if index >= MAX_PREVIEW_LINES {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::UnsupportedValue,
                "Preview exceeds the physical line limit",
                None,
            ));
        }
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let line = index + 1;
        let mut warnings = Vec::new();
        let mut truncated = false;
        match Node::from_share_link_with_detailed_diagnostics_emit(text, &mut |notice| {
            if warnings.len() < WARNINGS_PER_LINE.min(remaining) {
                warnings.push(notice.code);
            } else {
                truncated = true;
            }
        }) {
            Ok(node) => {
                remaining -= warnings.len();
                result.warnings_truncated |= truncated;
                result.importable.push(Importable {
                    line,
                    name: safe_name(&node, line, secrets),
                    protocol: node.protocol().as_str(),
                    warnings,
                });
            }
            Err(error) => result.skipped.push(Skipped {
                line,
                code: error.diagnostic.code,
            }),
        }
    }
    result.importable_count = result.importable.len();
    result.skipped_count = result.skipped.len();
    Ok(result)
}

pub(crate) async fn serve(
    request: Request,
    secrets: &ListenerSecrets,
) -> Result<Response, ApiError> {
    config::json_type(&request)?;
    let bytes = body::buffered(request.into_body()).await;
    let input: Input = body::decode(&bytes, || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Invalid node preview request",
            None,
        )
    })?;
    let bytes = serde_json::to_vec(&preview(&input.text, secrets)?)
        .expect("preview contains only JSON scalars and arrays");
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Preview exceeds the response byte limit",
            None,
        ));
    }
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response())
}
