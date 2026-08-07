//! The server configuration file.
//!
//! ```toml
//! [forward.admin-http]
//! target = "192.168.0.2:3249"
//! info = "System controller"
//!
//! [client.alice]
//! token = "<client pairing token>"
//! allow = ["admin-http"]
//! ```
//!
//! A client is identified by its pairing token, which is the public half of the key it signs
//! connection proofs with and has nothing to do with its ephemeral transport endpoint key.

use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::Path,
    str::FromStr,
};

use am_proto::{AdvertisedForward, MAX_FORWARD_INFO_LEN, encode_forwards, valid_forward_name};
use iroh::EndpointId;
use n0_error::{AnyError, StdResultExt, bail_any};
use toml_spanner::{Arena, Context, Error, Failed, FromToml, Item, Span, Spanned, Value};

use crate::config_diagnostics;

/// A parsed configuration file.
#[derive(Debug)]
pub struct Config {
    /// The named forwards clients may ask for.
    pub forwards: BTreeMap<String, Forward>,
    /// The clients allowed to connect.
    pub clients: Vec<Client>,
    /// Problems that do not stop the server starting, ready to log.
    pub warnings: Vec<String>,
}
/// One authorised client.
#[derive(Debug)]
pub struct Client {
    /// The name of its `[client.<name>]` section.
    pub name: String,
    /// The public half of the pairing key it signs connection proofs with.
    pub pairing_key: EndpointId,
    /// The normalized forward-name policy. Missing and empty lists both deny every forward.
    pub allow: Allow,
}

/// A fail-closed client authorization policy.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Allow {
    /// Every present and future forward.
    All,
    /// Only these sorted forward names.
    Names(Vec<String>),
}

/// One backend offered under a public name.
#[derive(Debug)]
pub struct Forward {
    /// Backend address reached through this forward.
    pub target: SocketAddr,
    /// Human-readable description, empty when omitted.
    pub info: String,
}

/// Reads and parses a configuration file.
///
/// # Errors
///
/// Returns every parse error found as an annotated source snippet.
pub fn load(path: &Path) -> Result<Config, AnyError> {
    let source = std::fs::read_to_string(path).with_std_context(|_| format!("reading {}", path.display()))?;
    parse(&source, path)
}

/// Parses a configuration file already held in memory, reporting positions against `path`.
///
/// # Errors
///
/// Returns every parse error found as an annotated source snippet.
pub fn parse(source: &str, path: &Path) -> Result<Config, AnyError> {
    let arena = Arena::new();
    let mut doc = match toml_spanner::parse(source, &arena) {
        Ok(doc) => doc,
        Err(error) => bail_any!("{}", config_diagnostics::render(source, path, &[error])),
    };
    match doc.to::<Config>() {
        Ok(mut config) => {
            for warning in &mut config.warnings {
                *warning = format!("{}:{warning}", path.display());
            }
            Ok(config)
        }
        Err(errors) => {
            let message = config_diagnostics::render(source, path, &errors.errors);
            bail_any!("{message}")
        }
    }
}

fn line_column(source: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut start = 0;
    for (index, byte) in source.as_bytes().iter().enumerate() {
        if index >= offset {
            break;
        }
        if *byte == b'\n' {
            line += 1;
            start = index + 1;
        }
    }
    (line, offset - start + 1)
}

impl<'de> FromToml<'de> for Config {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        let mut table = item.table_helper(ctx)?;
        let forwards = table.required::<Forwards>("forward");
        let clients = table.optional::<Clients>("client");
        let empty = table.require_empty();
        let forwards = forwards?;
        let clients = clients.unwrap_or_default();
        empty?;
        // An `allow` naming a missing forward is safe but pointless, and it is almost
        // always a typo for one that exists. The runtime refuses it either way.
        let mut warnings = Vec::new();
        if clients.clients.is_empty() {
            warnings.push(" no [client] sections are configured, so every connection will be denied".to_string());
        }
        for (client, forward, span) in clients.allowed {
            if forwards.0.contains_key(&forward) {
                continue;
            }
            let (line, column) = line_column(ctx.source(), span.start as usize);
            warnings.push(format!(
                "{line}:{column}: client `{client}` is allowed forward `{forward}`, \
                 which is not configured and so grants nothing"
            ));
        }
        Ok(Config { forwards: forwards.0, clients: clients.clients, warnings })
    }
}

struct Forwards(BTreeMap<String, Forward>);

impl<'de> FromToml<'de> for Forwards {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        let Value::Table(table) = item.value() else {
            return Err(ctx.report_expected_but_found(&"a table of forwards", item));
        };
        let mut forwards = BTreeMap::new();
        let mut failed = false;
        for (key, value) in table.entries() {
            if !valid_forward_name(key.name) {
                ctx.report_error_at(
                    "expected a 1-63 character lowercase name using letters, digits, and interior hyphens",
                    key.span,
                );
                failed = true;
                continue;
            }
            let Ok(forward) = Forward::parse(ctx, value) else {
                failed = true;
                continue;
            };
            if forwards.insert(key.name.to_string(), forward).is_some() {
                ctx.report_error_at("this forward name is configured more than once", key.span);
                failed = true;
            }
        }
        let advertised: Vec<_> = forwards
            .iter()
            .map(|(name, forward)| AdvertisedForward { name: name.clone(), info: forward.info.clone() })
            .collect();
        if encode_forwards(&advertised).is_err() {
            ctx.report_error_at("the encoded forward catalog exceeds protocol limits", item.span());
            failed = true;
        }
        if failed {
            return Err(Failed);
        }
        Ok(Forwards(forwards))
    }
}

impl Forward {
    fn parse<'de>(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Forward, Failed> {
        let mut table = item.table_helper(ctx)?;
        let target = table.required_mapped("target", socket_addr);
        let info = table.optional::<String>("info").unwrap_or_default();
        let empty = table.require_empty();
        let target = target?;
        empty?;
        if info.len() > MAX_FORWARD_INFO_LEN {
            ctx.report_error_at("forward descriptions may be at most 65535 UTF-8 bytes", item.span());
            return Err(Failed);
        }
        Ok(Forward { target, info })
    }
}

fn socket_addr(item: &Item<'_>) -> Result<SocketAddr, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a socket address string", item));
    };
    text.parse::<SocketAddr>()
        .map_err(|_| Error::custom_at("expected a socket address such as \"127.0.0.1:8080\"", item))
}

#[derive(Default)]
struct Clients {
    clients: Vec<Client>,
    /// Every `allow` entry and where it was written, for the cross-check against the forwards.
    allowed: Vec<(String, String, Span)>,
}

impl<'de> FromToml<'de> for Clients {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        let Value::Table(table) = item.value() else {
            return Err(ctx.report_expected_but_found(&"a table of clients", item));
        };
        let mut parsed = Clients { clients: Vec::with_capacity(table.len()), allowed: Vec::new() };
        let mut tokens = HashSet::with_capacity(table.len());
        let mut failed = false;
        for (key, value) in table.entries() {
            let Ok((client, allowed)) = Client::parse(ctx, key.name, value) else {
                failed = true;
                continue;
            };
            if !tokens.insert(client.pairing_key) {
                ctx.report_error_at("this client public key is configured more than once", key.span);
                failed = true;
                continue;
            }
            for allowed in allowed {
                parsed.allowed.push((client.name.clone(), allowed.value, allowed.span));
            }
            parsed.clients.push(client);
        }
        if failed {
            return Err(Failed);
        }
        Ok(parsed)
    }
}

impl Client {
    fn parse<'de>(
        ctx: &mut Context<'de>,
        name: &str,
        item: &Item<'de>,
    ) -> Result<(Client, Vec<Spanned<String>>), Failed> {
        let mut table = item.table_helper(ctx)?;
        let pairing_key = table.required_mapped("token", endpoint_id);
        let allow = table.optional::<ParsedAllow>("allow");
        let empty = table.require_empty();
        let pairing_key = pairing_key?;
        empty?;
        let ParsedAllow { policy, entries: allowed } = allow.unwrap_or_default();
        let client = Client { name: name.to_string(), pairing_key, allow: policy };
        Ok((client, allowed))
    }
}

#[derive(Default)]
struct ParsedAllow {
    policy: Allow,
    entries: Vec<Spanned<String>>,
}

impl Default for Allow {
    fn default() -> Self {
        Allow::Names(Vec::new())
    }
}

impl<'de> FromToml<'de> for ParsedAllow {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        if let Some(value) = item.as_str() {
            if value == "*" {
                return Ok(ParsedAllow { policy: Allow::All, entries: Vec::new() });
            }
            ctx.report_error_at("expected `\"*\"` or a list of lowercase forward names", item.span());
            return Err(Failed);
        }
        let entries = Vec::<Spanned<String>>::from_toml(ctx, item)?;
        let mut names = HashSet::with_capacity(entries.len());
        let mut failed = false;
        for entry in &entries {
            if !valid_forward_name(&entry.value) {
                ctx.report_error_at("expected a lowercase forward name", entry.span);
                failed = true;
            } else if !names.insert(entry.value.as_str()) {
                ctx.report_error_at("this forward name appears more than once", entry.span);
                failed = true;
            }
        }
        if failed {
            return Err(Failed);
        }
        let mut policy: Vec<_> = entries.iter().map(|entry| entry.value.clone()).collect();
        policy.sort();
        Ok(ParsedAllow { policy: Allow::Names(policy), entries })
    }
}

fn endpoint_id(item: &Item<'_>) -> Result<EndpointId, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a public key string", item));
    };
    EndpointId::from_str(text).map_err(|err| Error::custom_at(format!("invalid public key, {err}"), item))
}

#[cfg(test)]
mod settled_tests {
    use super::*;
    use iroh::SecretKey;

    fn base(client: EndpointId, allow: &str) -> String {
        format!("[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{client}\"\n{allow}")
    }

    #[test]
    fn allow_is_fail_closed_and_star_is_distinct() {
        let token = SecretKey::generate().public();
        let missing = parse(&base(token, ""), Path::new("test.toml")).unwrap();
        assert_eq!(missing.clients[0].allow, Allow::Names(Vec::new()));
        let empty = parse(&base(token, "allow = []\n"), Path::new("test.toml")).unwrap();
        assert_eq!(empty.clients[0].allow, Allow::Names(Vec::new()));
        let all = parse(&base(token, "allow = \"*\"\n"), Path::new("test.toml")).unwrap();
        assert_eq!(all.clients[0].allow, Allow::All);
    }

    #[test]
    fn rejects_invalid_and_duplicate_allow_names() {
        let token = SecretKey::generate().public();
        for allow in ["allow = [\"Admin\"]\n", "allow = [\"web\", \"web\"]\n", "allow = \"web\"\n"] {
            assert!(parse(&base(token, allow), Path::new("test.toml")).is_err());
        }
    }

    #[test]
    fn absent_allow_target_is_a_positioned_warning() {
        let token = SecretKey::generate().public();
        let config = parse(&base(token, "allow = [\"missing\"]\n"), Path::new("test.toml")).unwrap();
        assert_eq!(config.warnings.len(), 1);
        assert!(config.warnings[0].contains("test.toml:5:"));
    }
}
