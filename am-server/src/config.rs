//! The server configuration file.
//!
//! ```toml
//! key = "<64 hex characters>"
//!
//! [forward.admin-http]
//! target = "192.168.0.2:3249"
//! info = "System controller"
//!
//! [client.alice]
//! token = "<client pairing token>"
//! allow = ["admin-http"]
//! ```
//!
//! The top-level `key` is the server's own secret key. A client is identified by its pairing
//! token, which is the public half of the key it signs connection proofs with, and which has
//! nothing to do with the ephemeral endpoint key its transport happens to use.

use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::Path,
    str::FromStr,
};

use am_proto::{AdvertisedForward, MAX_FORWARD_INFO_LEN, encode_forwards, valid_forward_name};
use iroh::{EndpointId, SecretKey};
use n0_error::{AnyError, StdResultExt, bail_any};
use toml_spanner::{Arena, Context, Error, Failed, FromToml, Item, Span, Spanned, Value};

use crate::config_diagnostics;

/// A parsed configuration file.
#[derive(Debug)]
pub struct Config {
    /// The static identity of this server.
    pub key: SecretKey,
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
    /// The forward names it may ask for. [`None`] means every configured forward.
    pub allow: Option<Vec<String>>,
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
    let mut config = parse(&source, path)?;
    if let Some(warning) = loose_permissions(path) {
        config.warnings.push(warning);
    }
    Ok(config)
}

/// Warns when the file holding the server's secret key is readable by other accounts.
#[cfg(unix)]
fn loose_permissions(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    let mode = std::fs::metadata(path).ok()?.mode();
    if mode & 0o077 == 0 {
        return None;
    }
    Some(format!(
        "{}: mode {:04o} lets other accounts read the server secret key, chmod 600 it",
        path.display(),
        mode & 0o7777,
    ))
}

#[cfg(not(unix))]
fn loose_permissions(_path: &Path) -> Option<String> {
    None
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
        let key = table.required_mapped("key", secret_key);
        let forwards = table.required::<Forwards>("forward");
        let clients = table.optional::<Clients>("client");
        let empty = table.require_empty();
        let key = key?;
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
        Ok(Config { key, forwards: forwards.0, clients: clients.clients, warnings })
    }
}

fn secret_key(item: &Item<'_>) -> Result<SecretKey, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a secret key string", item));
    };
    SecretKey::from_str(text).map_err(|err| Error::custom_at(format!("invalid secret key, {err}"), item))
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
            .enumerate()
            .filter_map(|(id, (name, forward))| {
                Some(AdvertisedForward { id: u16::try_from(id).ok()?, name: name.clone(), info: forward.info.clone() })
            })
            .collect();
        if advertised.len() != forwards.len() {
            ctx.report_error_at("at most 65536 forwards may be configured", item.span());
            failed = true;
        } else if encode_forwards(&advertised).is_err() {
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
        let allow = table.optional::<Vec<Spanned<String>>>("allow");
        let empty = table.require_empty();
        let pairing_key = pairing_key?;
        empty?;
        if allow.as_ref().is_some_and(|allow| {
            allow.iter().any(|forward| {
                if valid_forward_name(&forward.value) {
                    return false;
                }
                ctx.report_error_at("expected a lowercase forward name", forward.span);
                true
            })
        }) {
            return Err(Failed);
        }
        let allowed = allow.clone().unwrap_or_default();
        let client = Client {
            name: name.to_string(),
            pairing_key,
            allow: allow.map(|allow| allow.into_iter().map(Spanned::take).collect()),
        };
        Ok((client, allowed))
    }
}

fn endpoint_id(item: &Item<'_>) -> Result<EndpointId, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a public key string", item));
    };
    EndpointId::from_str(text).map_err(|err| Error::custom_at(format!("invalid public key, {err}"), item))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        data_encoding::HEXLOWER.encode(&SecretKey::generate().to_bytes())
    }

    #[test]
    fn anonymous_access_is_not_supported() {
        let source = format!("key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n", key());
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(config.forwards["web"].info.is_empty());

        let source = format!(
            "key = \"{}\"\nallow_anonymous = true\n[forward.web]\ntarget = \"127.0.0.1:8080\"\ninfo = \"Web UI\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(error.to_string().contains("unexpected key at `allow_anonymous`"), "{error:#}");
    }

    #[test]
    fn parse_errors_are_rendered_as_annotated_snippets() {
        let source = format!("key = \"{}\"\n[forward.web]\ntarget = 42\n", key());
        let error = parse(&source, Path::new("test.toml")).unwrap_err().to_string();

        assert!(error.contains("error:"), "{error}");
        assert!(error.contains("test.toml:3"), "{error}");
        assert!(error.contains("target = 42"), "{error}");
    }

    #[test]
    fn rejects_legacy_port_entries_and_invalid_names() {
        let source = format!("key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n", key());
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(error.to_string().contains("table"), "{error:#}");

        let source = format!("key = \"{}\"\n[forward.Admin]\ntarget = \"127.0.0.1:8080\"\n", key());
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(error.to_string().contains("lowercase name"));
    }

    #[test]
    fn rejects_duplicate_client_tokens() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{client}\"\n[client.bob]\ntoken = \"{client}\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(error.to_string().contains("client public key is configured more than once"));
    }

    /// A client is named by its pairing token. The old spelling shared the `key` name with the
    /// server's own secret, which is exactly the confusion the rename exists to remove, so it
    /// has to be rejected rather than quietly accepted as an alias.
    #[test]
    fn requires_a_client_token_and_rejects_the_old_key_spelling() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\nkey = \"{client}\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err().to_string();
        assert!(error.contains("unexpected key at `client.alice.key`"), "{error}");
        assert!(error.contains("token"), "{error}");

        let source = format!("key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\n", key());
        let error = parse(&source, Path::new("test.toml")).unwrap_err().to_string();
        assert!(error.contains("token"), "{error}");

        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{client}\"\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert_eq!(config.clients[0].pairing_key, client);
        assert_eq!(config.clients[0].name, "alice");
    }

    /// A server with no clients is a valid configuration that serves nobody. That is easy to
    /// reach by deleting a section, and silence would make it look like a connection problem.
    #[test]
    fn warns_when_no_client_can_connect() {
        let source = format!("key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n", key());
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);
        assert!(config.warnings[0].contains("every connection will be denied"), "{:?}", config.warnings);

        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{}\"\n",
            key(),
            SecretKey::generate().public()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }

    /// An `allow` entry naming a missing forward is almost always a typo. It stays
    /// harmless at runtime, so it warns with its position rather than refusing to start.
    #[test]
    fn warns_about_an_allow_entry_with_no_forward() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{client}\"\nallow = [\"web\", \"missing\"]\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);
        let warning = &config.warnings[0];
        assert!(warning.contains("test.toml:6:"), "{warning}");
        assert!(warning.contains("missing"), "{warning}");
        assert!(warning.contains("alice"), "{warning}");
    }

    /// A configuration whose `allow` entries all name real forwards has nothing to say.
    #[test]
    fn a_matching_allow_entry_is_silent() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward.web]\ntarget = \"127.0.0.1:8080\"\n[client.alice]\ntoken = \"{client}\"\nallow = [\"web\"]\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }
}
