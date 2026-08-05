//! The server configuration file.
//!
//! ```toml
//! key = "<64 hex characters>"
//!
//! [forward]
//! "9304" = "192.168.0.2:3249"
//!
//! [client.alice]
//! key = "<client public key>"
//! allow = [9304]
//! ```

use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    path::Path,
    str::FromStr,
};

use iroh::{EndpointId, SecretKey};
use n0_error::{AnyError, StdResultExt, bail_any};
use toml_spanner::{Arena, Context, Error, Failed, FromToml, Item, Span, Spanned, Value};

/// A parsed configuration file.
#[derive(Debug)]
pub struct Config {
    /// The static identity of this server.
    pub key: SecretKey,
    /// The port each client may ask for, and the backend it reaches.
    pub forwards: BTreeMap<u16, SocketAddr>,
    /// Whether clients not listed in `clients` may connect.
    pub allow_anonymous: bool,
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
    /// The public key it connects with.
    pub id: EndpointId,
    /// The ports it may ask for. [`None`] means every configured port.
    pub allow: Option<Vec<u16>>,
}

/// Reads and parses a configuration file.
///
/// # Errors
///
/// Returns every parse error found, one per line, each prefixed with its file position.
pub fn load(path: &Path) -> Result<Config, AnyError> {
    let source = std::fs::read_to_string(path)
        .with_std_context(|_| format!("reading {}", path.display()))?;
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

fn parse(source: &str, path: &Path) -> Result<Config, AnyError> {
    let arena = Arena::new();
    let mut doc = match toml_spanner::parse(source, &arena) {
        Ok(doc) => doc,
        Err(error) => bail_any!("{}", report(source, path, &error)),
    };
    match doc.to::<Config>() {
        Ok(mut config) => {
            for warning in &mut config.warnings {
                *warning = format!("{}:{warning}", path.display());
            }
            Ok(config)
        }
        Err(errors) => {
            let mut message = String::new();
            for error in &errors.errors {
                if !message.is_empty() {
                    message.push('\n');
                }
                message.push_str(&report(source, path, error));
            }
            bail_any!("{message}")
        }
    }
}

fn report(source: &str, path: &Path, error: &Error) -> String {
    let (line, column) = line_column(source, error.span().start as usize);
    format!(
        "{}:{line}:{column}: {}",
        path.display(),
        error.message_with_path(source)
    )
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
        let allow_anonymous = table.optional::<bool>("allow_anonymous").unwrap_or(false);
        let clients = table.optional::<Clients>("client");
        let empty = table.require_empty();
        let key = key?;
        let forwards = forwards?;
        let clients = clients.unwrap_or_default();
        empty?;
        if allow_anonymous && !clients.clients.is_empty() {
            ctx.report_error_at(
                "allow_anonymous cannot be combined with client entries",
                item.span(),
            );
            return Err(Failed);
        }
        // An `allow` naming a port with no forward is safe but pointless, and it is almost
        // always a typo for one that exists. The runtime refuses it either way.
        let mut warnings = Vec::new();
        for (name, port, span) in clients.allowed {
            if forwards.0.contains_key(&port) {
                continue;
            }
            let (line, column) = line_column(ctx.source(), span.start as usize);
            warnings.push(format!(
                "{line}:{column}: client `{name}` is allowed port {port}, \
                 which has no forward and so grants nothing"
            ));
        }
        Ok(Config {
            key,
            forwards: forwards.0,
            allow_anonymous,
            clients: clients.clients,
            warnings,
        })
    }
}

fn secret_key(item: &Item<'_>) -> Result<SecretKey, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a secret key string", item));
    };
    SecretKey::from_str(text)
        .map_err(|err| Error::custom_at(format!("invalid secret key, {err}"), item))
}

struct Forwards(BTreeMap<u16, SocketAddr>);

impl<'de> FromToml<'de> for Forwards {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        let Value::Table(table) = item.value() else {
            return Err(ctx.report_expected_but_found(&"a table of forwards", item));
        };
        let mut forwards = BTreeMap::new();
        let mut failed = false;
        for (key, value) in table.entries() {
            let Ok(port) = key.name.parse::<u16>() else {
                ctx.report_error_at("expected a port number as the key", key.span);
                failed = true;
                continue;
            };
            let Some(address) = value
                .as_str()
                .and_then(|text| text.parse::<SocketAddr>().ok())
            else {
                ctx.report_error_at(
                    "expected a socket address such as \"127.0.0.1:8080\"",
                    value.span(),
                );
                failed = true;
                continue;
            };
            if forwards.insert(port, address).is_some() {
                ctx.report_error_at("this port is configured more than once", key.span);
                failed = true;
            }
        }
        if failed {
            return Err(Failed);
        }
        Ok(Forwards(forwards))
    }
}

#[derive(Default)]
struct Clients {
    clients: Vec<Client>,
    /// Every `allow` entry and where it was written, for the cross-check against the forwards.
    allowed: Vec<(String, u16, Span)>,
}

impl<'de> FromToml<'de> for Clients {
    fn from_toml(ctx: &mut Context<'de>, item: &Item<'de>) -> Result<Self, Failed> {
        let Value::Table(table) = item.value() else {
            return Err(ctx.report_expected_but_found(&"a table of clients", item));
        };
        let mut parsed = Clients {
            clients: Vec::with_capacity(table.len()),
            allowed: Vec::new(),
        };
        let mut ids = HashSet::with_capacity(table.len());
        let mut failed = false;
        for (key, value) in table.entries() {
            let Ok((client, allowed)) = Client::parse(ctx, key.name, value) else {
                failed = true;
                continue;
            };
            if !ids.insert(client.id) {
                ctx.report_error_at(
                    "this client public key is configured more than once",
                    key.span,
                );
                failed = true;
                continue;
            }
            for allowed in allowed {
                parsed
                    .allowed
                    .push((client.name.clone(), allowed.value, allowed.span));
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
    ) -> Result<(Client, Vec<Spanned<u16>>), Failed> {
        let mut table = item.table_helper(ctx)?;
        let id = table.required_mapped("key", endpoint_id);
        let allow = table.optional::<Vec<Spanned<u16>>>("allow");
        let empty = table.require_empty();
        let id = id?;
        empty?;
        let allowed = allow.clone().unwrap_or_default();
        let client = Client {
            name: name.to_string(),
            id,
            allow: allow.map(|allow| allow.into_iter().map(Spanned::take).collect()),
        };
        Ok((client, allowed))
    }
}

fn endpoint_id(item: &Item<'_>) -> Result<EndpointId, Error> {
    let Some(text) = item.as_str() else {
        return Err(Error::custom_at("expected a public key string", item));
    };
    EndpointId::from_str(text)
        .map_err(|err| Error::custom_at(format!("invalid public key, {err}"), item))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        data_encoding::HEXLOWER.encode(&SecretKey::generate().to_bytes())
    }

    #[test]
    fn anonymous_access_requires_explicit_opt_in() {
        let source = format!(
            "key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(!config.allow_anonymous);

        let source = format!(
            "key = \"{}\"\nallow_anonymous = true\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(config.allow_anonymous);
    }

    #[test]
    fn rejects_ports_with_duplicate_numeric_values() {
        let source = format!(
            "key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n\"080\" = \"127.0.0.1:8081\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("port is configured more than once")
        );
    }

    #[test]
    fn rejects_duplicate_client_ids() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n[client.alice]\nkey = \"{client}\"\n[client.bob]\nkey = \"{client}\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("client public key is configured more than once")
        );
    }

    /// An `allow` entry naming a port with no forward is almost always a typo. It stays
    /// harmless at runtime, so it warns with its position rather than refusing to start.
    #[test]
    fn warns_about_an_allow_entry_with_no_forward() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n[client.alice]\nkey = \"{client}\"\nallow = [80, 9999]\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert_eq!(config.warnings.len(), 1, "{:?}", config.warnings);
        let warning = &config.warnings[0];
        assert!(warning.contains("test.toml:6:"), "{warning}");
        assert!(warning.contains("9999"), "{warning}");
        assert!(warning.contains("alice"), "{warning}");
    }

    /// A configuration whose `allow` entries all name real forwards has nothing to say.
    #[test]
    fn a_matching_allow_entry_is_silent() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n[client.alice]\nkey = \"{client}\"\nallow = [80]\n",
            key()
        );
        let config = parse(&source, Path::new("test.toml")).unwrap();
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }

    #[test]
    fn rejects_anonymous_mode_with_client_rules() {
        let client = SecretKey::generate().public();
        let source = format!(
            "key = \"{}\"\nallow_anonymous = true\n[forward]\n\"80\" = \"127.0.0.1:8080\"\n[client.alice]\nkey = \"{client}\"\n",
            key()
        );
        let error = parse(&source, Path::new("test.toml")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("allow_anonymous cannot be combined")
        );
    }
}
