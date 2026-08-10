//! Named server configurations for `am-client join`.

use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

use iroh::EndpointId;
use n0_error::{Result, StdResultExt, bail_any};
use toml_spanner::{Toml, helper::parse_string};

use crate::{Mapping, ResolvedJoinArgs};

#[derive(Toml)]
#[toml(deny_unknown_fields)]
struct Config {
    server: BTreeMap<String, Server>,
}

#[derive(Toml)]
#[toml(rename_all = "kebab-case", deny_unknown_fields)]
struct Server {
    #[toml(with = parse_string)]
    public_key: EndpointId,
    forward: BTreeMap<String, String>,
}

pub(crate) fn load_server(name: &str) -> Result<ResolvedJoinArgs> {
    let path = default_path()?;
    let source = fs::read_to_string(&path).with_std_context(|_| format!("reading {}", path.display()))?;
    parse_server(&source, &path, name)
}

fn parse_server(source: &str, path: &Path, name: &str) -> Result<ResolvedJoinArgs> {
    let mut config: Config =
        toml_spanner::from_str(source).with_std_context(|_| format!("parsing {}", path.display()))?;
    let Some(server) = config.server.remove(name) else {
        bail_any!("server profile `{name}` is not configured in {}", path.display());
    };
    if server.forward.is_empty() {
        bail_any!("server profile `{name}` in {} has no forward mappings", path.display());
    }

    let mut forwards = Vec::with_capacity(server.forward.len());
    for (local, remote) in server.forward {
        let mapping = match Mapping::from_parts(&local, remote) {
            Ok(mapping) => mapping,
            Err(error) => bail_any!("invalid forward mapping `{local}` in server profile `{name}`: {error}"),
        };
        forwards.push(mapping);
    }
    Ok(ResolvedJoinArgs { server: server.public_key, forwards })
}

fn default_path() -> Result<PathBuf> {
    config_path(env::var_os("XDG_CONFIG_HOME").map(PathBuf::from), env::var_os("HOME").map(PathBuf::from))
}

fn config_path(xdg: Option<PathBuf>, home: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(root) = xdg {
        if !root.is_absolute() {
            bail_any!("XDG_CONFIG_HOME must be an absolute path");
        }
        return Ok(root.join("am-client").join("config.toml"));
    }
    if let Some(home) = home {
        return Ok(home.join(".config").join("am-client").join("config.toml"));
    }
    bail_any!("cannot find a home directory; set XDG_CONFIG_HOME or HOME")
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn parses_a_named_server_and_its_forwards() {
        let public_key: EndpointId =
            "1f05441f21308ae60284e831dafee31b25ee6c6aa22624b1eadd00f1cd87d0c2".parse().unwrap();
        let source = format!(
            r#"
[server.xo]
public-key = "{public_key}"

[server.xo.forward]
"127.0.0.9:10080" = "ptz-http"
"127.0.0.9:10081" = "ptz-api"
"127.0.0.9:10554" = "ptz-rtsp"
"127.0.0.9:10022" = "root-ssh"
"#
        );

        let selected = parse_server(&source, Path::new("config.toml"), "xo").unwrap();

        assert_eq!(selected.server, public_key);
        assert_eq!(selected.forwards.len(), 4);
        assert!(selected
            .forwards
            .iter()
            .any(|mapping| mapping.bind == "127.0.0.9:10080".parse().unwrap() && mapping.remote == "ptz-http"));
    }

    #[test]
    fn rejects_invalid_or_missing_profiles() {
        let public_key = SecretKey::generate().public();
        let missing = format!("[server.xo]\npublic-key = \"{public_key}\"\n[server.xo.forward]\n");
        assert!(parse_server(&missing, Path::new("config.toml"), "other").is_err());
        assert!(parse_server(&missing, Path::new("config.toml"), "xo").is_err());

        let bad_bind = format!(
            "[server.xo]\npublic-key = \"{public_key}\"\n[server.xo.forward]\nnot-an-address = \"ptz-http\"\n"
        );
        assert!(parse_server(&bad_bind, Path::new("config.toml"), "xo").is_err());

        let bad_name = format!(
            "[server.xo]\npublic-key = \"{public_key}\"\n[server.xo.forward]\n\"127.0.0.1:80\" = \"PTZ\"\n"
        );
        assert!(parse_server(&bad_name, Path::new("config.toml"), "xo").is_err());
    }

    #[test]
    fn derive_rejects_bad_keys_and_unknown_fields() {
        let bad_key = "[server.xo]\npublic-key = \"bad\"\n[server.xo.forward]\n\"127.0.0.1:80\" = \"web\"\n";
        assert!(parse_server(bad_key, Path::new("config.toml"), "xo").is_err());

        let public_key = SecretKey::generate().public();
        let unknown = format!(
            "[server.xo]\npublic-key = \"{public_key}\"\nextra = true\n[server.xo.forward]\n\"127.0.0.1:80\" = \"web\"\n"
        );
        assert!(parse_server(&unknown, Path::new("config.toml"), "xo").is_err());
    }

    #[test]
    fn config_path_prefers_xdg_and_falls_back_to_home() {
        let xdg = env::current_dir().unwrap().join("xdg");
        assert_eq!(
            config_path(Some(xdg.clone()), Some(PathBuf::from("home"))).unwrap(),
            xdg.join("am-client").join("config.toml")
        );
        assert_eq!(
            config_path(None, Some(PathBuf::from("home"))).unwrap(),
            PathBuf::from("home/.config/am-client/config.toml")
        );
        assert!(config_path(Some(PathBuf::from("relative")), Some(PathBuf::from("home"))).is_err());
        assert!(config_path(None, None).is_err());
    }
}
