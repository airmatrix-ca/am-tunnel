//! Shared discovery of the client's XDG configuration directory.

use std::{env, path::PathBuf};

use n0_error::{Result, bail_any};

pub(crate) fn config_dir() -> Result<PathBuf> {
    config_dir_from(env::var_os("XDG_CONFIG_HOME").map(PathBuf::from), env::var_os("HOME").map(PathBuf::from))
}

fn config_dir_from(xdg: Option<PathBuf>, home: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(root) = xdg.filter(|root| !root.as_os_str().is_empty()) {
        if !root.is_absolute() {
            bail_any!("XDG_CONFIG_HOME must be an absolute path");
        }
        return Ok(root.join("am-client"));
    }
    if let Some(home) = home.filter(|home| !home.as_os_str().is_empty()) {
        return Ok(home.join(".config").join("am-client"));
    }
    bail_any!("cannot find a home directory; set XDG_CONFIG_HOME or HOME")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_xdg_and_falls_back_to_home() {
        let xdg = env::current_dir().unwrap().join("xdg");
        assert_eq!(config_dir_from(Some(xdg.clone()), Some(PathBuf::from("home"))).unwrap(), xdg.join("am-client"));
        assert_eq!(
            config_dir_from(None, Some(PathBuf::from("home"))).unwrap(),
            PathBuf::from("home/.config/am-client")
        );
        assert!(config_dir_from(Some(PathBuf::from("relative")), Some(PathBuf::from("home"))).is_err());
        assert!(config_dir_from(None, None).is_err());
    }

    #[test]
    fn treats_empty_environment_paths_as_unset() {
        assert_eq!(
            config_dir_from(Some(PathBuf::new()), Some(PathBuf::from("home"))).unwrap(),
            PathBuf::from("home/.config/am-client")
        );
        assert!(config_dir_from(None, Some(PathBuf::new())).is_err());
    }
}
