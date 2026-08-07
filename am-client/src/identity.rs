//! Persistent client pairing keys, scoped to the server they authenticate to.
//!
//! A pairing key is an application credential. It signs the proof a client sends on the first
//! stream of every connection and never becomes the transport's endpoint key, which is generated
//! afresh for each bound endpoint.

use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

use iroh::{EndpointId, SecretKey};
use n0_error::{Result, StdResultExt, bail_any};

const IDENTITY_DIR_ENV: &str = "AM_CLIENT_IDENTITY_DIR";

/// A directory containing one private pairing key per server endpoint ID.
#[derive(Debug, Clone)]
pub struct IdentityStore {
    root: PathBuf,
}

impl IdentityStore {
    /// Uses an explicit directory, an environment override, or the user's config directory.
    pub fn discover(explicit: Option<PathBuf>) -> Result<Self> {
        let root = match explicit {
            Some(root) => root,
            None => default_root()?,
        };
        if root.as_os_str().is_empty() {
            bail_any!("the pairing key directory cannot be empty");
        }
        Ok(Self { root })
    }

    #[cfg(test)]
    fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// Loads this server's pairing key, creating it on first use.
    pub fn get(&self, server: EndpointId) -> Result<SecretKey> {
        self.ensure_root()?;
        let path = self.path(server);
        match load(&path) {
            Ok(key) => return Ok(key),
            Err(LoadError::Missing) => {}
            Err(LoadError::Invalid(err)) => return Err(err),
        }

        // Write the key completely before publishing its final filename. `hard_link` creates
        // the destination without replacing it, so concurrent first joins agree on whichever
        // pairing key wins the race.
        let key = SecretKey::generate();
        let temporary = self.root.join(format!(".{}.{}.{}.tmp", server, key.public(), std::process::id()));
        let write_result = write_new(&temporary, &key).and_then(|()| match fs::hard_link(&temporary, &path) {
            Ok(()) => Ok(Some(key.clone())),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            Err(err) => Err(err).with_std_context(|_| format!("saving pairing key for server {server}")),
        });
        let _ = fs::remove_file(&temporary);

        match write_result? {
            Some(key) => Ok(key),
            None => match load(&path) {
                Ok(key) => Ok(key),
                Err(LoadError::Missing) => {
                    bail_any!("the pairing key for server {server} disappeared while creating it")
                }
                Err(LoadError::Invalid(err)) => Err(err),
            },
        }
    }

    /// Lists each stored server ID and the public pairing token used for it.
    pub fn list(&self) -> Result<Vec<(EndpointId, EndpointId)>> {
        self.ensure_root()?;
        let entries = fs::read_dir(&self.root)
            .with_std_context(|_| format!("reading pairing keys from {}", self.root.display()))?;
        let mut pairings = Vec::new();
        for entry in entries {
            let entry = entry.with_std_context(|_| format!("reading entries in {}", self.root.display()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                bail_any!("{} contains a pairing key with a non-UTF-8 filename", self.root.display());
            };
            if name.starts_with('.') || !entry.file_type().std_context("reading pairing key file type")?.is_file() {
                continue;
            }
            let server = EndpointId::from_str(name).with_std_context(|_| {
                format!("invalid server public key in pairing key filename {}", entry.path().display())
            })?;
            let key = match load(&entry.path()) {
                Ok(key) => key,
                Err(LoadError::Missing) => continue,
                Err(LoadError::Invalid(err)) => return Err(err),
            };
            pairings.push((server, key.public()));
        }
        pairings.sort_by_cached_key(|(server, _)| server.to_string());
        Ok(pairings)
    }

    fn ensure_root(&self) -> Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.root)
            .with_std_context(|_| format!("creating pairing key directory {}", self.root.display()))
    }

    fn path(&self, server: EndpointId) -> PathBuf {
        self.root.join(server.to_string())
    }
}

fn default_root() -> Result<PathBuf> {
    if let Some(root) = env::var_os(IDENTITY_DIR_ENV) {
        return Ok(PathBuf::from(root));
    }
    if let Some(root) = env::var_os("XDG_CONFIG_HOME") {
        let root = PathBuf::from(root);
        if !root.is_absolute() {
            bail_any!("XDG_CONFIG_HOME must be an absolute path");
        }
        return Ok(root.join("am-client").join("identities"));
    }
    if let Some(home) = env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".config").join("am-client").join("identities"));
    }
    bail_any!("cannot find a home directory; pass --identity-dir or set {IDENTITY_DIR_ENV}")
}

enum LoadError {
    Missing,
    Invalid(n0_error::AnyError),
}

fn load(path: &Path) -> std::result::Result<SecretKey, LoadError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Err(LoadError::Missing),
        Err(err) => {
            return Err(LoadError::Invalid(n0_error::anyerr!(err, "reading pairing key {}", path.display())));
        }
    };
    if let Err(err) = private_file(path) {
        return Err(LoadError::Invalid(err));
    }
    SecretKey::from_str(text.trim())
        .with_std_context(|_| format!("parsing pairing key {}", path.display()))
        .map_err(LoadError::Invalid)
}

fn write_new(path: &Path, key: &SecretKey) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_std_context(|_| format!("creating pairing key {}", path.display()))?;
    writeln!(file, "{}", data_encoding::HEXLOWER.encode(&key.to_bytes()))
        .with_std_context(|_| format!("writing pairing key {}", path.display()))?;
    file.sync_all().with_std_context(|_| format!("saving pairing key {}", path.display()))
}

#[cfg(unix)]
fn private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mode = fs::metadata(path)
        .with_std_context(|_| format!("reading permissions of pairing key {}", path.display()))?
        .mode();
    if mode & 0o077 != 0 {
        bail_any!(
            "pairing key {} has mode {:04o}, which lets other accounts access it; chmod 600 it",
            path.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_file(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn store() -> IdentityStore {
        let unique = format!("am-client-identities-{}", SecretKey::generate().public());
        IdentityStore::at(env::temp_dir().join(unique))
    }

    #[test]
    fn a_pairing_key_is_stable_and_scoped_to_the_server() {
        let store = store();
        let first_server = SecretKey::generate().public();
        let second_server = SecretKey::generate().public();

        let first = store.get(first_server).unwrap();
        assert_eq!(store.get(first_server).unwrap().public(), first.public());
        assert_ne!(store.get(second_server).unwrap().public(), first.public());

        let listed = store.list().unwrap();
        assert!(listed.contains(&(first_server, first.public())));
        assert!(listed.iter().any(|(server, _)| *server == second_server));
        fs::remove_dir_all(&store.root).unwrap();
    }

    #[test]
    fn concurrent_creation_converges_on_one_pairing_key() {
        let store = store();
        let server = SecretKey::generate().public();
        let barrier = Arc::new(Barrier::new(2));
        let other = {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.get(server).unwrap().public()
            })
        };
        barrier.wait();
        let local = store.get(server).unwrap().public();

        assert_eq!(local, other.join().unwrap());
        fs::remove_dir_all(&store.root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_new_pairing_key_is_private() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let store = store();
        let server = SecretKey::generate().public();
        store.get(server).unwrap();
        assert_eq!(fs::metadata(store.path(server)).unwrap().mode() & 0o777, 0o600);

        fs::set_permissions(store.path(server), fs::Permissions::from_mode(0o644)).unwrap();
        let error = store.get(server).unwrap_err();
        assert!(format!("{error:#}").contains("chmod 600"));
        fs::remove_dir_all(&store.root).unwrap();
    }
}
