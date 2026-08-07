use std::{
    fs,
    io::{self, Write as _},
    path::Path,
};

use iroh::SecretKey;

/// Creates, completely writes, and syncs a new mode-0600 private-key file.
pub fn create(path: &Path, key: &SecretKey) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    for byte in key.to_bytes() {
        write!(file, "{byte:02x}")?;
    }
    writeln!(file)?;
    file.sync_all()
}

/// Loads a private key after rejecting symlinks, non-files, and loose Unix modes.
pub fn load(path: &Path) -> io::Result<SecretKey> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(io::Error::other("private key must be a regular file, not a symlink"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("private key mode {:04o} permits group/other access; chmod 600 it", metadata.mode() & 0o7777),
            ));
        }
    }
    fs::read_to_string(path)?.trim().parse().map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Syncs directory metadata after an atomic file publication or cleanup.
#[cfg(unix)]
pub fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}
