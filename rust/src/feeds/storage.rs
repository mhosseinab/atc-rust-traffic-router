use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGE_ID: AtomicU64 = AtomicU64::new(0);

/// A directory owned by one feed publisher. Pending files are never recovered.
#[derive(Clone, Debug)]
pub struct SnapshotStore {
    directory: PathBuf,
    max_bytes: usize,
}

impl SnapshotStore {
    pub fn new(directory: impl Into<PathBuf>, max_bytes: usize) -> Self {
        Self {
            directory: directory.into(),
            max_bytes,
        }
    }

    pub fn stage(&self, bytes: &[u8]) -> io::Result<StagedSnapshot> {
        self.check_size(bytes.len())?;
        let id = STAGE_ID.fetch_add(1, Ordering::Relaxed);
        let path = self
            .directory
            .join(format!(".snapshot-{}-{id}.pending", std::process::id()));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let staged = StagedSnapshot {
            path,
            directory: self.directory.clone(),
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(staged)
    }

    pub(crate) fn load(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match File::open(self.directory.join("snapshot.json")) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take((self.max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        self.check_size(bytes.len())?;
        Ok(Some(bytes))
    }

    fn check_size(&self, bytes: usize) -> io::Result<()> {
        if bytes > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot exceeds configured limit",
            ));
        }
        Ok(())
    }
}

pub struct StagedSnapshot {
    path: PathBuf,
    directory: PathBuf,
}

impl StagedSnapshot {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The rename is the visibility point; directory sync reports durability independently.
    pub(crate) fn commit(self) -> io::Result<io::Result<()>> {
        std::fs::rename(&self.path, self.directory.join("snapshot.json"))?;
        Ok(File::open(&self.directory).and_then(|directory| directory.sync_all()))
    }
}

impl Drop for StagedSnapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
