//! The application data folder and the list of trusted files.

use crate::hashes::{FileHash, from_hex, to_hex};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// `%LOCALAPPDATA%\Aftermath`, unless AFTERMATH_DATA_DIR points elsewhere.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("AFTERMATH_DATA_DIR") {
        return d.into();
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Aftermath")
}

/// Files the user declared safe, recognised by their hash: if a file changes,
/// it is no longer trusted.
#[derive(Debug, Default)]
pub struct TrustList {
    file: PathBuf,
    entries: BTreeMap<FileHash, String>,
}

impl TrustList {
    pub fn load(folder: &Path) -> io::Result<Self> {
        let file = folder.join("trusted.txt");
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let entries = text
            .lines()
            .filter_map(|l| {
                let (hex, name) = l.split_once(';')?;
                Some((from_hex(hex)?, name.to_string()))
            })
            .collect();
        Ok(Self { file, entries })
    }

    pub fn contains(&self, hash: &FileHash) -> bool {
        self.entries.contains_key(hash)
    }

    pub fn add(&mut self, hash: FileHash, name: &str) -> io::Result<()> {
        self.entries.insert(hash, name.replace(['\r', '\n'], " "));
        self.save()
    }

    pub fn remove(&mut self, hash: &FileHash) -> io::Result<bool> {
        let present = self.entries.remove(hash).is_some();
        self.save()?;
        Ok(present)
    }

    pub fn list(&self) -> impl Iterator<Item = (&FileHash, &str)> {
        self.entries.iter().map(|(e, n)| (e, n.as_str()))
    }

    fn save(&self) -> io::Result<()> {
        if let Some(parent) = self.file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text: String = self
            .entries
            .iter()
            .map(|(e, n)| format!("{};{n}\n", to_hex(e)))
            .collect();
        std::fs::write(&self.file, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_list_is_persisted() {
        let folder = tempfile::tempdir().unwrap();
        let mut list = TrustList::load(folder.path()).unwrap();
        list.add([7; 32], "my program").unwrap();

        let mut reloaded = TrustList::load(folder.path()).unwrap();
        assert!(reloaded.contains(&[7; 32]));
        assert!(reloaded.remove(&[7; 32]).unwrap());
        assert!(!TrustList::load(folder.path()).unwrap().contains(&[7; 32]));
    }
}
