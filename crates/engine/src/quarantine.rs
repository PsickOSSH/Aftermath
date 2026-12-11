//! Reversible quarantine: the file is moved and scrambled so it can no longer
//! run. Nothing is destroyed.

use crate::hashes::{sha256, to_hex};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub origin: PathBuf,
    /// Seconds since 1970.
    pub date: u64,
    pub hash: String,
    pub reason: String,
}

fn folder(data: &Path) -> PathBuf {
    data.join("quarantine")
}

/// Scrambling is reversible: just apply it twice.
fn scramble(bytes: &mut [u8]) {
    for o in bytes {
        *o ^= 0xA5;
    }
}

/// Only call this after the user confirmed.
pub fn put(data: &Path, file: &Path, reason: &str) -> Result<Record, String> {
    let file_info = fs::symlink_metadata(file).map_err(|e| crate::scan::explain(&e))?;
    if !file_info.is_file() {
        return Err(tr!(
            "only a regular file can be quarantined",
            "seul un fichier ordinaire peut être mis en quarantaine",
            "solo se puede poner en cuarentena un archivo normal",
            "nur eine normale Datei kann in Quarantäne verschoben werden"
        ));
    }
    let origin = std::path::absolute(file).map_err(|e| e.to_string())?;
    let real_path = fs::canonicalize(file).map_err(|e| crate::scan::explain(&e))?;
    if let Ok(windows) = fs::canonicalize(crate::names::windows_dir())
        && real_path.starts_with(&windows)
        && !real_path.starts_with(windows.join("Temp"))
    {
        return Err(tr!(
            "this file is part of Windows: moving it could stop the computer from starting. Use Microsoft Defender.",
            "ce fichier fait partie de Windows : le déplacer pourrait empêcher l'ordinateur de démarrer. Utilise Microsoft Defender.",
            "este archivo forma parte de Windows: moverlo podría impedir que el equipo arranque. Usa Microsoft Defender.",
            "diese Datei gehört zu Windows: Sie zu verschieben könnte den Start verhindern. Nutze Microsoft Defender."
        ));
    }

    let mut bytes = fs::read(file).map_err(|e| crate::scan::explain(&e))?;
    let hash = to_hex(&sha256(&bytes[..]).map_err(|e| e.to_string())?);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let record = Record {
        id: format!("{:x}-{}", timestamp.as_nanos(), &hash[..8]),
        origin,
        date: timestamp.as_secs(),
        hash,
        reason: reason.to_string(),
    };

    let vault = folder(data);
    fs::create_dir_all(&vault).map_err(|e| e.to_string())?;
    let copy_path = vault.join(format!("{}.quarantined", record.id));
    let description = vault.join(format!("{}.json", record.id));
    scramble(&mut bytes);
    fs::write(&copy_path, &bytes).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    fs::write(&description, json).map_err(|e| e.to_string())?;

    // The original is only removed once the copy has been verified.
    let check = fs::read(&copy_path).map_err(|e| e.to_string());
    let intact = check.is_ok_and(|v| v == bytes);
    let removal = if intact {
        fs::remove_file(file).map_err(|e| {
            let detail = crate::scan::explain(&e);
            tr!("the file could not be moved ({detail}). If it is running, stop its process first.", "impossible de déplacer le fichier ({detail}). S'il est en cours d'exécution, arrête d'abord son processus.", "no se pudo mover el archivo ({detail}). Si se está ejecutando, detén antes su proceso.", "die Datei konnte nicht verschoben werden ({detail}). Falls sie läuft, beende zuerst den Prozess.")
        })
    } else {
        Err(tr!(
            "the safety copy is wrong: nothing was moved",
            "la copie de sécurité est incorrecte : rien n'a été déplacé",
            "la copia de seguridad es incorrecta: no se ha movido nada",
            "die Sicherungskopie ist fehlerhaft: nichts wurde verschoben"
        ))
    };
    if let Err(e) = removal {
        let _ = fs::remove_file(&copy_path);
        let _ = fs::remove_file(&description);
        return Err(e);
    }
    Ok(record)
}

pub fn list(data: &Path) -> Vec<Record> {
    let Ok(items) = fs::read_dir(folder(data)) else {
        return Vec::new();
    };
    let mut records: Vec<Record> = items
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_str(&fs::read_to_string(e.path()).ok()?).ok())
        .collect();
    records.sort_by_key(|f| f.date);
    records
}

/// Puts the file back. Never overwrites an existing file.
pub fn restore(data: &Path, id: &str) -> Result<PathBuf, String> {
    let record = list(data).into_iter().find(|f| f.id == id).ok_or_else(|| {
        tr!(
            "no quarantined file with this identifier",
            "aucun fichier en quarantaine avec cet identifiant",
            "no hay ningún archivo en cuarentena con ese identificador",
            "keine Datei in Quarantäne mit dieser Kennung"
        )
    })?;
    let copy_path = folder(data).join(format!("{}.quarantined", record.id));
    let mut bytes = fs::read(&copy_path).map_err(|e| crate::scan::explain(&e))?;
    scramble(&mut bytes);
    if to_hex(&sha256(&bytes[..]).map_err(|e| e.to_string())?) != record.hash {
        return Err(tr!(
            "the quarantined copy is damaged",
            "la copie en quarantaine est abîmée",
            "la copia en cuarentena está dañada",
            "die Kopie in Quarantäne ist beschädigt"
        ));
    }
    if let Some(parent) = record.origin.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&record.origin)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => tr!(
                "a file already exists at the original location",
                "un fichier existe déjà à l'emplacement d'origine",
                "ya existe un archivo en la ubicación original",
                "am ursprünglichen Ort liegt bereits eine Datei"
            ),
            _ => crate::scan::explain(&e),
        })?;
    io::Write::write_all(&mut target, &bytes).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&copy_path);
    let _ = fs::remove_file(folder(data).join(format!("{}.json", record.id)));
    Ok(record.origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_then_restore_gives_the_same_file() {
        let data = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let file = elsewhere.path().join("fake.exe");
        fs::write(&file, "harmless content").unwrap();

        let record = put(data.path(), &file, "test").unwrap();
        assert!(!file.exists());
        let stored = fs::read(folder(data.path()).join(format!("{}.quarantined", record.id)));
        assert_ne!(stored.unwrap(), b"harmless content");
        assert_eq!(list(data.path()).len(), 1);

        restore(data.path(), &record.id).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"harmless content");
        assert!(list(data.path()).is_empty());
    }

    #[test]
    fn restore_never_overwrites() {
        let data = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let file = elsewhere.path().join("a.txt");
        fs::write(&file, "old").unwrap();
        let record = put(data.path(), &file, "test").unwrap();
        fs::write(&file, "new").unwrap();

        assert!(restore(data.path(), &record.id).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"new");
        assert_eq!(list(data.path()).len(), 1);
    }

    #[test]
    fn windows_files_are_protected() {
        let data = tempfile::tempdir().unwrap();
        let notepad = crate::names::windows_dir().join(r"System32\notepad.exe");
        assert!(put(data.path(), &notepad, "test").is_err());
        assert!(notepad.exists());
    }
}
