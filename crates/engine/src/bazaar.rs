//! MalwareBazaar option: downloads a list of malicious hashes.
//! Nothing is sent apart from the user's key.

use crate::hashes::{HashDatabase, from_hex, to_hex};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;

const MAX_SIZE: u64 = 1024 * 1024 * 1024;

pub fn database_file(data: &Path) -> std::path::PathBuf {
    data.join("hashes.txt")
}

/// The initial database, completed with the hashes already downloaded.
pub fn load_database(data: &Path) -> Result<HashDatabase, String> {
    let mut database = HashDatabase::default();
    match std::fs::read_to_string(database_file(data)) {
        Ok(text) => {
            database.add_list(&text)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(tr!(
                "unreadable hash database: {e}",
                "base d'empreintes illisible : {e}",
                "base de huellas ilegible: {e}",
                "Hash-Datenbank nicht lesbar: {e}"
            ));
        }
    }
    Ok(database)
}

/// Downloads recent additions (the last 48 hours).
pub fn update(data: &Path, key: &str) -> Result<usize, String> {
    // MalwareBazaar expects the key in the URL: hide it in error messages.
    let url = format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv");
    let hide_key = |e: String| e.replace(key, "***");
    let mut response = ureq::get(&url).call().map_err(|e| {
        hide_key(tr!(
            "download failed: {e}",
            "téléchargement impossible : {e}",
            "no se pudo descargar: {e}",
            "Download fehlgeschlagen: {e}"
        ))
    })?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_SIZE)
        .read_to_vec()
        .map_err(|e| {
            hide_key(tr!(
                "download interrupted: {e}",
                "téléchargement interrompu : {e}",
                "descarga interrumpida: {e}",
                "Download abgebrochen: {e}"
            ))
        })?;
    import(data, &bytes)
}

/// Adds a MalwareBazaar export (CSV or text, zipped or not) to the database.
/// Returns the number of new hashes.
pub fn import(data: &Path, bytes: &[u8]) -> Result<usize, String> {
    let text = if bytes.starts_with(b"PK") {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;
        let mut text = Vec::new();
        archive
            .by_index(0)
            .map_err(|e| e.to_string())?
            .take(MAX_SIZE)
            .read_to_end(&mut text)
            .map_err(|e| e.to_string())?;
        String::from_utf8_lossy(&text).into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    let new_hashes = parse_export(&text);
    if new_hashes.is_empty() {
        return Err(tr!(
            "no SHA-256 hash found (key refused or wrong file?)",
            "aucune empreinte SHA-256 trouvée (clé refusée ou mauvais fichier ?)",
            "no se encontró ninguna huella SHA-256 (¿clave rechazada o archivo equivocado?)",
            "kein SHA-256-Wert gefunden (Schlüssel abgelehnt oder falsche Datei?)"
        ));
    }

    let mut all: BTreeMap<String, String> = std::fs::read_to_string(database_file(data))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(';'))
        .map(|(e, n)| (e.to_string(), n.to_string()))
        .collect();
    let before = all.len();
    all.extend(new_hashes);
    let added = all.len() - before;

    let content: String = all.iter().map(|(e, n)| format!("{e};{n}\n")).collect();
    std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
    // Written in two steps so that an interruption cannot damage the database.
    let temp_file = data.join("hashes.tmp");
    std::fs::write(&temp_file, content).map_err(|e| e.to_string())?;
    std::fs::rename(&temp_file, database_file(data)).map_err(|e| e.to_string())?;
    Ok(added)
}

/// Takes the first SHA-256 and the threat name from each line (ninth column of
/// the CSV).
fn parse_export(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|line| {
            let columns: Vec<&str> = line
                .split(',')
                .map(|c| c.trim().trim_matches('"'))
                .collect();
            let hash = columns.iter().find_map(|c| from_hex(c))?;
            let name = columns
                .get(8)
                .filter(|n| !n.is_empty() && **n != "n/a")
                .map_or("MalwareBazaar".to_string(), |n| n.replace(';', " "));
            Some((to_hex(&hash), name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_an_export_and_skips_duplicates() {
        let folder = tempfile::tempdir().unwrap();
        let hash = "ab".repeat(32);
        let csv = format!(
            "# comment\n\"2026-01-01 00:00:00\", \"{hash}\", \"md5\", \"sha1\", \"u\", \"f.exe\", \"exe\", \"mime\", \"FamilyX\"\n{}\n",
            "cd".repeat(32)
        );
        assert_eq!(import(folder.path(), csv.as_bytes()), Ok(2));
        assert_eq!(import(folder.path(), csv.as_bytes()), Ok(0));

        let database = load_database(folder.path()).unwrap();
        assert_eq!(database.lookup(&from_hex(&hash).unwrap()), Some("FamilyX"));
    }

    #[test]
    fn error_page_erases_nothing() {
        let folder = tempfile::tempdir().unwrap();
        assert!(import(folder.path(), b"<html>unauthorized</html>").is_err());
        assert!(!database_file(folder.path()).exists());
    }
}
