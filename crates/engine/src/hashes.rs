//! SHA-256 and the local database of hashes known to be malicious.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, Read};

pub type FileHash = [u8; 32];

/// Hash of the EICAR test file (harmless, recognised by every antivirus).
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Computes SHA-256 in chunks, without loading the whole file into memory.
pub fn sha256(mut source: impl Read) -> io::Result<FileHash> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().into())
}

pub fn to_hex(hash: &FileHash) -> String {
    hash.iter().map(|o| format!("{o:02x}")).collect()
}

pub fn from_hex(text: &str) -> Option<FileHash> {
    if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut hash = [0u8; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(hash)
}

/// Database of malicious hashes: hash -> threat name.
pub struct HashDatabase {
    known: HashMap<FileHash, String>,
}

impl Default for HashDatabase {
    /// The initial database only contains the EICAR test file.
    fn default() -> Self {
        let eicar = from_hex(EICAR).expect("valid EICAR hash");
        Self {
            known: HashMap::from([(
                eicar,
                tr!(
                    "EICAR test file",
                    "EICAR test file",
                    "Archivo de prueba EICAR",
                    "EICAR-Testdatei"
                ),
            )]),
        }
    }
}

impl HashDatabase {
    /// Adds lines of the form "hash" or "hash;name".
    /// Empty lines and lines starting with # are ignored.
    pub fn add_list(&mut self, text: &str) -> Result<usize, String> {
        let mut added = 0;
        // Notepad may add an invisible mark at the start of a file.
        let text = text.trim_start_matches('\u{feff}');
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let known_label = tr!(
                "Known threat",
                "Menace connue",
                "Amenaza conocida",
                "Bekannte Bedrohung"
            );
            let (hex, name) = line.split_once(';').unwrap_or((line, &known_label));
            let hash = from_hex(hex.trim()).ok_or_else(|| {
                let n = number + 1;
                tr!(
                    "line {n}: invalid SHA-256 hash",
                    "ligne {n} : empreinte SHA-256 invalide",
                    "línea {n}: huella SHA-256 no válida",
                    "Zeile {n}: ungültiger SHA-256-Wert"
                )
            })?;
            self.known.insert(hash, name.trim().to_string());
            added += 1;
        }
        Ok(added)
    }

    pub fn lookup(&self, hash: &FileHash) -> Option<&str> {
        self.known.get(hash).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The EICAR string is split in two and stays in memory, so that Microsoft
    /// Defender blocks neither the source code nor the tests.
    #[test]
    fn eicar_is_recognised() {
        let eicar = [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",
            r"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat();
        let hash = sha256(eicar.as_bytes()).unwrap();
        assert_eq!(
            HashDatabase::default().lookup(&hash),
            Some("EICAR test file")
        );
    }

    #[test]
    fn ordinary_text_is_unknown() {
        let hash = sha256(&b"hello"[..]).unwrap();
        assert_eq!(HashDatabase::default().lookup(&hash), None);
    }

    #[test]
    fn reads_a_list() {
        let mut database = HashDatabase::default();
        let hash = sha256(&b"abc"[..]).unwrap();
        let list = format!("\u{feff}# comment\n\n{} ; Sample\n", to_hex(&hash));
        assert_eq!(database.add_list(&list), Ok(1));
        assert_eq!(database.lookup(&hash), Some("Sample"));
    }

    #[test]
    fn invalid_line_is_reported() {
        let error = HashDatabase::default().add_list("# ok\nnot-a-hash");
        assert_eq!(error, Err("line 2: invalid SHA-256 hash".to_string()));
    }
}
