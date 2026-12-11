//! Authenticode signature verification with WinVerifyTrust, including the
//! "catalog" signatures used by Windows files.
//!
//! Revocation is only checked with information already on the computer: nothing is
//! requested from the Internet.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::*;
use windows::core::{PCWSTR, PWSTR, w};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    Valid {
        publisher: String,
    },
    Missing,
    /// Expired certificate: common with old legitimate software.
    Expired,
    /// Modified file, revoked or untrusted certificate.
    Invalid {
        reason: String,
    },
    /// The check could not be performed.
    Unknown {
        reason: String,
    },
}

impl Signature {
    pub fn describe(&self) -> String {
        match self {
            Self::Valid { publisher } => tr!(
                "Valid signature, publisher: {publisher}",
                "Signature valide, éditeur : {publisher}",
                "Firma válida, editor: {publisher}",
                "Gültige Signatur, Herausgeber: {publisher}"
            ),
            Self::Missing => tr!(
                "Not signed",
                "Pas de signature",
                "Sin firma",
                "Nicht signiert"
            ),
            Self::Expired => tr!(
                "Expired signature",
                "Signature expirée",
                "Firma caducada",
                "Abgelaufene Signatur"
            ),
            Self::Invalid { reason } => tr!(
                "Invalid signature: {reason}",
                "Signature invalide : {reason}",
                "Firma no válida: {reason}",
                "Ungültige Signatur: {reason}"
            ),
            Self::Unknown { reason } => tr!(
                "Signature cannot be checked: {reason}",
                "Signature non vérifiable : {reason}",
                "Firma no verificable: {reason}",
                "Signatur nicht prüfbar: {reason}"
            ),
        }
    }
}

/// Extensions that are expected to be signed.
pub fn is_signable(path: &Path) -> bool {
    path.extension().is_some_and(|e| {
        ["exe", "dll", "sys", "msi", "ps1"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

const NO_SIGNATURE: u32 = 0x800B_0100;
const UNKNOWN_FORMAT: u32 = 0x800B_0003;
const UNKNOWN_PROVIDER: u32 = 0x800B_0001;

pub fn verify(path: &Path) -> Signature {
    let wide = to_utf16(path.as_os_str());
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut info;

    let (code, publisher) = unsafe { call_verify(&mut data) };
    match code {
        0 => Signature::Valid { publisher },
        NO_SIGNATURE | UNKNOWN_FORMAT | UNKNOWN_PROVIDER => {
            verify_by_catalog(path).unwrap_or(Signature::Missing)
        }
        other => interpret(other),
    }
}

fn interpret(code: u32) -> Signature {
    let reason = match code {
        0x8009_6010 => tr!(
            "the file was changed after it was signed",
            "le fichier a été modifié après avoir été signé",
            "el archivo se modificó después de firmarlo",
            "die Datei wurde nach dem Signieren verändert"
        ),
        0x800B_010C | 0x8009_2010 => tr!(
            "the certificate has been revoked",
            "le certificat a été révoqué",
            "el certificado ha sido revocado",
            "das Zertifikat wurde widerrufen"
        ),
        0x800B_0109 => tr!(
            "the certificate comes from an unknown authority",
            "le certificat vient d'une autorité non reconnue",
            "el certificado procede de una autoridad no reconocida",
            "das Zertifikat stammt von einer unbekannten Stelle"
        ),
        0x800B_0111 => tr!(
            "the certificate is explicitly blocked on this computer",
            "le certificat est explicitement interdit sur cet ordinateur",
            "el certificado está prohibido en este equipo",
            "das Zertifikat ist auf diesem Computer gesperrt"
        ),
        0x800B_0101 => return Signature::Expired,
        // Without Internet access, an intermediate certificate may be missing: that is
        // not proof of tampering.
        0x800B_010A => {
            return Signature::Unknown {
                reason: tr!(
                    "a certificate is missing on this computer",
                    "il manque un certificat sur cet ordinateur",
                    "falta un certificado en este equipo",
                    "auf diesem Computer fehlt ein Zertifikat"
                ),
            };
        }
        0x800B_0004 => tr!(
            "the publisher is not trusted",
            "l'éditeur n'est pas considéré comme fiable",
            "el editor no se considera de confianza",
            "der Herausgeber gilt nicht als vertrauenswürdig"
        ),
        other => {
            return Signature::Unknown {
                reason: tr!(
                    "Windows error 0x{other:08X}",
                    "erreur Windows 0x{other:08X}",
                    "error de Windows 0x{other:08X}",
                    "Windows-Fehler 0x{other:08X}"
                ),
            };
        }
    };
    Signature::Invalid { reason }
}

fn base_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Runs the check, reads the publisher name, then frees the state.
unsafe fn call_verify(data: &mut WINTRUST_DATA) -> (u32, String) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // HWND = -1: no window, the user is never prompted.
    let window = HWND(-1isize as *mut c_void);
    let pointer = data as *mut WINTRUST_DATA as *mut c_void;
    let code = unsafe { WinVerifyTrust(window, &mut action, pointer) } as u32;
    let publisher = if code == 0 {
        unsafe { read_publisher(data.hWVTStateData) }
    } else {
        String::new()
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(window, &mut action, pointer) };
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    (code, publisher)
}

unsafe fn read_publisher(state: HANDLE) -> String {
    let unknown = || tr!("unknown", "inconnu", "desconocido", "unbekannt");
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return unknown();
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 {
            return unknown();
        }
        let certificate = (*(*signer).pasCertChain).pCert;
        if certificate.is_null() {
            return unknown();
        }
        let mut name = [0u16; 256];
        let length = CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name),
        ) as usize;
        if length <= 1 {
            return unknown();
        }
        String::from_utf16_lossy(&name[..length - 1])
    }
}

/// Looks for the file's hash in the signed Windows catalogs.
fn verify_by_catalog(path: &Path) -> Option<Signature> {
    ["SHA256", "SHA1"]
        .into_iter()
        .find_map(|algorithm| find_catalog(path, algorithm))
}

fn find_catalog(path: &Path, algorithm: &str) -> Option<Signature> {
    let file = File::open(path).ok()?;
    let handle = HANDLE(file.as_raw_handle());
    let algorithm_name = if algorithm == "SHA256" {
        w!("SHA256")
    } else {
        w!("SHA1")
    };
    let mut admin = 0isize;
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm_name, None, None) }.ok()?;

    let result = (|| unsafe {
        let mut hash = [0u8; 64];
        let mut size = hash.len() as u32;
        CryptCATAdminCalcHashFromFileHandle2(
            admin,
            handle,
            &mut size,
            Some(hash.as_mut_ptr()),
            None,
        )
        .ok()?;
        let hash = &mut hash[..size as usize];
        let context = CryptCATAdminEnumCatalogFromHash(admin, hash, None, None);
        if context == 0 {
            return None;
        }
        let mut catalog = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        let read_result = CryptCATCatalogInfoFromContext(context, &mut catalog, 0);
        let signature = read_result.ok().map(|()| {
            let mut tag: Vec<u16> = hash
                .iter()
                .map(|o| format!("{o:02X}"))
                .collect::<String>()
                .encode_utf16()
                .chain([0])
                .collect();
            let member = to_utf16(path.as_os_str());
            let mut info = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(catalog.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(PWSTR(tag.as_mut_ptr()).0),
                pcwszMemberFilePath: PCWSTR(member.as_ptr()),
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                hCatAdmin: admin,
                ..Default::default()
            };
            let mut data = base_data();
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous.pCatalog = &mut info;
            match call_verify(&mut data) {
                (0, publisher) => Signature::Valid { publisher },
                (code, _) => interpret(code),
            }
        });
        let _ = CryptCATAdminReleaseCatalogContext(admin, context, 0);
        signature
    })();

    unsafe {
        let _ = CryptCATAdminReleaseContext(admin, 0);
    }
    result
}

fn to_utf16(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn windows() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap())
    }

    #[test]
    fn windows_file_is_signed() {
        for path in ["System32/notepad.exe", "System32/kernel32.dll"] {
            let signature = verify(&windows().join(path));
            assert!(
                matches!(&signature, Signature::Valid { publisher } if publisher.contains("Microsoft")),
                "{path} : {signature:?}"
            );
        }
    }

    #[test]
    fn locally_built_program_is_unsigned() {
        let myself = std::env::current_exe().unwrap();
        assert_eq!(verify(&myself), Signature::Missing);
    }

    #[test]
    fn modified_signed_file_is_invalid() {
        // explorer.exe carries its signature inside the file itself.
        let mut bytes = std::fs::read(windows().join("explorer.exe")).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        let folder = tempfile::tempdir().unwrap();
        let copy_path = folder.path().join("modifie.exe");
        std::fs::write(&copy_path, bytes).unwrap();

        let signature = verify(&copy_path);
        assert!(
            matches!(signature, Signature::Invalid { .. }),
            "{signature:?}"
        );
    }
}
