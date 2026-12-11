//! API keys are stored in the Windows Credential Manager, encrypted for your
//! account. They are never written to a file.

use windows::Win32::Security::Credentials::*;
use windows::core::{HSTRING, PWSTR};

#[derive(Debug, Clone, Copy)]
pub enum Service {
    MalwareBazaar,
    VirusTotal,
}

impl Service {
    fn name(self) -> HSTRING {
        HSTRING::from(match self {
            Self::MalwareBazaar => "Aftermath/MalwareBazaar",
            Self::VirusTotal => "Aftermath/VirusTotal",
        })
    }
}

pub fn save(service: Service, key: &str) -> Result<(), String> {
    let key = key.trim();
    // A valid key only contains letters, digits, - and _.
    if key.is_empty()
        || key.len() > 256
        || !key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(tr!(
            "this key does not have a valid format",
            "cette clé n'a pas un format valable",
            "esta clave no tiene un formato válido",
            "dieser Schlüssel hat kein gültiges Format"
        ));
    }
    let mut name: Vec<u16> = service.name().to_vec();
    name.push(0);
    let mut bytes = key.as_bytes().to_vec();
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(name.as_mut_ptr()),
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    unsafe { CredWriteW(&credential, 0) }.map_err(|e| e.message())
}

pub fn read(service: Service) -> Option<String> {
    let mut pointer = std::ptr::null_mut();
    unsafe {
        CredReadW(&service.name(), CRED_TYPE_GENERIC, None, &mut pointer).ok()?;
        let credential = &*pointer;
        let bytes = std::slice::from_raw_parts(
            credential.CredentialBlob,
            credential.CredentialBlobSize as usize,
        );
        let key = String::from_utf8(bytes.to_vec()).ok();
        CredFree(pointer as *const _);
        key
    }
}

pub fn forget(service: Service) -> Result<(), String> {
    if read(service).is_none() {
        return Ok(());
    }
    unsafe { CredDeleteW(&service.name(), CRED_TYPE_GENERIC, None) }.map_err(|e| e.message())
}
