//! Clues based on a file's name and location.

use std::path::{Path, PathBuf};

/// Windows programs that are often imitated, with their legitimate folders
/// (relative to C:\Windows; "" means C:\Windows itself).
pub const SYSTEM_FILES: [(&str, &[&str]); 16] = [
    ("svchost.exe", &["system32", "syswow64"]),
    ("lsass.exe", &["system32"]),
    ("csrss.exe", &["system32"]),
    ("smss.exe", &["system32"]),
    ("wininit.exe", &["system32"]),
    ("winlogon.exe", &["system32"]),
    ("services.exe", &["system32"]),
    ("spoolsv.exe", &["system32"]),
    ("taskhostw.exe", &["system32"]),
    ("dwm.exe", &["system32"]),
    ("explorer.exe", &["", "syswow64"]),
    ("conhost.exe", &["system32"]),
    ("dllhost.exe", &["system32", "syswow64"]),
    ("rundll32.exe", &["system32", "syswow64"]),
    ("runtimebroker.exe", &["system32", "syswow64"]),
    ("ctfmon.exe", &["system32", "syswow64"]),
];

/// "svch0st.exe" and "scvhost.exe" imitate "svchost.exe".
pub fn imitates_system_name(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();
    if SYSTEM_FILES.iter().any(|(s, _)| *s == name) || name == "taskhost.exe" {
        return None;
    }
    let stem = name.strip_suffix(".exe")?;
    let simplified = simplify(stem);
    SYSTEM_FILES.iter().map(|(s, _)| *s).find(|system| {
        let real = system.trim_end_matches(".exe");
        // Very short names (dwm) look alike too easily by chance.
        real.len() >= 5 && (simplified == simplify(real) || almost_identical(stem, real))
    })
}

/// Replaces characters that look alike.
fn simplify(name: &str) -> String {
    name.replace("rn", "m")
        .replace('0', "o")
        .replace(['1', 'i'], "l")
        .replace('5', "s")
}

/// One letter added, removed or changed, or two neighbouring letters swapped.
fn almost_identical(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a == b {
        return false;
    }
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[start..], &b[start..]);
    let end = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (a, b) = (&a[..a.len() - end], &b[..b.len() - end]);
    match (a.len(), b.len()) {
        (1, 0) | (0, 1) | (1, 1) => true,
        (2, 2) => a[0] == b[1] && a[1] == b[0],
        _ => false,
    }
}

pub fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// If this program has the name of a system file, is it in the right place?
pub fn is_misplaced_system_file(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return false;
    };
    let Some((_, folders)) = SYSTEM_FILES.iter().find(|(s, _)| *s == name) else {
        return false;
    };
    let windows = lowercase(&windows_dir());
    let parent = path.parent().map(lowercase).unwrap_or_default();
    // Windows backup copies (WinSxS) are legitimate.
    if parent.starts_with(&format!(r"{windows}\winsxs")) {
        return false;
    }
    !folders.iter().any(|d| {
        if d.is_empty() {
            parent == windows
        } else {
            parent == format!(r"{windows}\{d}")
        }
    })
}

fn lowercase(path: &Path) -> String {
    path.to_string_lossy()
        .to_lowercase()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_string()
}

pub fn in_temp(path: &Path) -> bool {
    let c = lowercase(path);
    c.contains(r"\appdata\local\temp\") || c.contains(r"\windows\temp\")
}

pub fn in_appdata(path: &Path) -> bool {
    lowercase(path).contains(r"\appdata\")
}

/// Spots names such as "invoice.pdf.exe".
pub fn has_double_extension(name: &str) -> bool {
    const PROGRAMS: [&str; 8] = ["exe", "scr", "com", "bat", "cmd", "vbs", "js", "ps1"];
    const DOCUMENTS: [&str; 9] = [
        "pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "mp4",
    ];
    let name = name.to_lowercase();
    let mut parts = name.rsplit('.');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(last_part), Some(before), Some(_)) => {
            PROGRAMS.contains(&last_part) && DOCUMENTS.contains(&before.trim_end())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_system_names() {
        for (fake, real) in [
            ("svch0st.exe", "svchost.exe"),
            ("scvhost.exe", "svchost.exe"),
            ("svchosts.exe", "svchost.exe"),
            ("1sass.exe", "lsass.exe"),
            ("expl0rer.exe", "explorer.exe"),
        ] {
            assert_eq!(imitates_system_name(fake), Some(real), "{fake}");
        }
    }

    #[test]
    fn real_names() {
        for name in [
            "svchost.exe",
            "taskhost.exe",
            "chrome.exe",
            "discord.exe",
            "code.exe",
            "steam.exe",
        ] {
            assert_eq!(imitates_system_name(name), None, "{name}");
        }
    }

    #[test]
    fn system_process_locations() {
        let windows = windows_dir();
        assert!(!is_misplaced_system_file(
            &windows.join(r"System32\svchost.exe")
        ));
        assert!(!is_misplaced_system_file(&windows.join("explorer.exe")));
        assert!(is_misplaced_system_file(Path::new(
            r"C:\Users\x\AppData\svchost.exe"
        )));
        assert!(!is_misplaced_system_file(Path::new(r"C:\Games\game.exe")));
    }

    #[test]
    fn double_extensions() {
        assert!(has_double_extension("invoice.pdf.exe"));
        for name in ["setup.exe", "photo.jpg", "jquery.min.js", "archive.tar.gz"] {
            assert!(!has_double_extension(name), "{name}");
        }
    }
}
