//! Everything that starts automatically: Run registry keys, startup folders,
//! scheduled tasks and services. Read only.

use crate::clues::Report;
use crate::names::windows_dir;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{Interface, PCWSTR};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

#[derive(Debug, Clone)]
pub struct StartupEntry {
    /// Where this automatic start comes from, in plain words.
    pub source: String,
    pub command: String,
    /// The program that will be launched, if it could be found.
    pub file: Option<PathBuf>,
}

impl StartupEntry {
    fn new(source: String, command: String) -> Self {
        let file = program_of(&command);
        Self {
            source,
            command,
            file,
        }
    }
}

pub fn collect_all(report: &mut Report) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    run_keys(&mut entries);
    startup_folders(&mut entries, report);
    scheduled_tasks(&mut entries, report);
    services(&mut entries, report);
    entries
}

fn run_keys(entries: &mut Vec<StartupEntry>) {
    const KEYS: [&str; 4] = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ];
    for (root, root_name) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
        for path in KEYS {
            let Ok(key) = RegKey::predef(root).open_subkey_with_flags(path, KEY_READ) else {
                continue;
            };
            for (name, _) in key.enum_values().flatten() {
                if let Ok(command) = key.get_value::<String, _>(&name) {
                    let location = format!(r"{root_name}\{path}");
                    entries.push(StartupEntry::new(
                        tr!(
                            "Registry {location}: {name}",
                            "Registre {location} : {name}",
                            "Registro {location}: {name}",
                            "Registrierung {location}: {name}"
                        ),
                        command,
                    ));
                }
            }
        }
    }
}

pub fn startup_folder_paths() -> Vec<PathBuf> {
    ["APPDATA", "ProgramData"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|database| {
            PathBuf::from(database).join(r"Microsoft\Windows\Start Menu\Programs\Startup")
        })
        .collect()
}

fn startup_folders(entries: &mut Vec<StartupEntry>, report: &mut Report) {
    for folder in startup_folder_paths() {
        let items = match std::fs::read_dir(&folder) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                report.skip_item(folder.display().to_string(), crate::scan::explain(&e));
                continue;
            }
        };
        for item in items.flatten() {
            let path = item.path();
            if path.is_dir() || item.file_name().eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let location = path.display();
            let source = tr!(
                "Startup folder: {location}",
                "Dossier de démarrage : {location}",
                "Carpeta de inicio: {location}",
                "Autostart-Ordner: {location}"
            );
            let is_shortcut = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            if is_shortcut && let Some((file, arguments)) = read_shortcut(&path) {
                entries.push(StartupEntry {
                    source,
                    command: format!("\"{}\" {arguments}", file.display()),
                    file: Some(file),
                });
            } else {
                entries.push(StartupEntry {
                    source,
                    command: path.display().to_string(),
                    file: Some(path),
                });
            }
        }
    }
}

/// Asks Windows for the target of a shortcut, without opening it.
fn read_shortcut(path: &Path) -> Option<(PathBuf, String)> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        let initialised = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let result = (|| {
            let link: IShellLinkW =
                CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
            let file: IPersistFile = link.cast().ok()?;
            file.Load(PCWSTR(wide.as_ptr()), STGM_READ).ok()?;
            let mut target = [0u16; 1024];
            link.GetPath(&mut target, std::ptr::null_mut(), 0).ok()?;
            let mut arguments = [0u16; 1024];
            let _ = link.GetArguments(&mut arguments);
            let target = until_nul(&target);
            (!target.is_empty()).then(|| (PathBuf::from(target), until_nul(&arguments)))
        })();
        if initialised.is_ok() {
            CoUninitialize();
        }
        result
    }
}

fn until_nul(text: &[u16]) -> String {
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

fn scheduled_tasks(entries: &mut Vec<StartupEntry>, report: &mut Report) {
    let root = windows_dir().join(r"System32\Tasks");
    let mut denied = 0;
    for item in walkdir::WalkDir::new(&root) {
        let item = match item {
            Ok(e) => e,
            Err(_) => {
                denied += 1;
                continue;
            }
        };
        if !item.file_type().is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(item.path()) else {
            denied += 1;
            continue;
        };
        let name = item
            .path()
            .strip_prefix(&root)
            .unwrap_or(item.path())
            .display()
            .to_string();
        for command in task_commands(&crate::scripts::to_text(&bytes)) {
            let source = tr!(
                "Scheduled task: {name}",
                "Tâche planifiée : {name}",
                "Tarea programada: {name}",
                "Geplante Aufgabe: {name}"
            );
            entries.push(StartupEntry::new(source, command));
        }
    }
    if denied > 0 {
        report.skip_item(
            root.display().to_string(),
            tr!("{denied} unreadable scheduled task(s) or folder(s) (administrator rights required)", "{denied} tâche(s) planifiée(s) ou dossier(s) illisibles (droits administrateur nécessaires)", "{denied} tarea(s) programada(s) o carpeta(s) ilegibles (se necesitan permisos de administrador)", "{denied} geplante Aufgabe(n) oder Ordner nicht lesbar (Administratorrechte nötig)"),
        );
    }
}

fn task_commands(xml: &str) -> Vec<String> {
    xml.split("<Exec>")
        .skip(1)
        .filter_map(|block| {
            let block = block.split("</Exec>").next()?;
            let program = xml_tag(block, "Command")?;
            let program = program.trim().trim_matches('"');
            Some(match xml_tag(block, "Arguments") {
                Some(arguments) => format!("\"{program}\" {arguments}"),
                None => format!("\"{program}\""),
            })
        })
        .collect()
}

fn xml_tag(xml: &str, name: &str) -> Option<String> {
    let start = xml.split_once(&format!("<{name}>"))?.1;
    let value = start.split_once(&format!("</{name}>"))?.0;
    Some(
        value
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

fn services(entries: &mut Vec<StartupEntry>, report: &mut Report) {
    let path = r"SYSTEM\CurrentControlSet\Services";
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) else {
        report.skip_item(
            tr!(
                "Windows services",
                "Services Windows",
                "Servicios de Windows",
                "Windows-Dienste"
            ),
            tr!(
                "list not accessible",
                "liste inaccessible",
                "lista inaccesible",
                "Liste nicht zugänglich"
            ),
        );
        return;
    };
    for name in key.enum_keys().flatten() {
        let Ok(service) = key.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        // Start: 4 means disabled.
        if service.get_value::<u32, _>("Start").is_ok_and(|s| s == 4) {
            continue;
        }
        if let Ok(command) = service.get_value::<String, _>("ImagePath") {
            let source = tr!(
                "Service: {name}",
                "Service : {name}",
                "Servicio: {name}",
                "Dienst: {name}"
            );
            entries.push(StartupEntry::new(source, command));
        }
        // Services hosted by svchost load a DLL.
        if let Ok(parameters) = service.open_subkey_with_flags("Parameters", KEY_READ)
            && let Ok(dll) = parameters.get_value::<String, _>("ServiceDll")
        {
            let source = tr!(
                "Service: {name} (DLL)",
                "Service : {name} (DLL)",
                "Servicio: {name} (DLL)",
                "Dienst: {name} (DLL)"
            );
            entries.push(StartupEntry::new(source, dll));
        }
    }
}

/// Expands variables such as %APPDATA%.
fn expand_vars(text: &str) -> String {
    let mut result = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else { break };
        match std::env::var(&after[..end]) {
            Ok(value) => {
                result += &rest[..start];
                result += &value;
                rest = &after[end + 1..];
            }
            Err(_) => {
                result += &rest[..start + 1];
                rest = after;
            }
        }
    }
    result + rest
}

/// Finds the file launched by a command line.
pub fn program_of(command: &str) -> Option<PathBuf> {
    let windows = windows_dir();
    let mut text = expand_vars(command.trim());
    if let Some(rest) = text.strip_prefix(r"\??\") {
        text = rest.to_string();
    }
    let lower = text.to_lowercase();
    if lower.starts_with(r"\systemroot\") {
        text = format!(r"{}\{}", windows.display(), &text[12..]);
    } else if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        text = format!(r"{}\{text}", windows.display());
    }

    if let Some(rest) = text.strip_prefix('"') {
        return locate(rest.split('"').next()?);
    }
    // Without quotes, a path may contain spaces: try longer and longer pieces.
    text.match_indices(' ')
        .map(|(i, _)| i)
        .chain([text.len()])
        .find_map(|end| locate(&text[..end]))
}

fn locate(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let path = PathBuf::from(name);
    let with_variants = |c: PathBuf| {
        let with_exe = PathBuf::from(format!("{}.exe", c.display()));
        [c, with_exe].into_iter().find(|p| p.is_file())
    };
    if path.is_absolute() {
        return with_variants(path);
    }
    // A bare name ("powershell.exe") is searched the way Windows would.
    let windows = windows_dir();
    let paths = std::env::var_os("PATH").unwrap_or_default();
    [windows.join("System32"), windows]
        .into_iter()
        .chain(std::env::split_paths(&paths))
        .find_map(|d| with_variants(d.join(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_program_of_a_command() {
        let notepad = windows_dir().join(r"System32\notepad.exe");
        for command in [
            r#""%SystemRoot%\System32\notepad.exe" /x"#,
            r"%SystemRoot%\System32\notepad.exe file.txt",
            r"\SystemRoot\System32\notepad.exe",
            r"system32\notepad.exe",
            "notepad.exe",
        ] {
            let was_found = program_of(command).unwrap_or_else(|| panic!("{command}"));
            assert_eq!(
                was_found.to_string_lossy().to_lowercase(),
                notepad.to_string_lossy().to_lowercase(),
                "{command}"
            );
        }
    }

    #[test]
    fn unquoted_path_with_spaces() {
        let folder = tempfile::tempdir().unwrap();
        let subfolder = folder.path().join("My Program");
        std::fs::create_dir(&subfolder).unwrap();
        std::fs::write(subfolder.join("app.exe"), "x").unwrap();
        let command = format!(r"{}\app.exe --quiet", subfolder.display());
        assert_eq!(program_of(&command), Some(subfolder.join("app.exe")));
    }

    #[test]
    fn reads_a_scheduled_task() {
        let xml = r"<Actions><Exec><Command>C:\a b\x.exe</Command><Arguments>-q &amp; -v</Arguments></Exec></Actions>";
        assert_eq!(task_commands(xml), [r#""C:\a b\x.exe" -q & -v"#]);
    }

    #[test]
    fn collection_finds_services() {
        let mut report = Report::default();
        let entries = collect_all(&mut report);
        assert!(entries.iter().any(|e| e.source.starts_with("Service")));
    }
}
