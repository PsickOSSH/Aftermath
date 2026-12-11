//! File scanning: walking folders, file contents and archives.

use crate::clues::{Alert, Clue, Report};
use crate::hashes::{FileHash, HashDatabase, sha256, to_hex};
use crate::meter::{self, Meter};
use crate::rules::RuleSet;
use crate::signature::{self, Signature};
use crate::storage::TrustList;
use crate::{names, roblox, scripts};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use walkdir::WalkDir;

/// Above this size, only the file's hash is checked.
const MAX_CONTENT_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ArchiveLimits {
    /// Maximum number of nested archives that are opened.
    pub depth: u32,
    pub max_file_size: u64,
    /// Total decompressed size for an archive and everything it contains.
    pub max_total_size: u64,
    pub max_files: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            depth: 3,
            max_file_size: 50 * 1024 * 1024,
            max_total_size: 300 * 1024 * 1024,
            max_files: 5000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanScope {
    /// Programs and scripts only (quick mode).
    ProgramsOnly,
    /// Every file (full mode).
    Everything,
    /// Every file, with scripts, archives and Roblox projects (folder mode).
    Deep,
}

/// Reports progress and allows cancelling.
pub struct Monitor<'a> {
    pub cancel: &'a AtomicBool,
    pub progress: &'a (dyn Fn(&str) + Sync),
    pub meter: &'a Meter,
}

impl Monitor<'_> {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

pub struct Analyzer {
    pub database: HashDatabase,
    pub rules: RuleSet,
    pub trust: TrustList,
    pub limits: ArchiveLimits,
}

impl Analyzer {
    pub fn new(database: HashDatabase, rules: RuleSet, trust: TrustList) -> Self {
        Self {
            database,
            rules,
            trust,
            limits: ArchiveLimits::default(),
        }
    }

    /// Scans a folder (or a single file). Links and junctions found along the way
    /// are not followed.
    pub fn scan_folder(
        &self,
        root: &Path,
        scope: ScanScope,
        visited: &mut HashSet<PathBuf>,
        report: &mut Report,
        monitor: &Monitor,
    ) {
        if let Err(e) = fs::metadata(root) {
            report.skip_item(root.display().to_string(), explain(&e));
            return;
        }
        monitor.meter.start();
        // One thread walks the folder, the others scan the files.
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        let (sender, receiver) = sync_channel::<(PathBuf, u64)>(threads * 4);
        let receiver = Mutex::new(receiver);
        std::thread::scope(|thread_scope| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    thread_scope.spawn(|| {
                        let mut partial = Report::default();
                        loop {
                            // The lock is released before scanning.
                            let next_item = receiver.lock().map(|r| r.recv());
                            let Ok(Ok((path, cost))) = next_item else {
                                break;
                            };
                            if !monitor.cancelled() {
                                (monitor.progress)(&path.display().to_string());
                                self.scan_file(&path, scope, &[], &mut partial);
                                monitor.meter.advance(cost);
                            }
                        }
                        partial
                    })
                })
                .collect();

            for entry in WalkDir::new(root).follow_links(false) {
                if monitor.cancelled() {
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        let reason = match e.io_error() {
                            Some(io) => explain(io),
                            None => e.to_string(),
                        };
                        let path = e.path().unwrap_or(root).display().to_string();
                        report.skip_item(path, reason);
                        continue;
                    }
                };
                if entry.file_type().is_dir() {
                    continue;
                }
                let path = entry.path();
                if entry.file_type().is_symlink() && entry.depth() > 0 {
                    let reason = tr!(
                        "system link, not followed",
                        "lien système, non suivi",
                        "enlace del sistema, no seguido",
                        "Systemverknüpfung, nicht verfolgt"
                    );
                    report.skip_item(path.display().to_string(), reason);
                    continue;
                }
                if !in_scope(path, scope) {
                    continue;
                }
                let cost = cost_of(&entry);
                if !visited.insert(path.to_path_buf()) {
                    // Already scanned, but it was counted in the total.
                    monitor.meter.advance(cost);
                    continue;
                }
                if sender.send((path.to_path_buf(), cost)).is_err() {
                    break;
                }
            }
            drop(sender);

            for worker in workers {
                match worker.join() {
                    Ok(partial) => report.merge(partial),
                    Err(_) => report.skip_item(
                        root.display().to_string(),
                        tr!(
                            "part of the scan failed",
                            "une partie de l'analyse a échoué",
                            "una parte del análisis ha fallado",
                            "ein Teil der Prüfung ist fehlgeschlagen"
                        ),
                    ),
                }
            }
        });
        if monitor.cancelled() {
            report.cancelled = true;
        }
    }

    /// `context`: clues external to the file (starts automatically...).
    /// They do not count if the file has a valid signature.
    pub fn scan_file(&self, path: &Path, scope: ScanScope, context: &[Clue], report: &mut Report) {
        let target = path.display().to_string();
        let file_info = match fs::metadata(path) {
            Ok(i) => i,
            Err(e) => return report.skip_item(target, explain(&e)),
        };
        // Reading an "online-only" file (OneDrive) would download it.
        const OFFLINE: u32 = 0x1000;
        const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        if file_info.file_attributes() & (OFFLINE | RECALL_ON_DATA_ACCESS) != 0 {
            let reason = tr!(
                "online-only file, not downloaded",
                "fichier stocké en ligne uniquement, pas téléchargé",
                "archivo solo en línea, no descargado",
                "nur online gespeicherte Datei, nicht heruntergeladen"
            );
            return report.skip_item(target, reason);
        }

        let read_result = if file_info.len() <= MAX_CONTENT_SIZE {
            fs::read(path).and_then(|o| Ok((sha256(&o[..])?, Some(o))))
        } else {
            File::open(path).and_then(sha256).map(|e| (e, None))
        };
        let (hash, bytes) = match read_result {
            Ok(r) => r,
            Err(e) => return report.skip_item(target, explain(&e)),
        };
        report.files_scanned += 1;

        let mut clues = self.hash_clues(&hash);
        if clues.is_empty() && self.trust.contains(&hash) {
            return;
        }

        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let first_inner_alert = report.alerts.len();
        match &bytes {
            Some(bytes) => {
                let mut budget = Budget::new(&self.limits);
                clues.extend(self.examine_content(
                    &target,
                    &name,
                    bytes,
                    scope,
                    0,
                    &mut budget,
                    report,
                ));
            }
            None => report.skip_item(
                target.clone(),
                tr!(
                    "over 64 MB: only the hash was checked",
                    "plus de 64 Mo : seule l'empreinte a été vérifiée",
                    "más de 64 MB: solo se comprobó la huella",
                    "über 64 MB: nur der Hashwert wurde geprüft"
                ),
            ),
        }
        // Alerts found inside point back to the actual file.
        for alert in &mut report.alerts[first_inner_alert..] {
            alert.path = Some(path.to_path_buf());
            alert.hash = Some(hash);
        }

        if names::has_double_extension(&name) {
            clues.push(Clue::weak(tr!(
                "Double extension: this program is named to look like a document.",
                "Double extension : ce programme ressemble à un document par son nom.",
                "Doble extensión: el nombre de este programa imita a un documento.",
                "Doppelte Endung: Der Name dieses Programms täuscht ein Dokument vor."
            )));
        }

        let signature = signature::is_signable(path).then(|| signature::verify(path));
        match &signature {
            Some(Signature::Valid { publisher }) => {
                if !clues.is_empty() {
                    clues.push(Clue {
                        weight: 0,
                        certain: false,
                        explanation: tr!("Valid signature, publisher: {publisher}. That is not enough to call it safe.", "Signature valide, éditeur : {publisher}. Cela ne suffit pas à le déclarer sûr.", "Firma válida, editor: {publisher}. Eso no basta para considerarlo seguro.", "Gültige Signatur, Herausgeber: {publisher}. Das allein macht die Datei nicht sicher."),
                    });
                }
            }
            Some(s @ Signature::Invalid { .. }) => {
                clues.push(Clue::strong(format!("{}.", s.describe())));
                clues.extend_from_slice(context);
            }
            Some(Signature::Missing) => {
                clues.push(Clue::weak(tr!(
                    "Not signed: the publisher cannot be verified.",
                    "Pas de signature : l'éditeur ne peut pas être vérifié.",
                    "Sin firma: no se puede verificar el editor.",
                    "Nicht signiert: Der Herausgeber kann nicht geprüft werden."
                )));
                if names::in_temp(path) {
                    clues.push(Clue::weak(tr!(
                        "Located in a temporary folder.",
                        "Placé dans un dossier temporaire.",
                        "Está en una carpeta temporal.",
                        "Liegt in einem temporären Ordner."
                    )));
                }
                if let Some(real) = names::imitates_system_name(&name) {
                    clues.push(Clue::medium(tr!(
                        "Its name imitates '{real}', a Windows program.",
                        "Son nom imite « {real} », un programme de Windows.",
                        "Su nombre imita a «{real}», un programa de Windows.",
                        "Der Name ahmt „{real}“ nach, ein Windows-Programm."
                    )));
                }
                clues.extend_from_slice(context);
            }
            Some(Signature::Expired) => {
                clues.push(Clue::minor(tr!(
                    "Expired signature: common with old software.",
                    "Signature expirée : fréquent sur d'anciens logiciels.",
                    "Firma caducada: habitual en programas antiguos.",
                    "Abgelaufene Signatur: bei alter Software üblich."
                )));
                clues.extend_from_slice(context);
            }
            Some(s @ Signature::Unknown { .. }) => {
                clues.push(Clue::minor(s.describe()));
                clues.extend_from_slice(context);
            }
            None => clues.extend_from_slice(context),
        }

        if !clues.is_empty() {
            let mut alert = Alert::new(target, clues);
            alert.path = Some(path.to_path_buf());
            alert.hash = Some(hash);
            report.alerts.push(alert);
        }
    }

    fn hash_clues(&self, hash: &FileHash) -> Vec<Clue> {
        match self.database.lookup(hash) {
            Some(name) => {
                let hex = to_hex(hash);
                vec![Clue::certain(tr!(
                    "File identical to a known threat: {name} (SHA-256 {hex}).",
                    "Fichier identique à une menace connue : {name} (SHA-256 {hex}).",
                    "Archivo idéntico a una amenaza conocida: {name} (SHA-256 {hex}).",
                    "Datei identisch mit einer bekannten Bedrohung: {name} (SHA-256 {hex})."
                ))]
            }
            None => Vec::new(),
        }
    }

    /// Examines the content of a file, whether it is on disk or inside an archive.
    /// Roblox scripts and archive entries get their own alerts in the report.
    #[allow(clippy::too_many_arguments)]
    fn examine_content(
        &self,
        target: &str,
        name: &str,
        bytes: &[u8],
        scope: ScanScope,
        level: u32,
        budget: &mut Budget,
        report: &mut Report,
    ) -> Vec<Clue> {
        let mut clues = match self.rules.analyze(bytes) {
            Ok(i) => i,
            Err(e) => {
                report.skip_item(
                    target,
                    tr!(
                        "YARA rules interrupted: {e}",
                        "règles YARA interrompues : {e}",
                        "reglas YARA interrumpidas: {e}",
                        "YARA-Regeln abgebrochen: {e}"
                    ),
                );
                Vec::new()
            }
        };
        if scope != ScanScope::Deep {
            return clues;
        }

        if scripts::is_script(name) {
            clues.extend(scripts::analyze(&scripts::to_text(bytes)));
        }
        if roblox::is_project(name) {
            match roblox::analyze(name, bytes) {
                Ok(summary) => {
                    for script in summary.suspects {
                        let (name, line) = (&script.path, script.line);
                        report.alerts.push(Alert::new(
                            tr!(
                                "{target} > {name}, line {line}",
                                "{target} > {name}, ligne {line}",
                                "{target} > {name}, línea {line}",
                                "{target} > {name}, Zeile {line}"
                            ),
                            script.clues,
                        ));
                    }
                }
                Err(e) => report.skip_item(
                    target,
                    tr!(
                        "unreadable project: {e}",
                        "projet illisible : {e}",
                        "proyecto ilegible: {e}",
                        "Projekt nicht lesbar: {e}"
                    ),
                ),
            }
        }

        let extension = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_lowercase())
            .unwrap_or_default();
        if matches!(extension.as_str(), "zip" | "jar" | "apk") {
            self.examine_zip(target, bytes, level + 1, budget, report);
        } else if matches!(
            extension.as_str(),
            "rar" | "7z" | "cab" | "iso" | "gz" | "tar"
        ) {
            report.skip_item(
                target,
                tr!(
                    "unsupported archive format: the content was not examined",
                    "format d'archive non pris en charge : le contenu n'a pas été examiné",
                    "formato de archivo comprimido no compatible: no se ha examinado el contenido",
                    "Archivformat nicht unterstützt: Inhalt wurde nicht geprüft"
                ),
            );
        }
        clues
    }

    fn examine_zip(
        &self,
        target: &str,
        bytes: &[u8],
        level: u32,
        budget: &mut Budget,
        report: &mut Report,
    ) {
        if level > self.limits.depth {
            let n = self.limits.depth;
            return report.skip_item(
                target,
                tr!(
                    "more than {n} nested archives: content not opened",
                    "plus de {n} archives imbriquées : contenu non ouvert",
                    "más de {n} archivos comprimidos anidados: contenido no abierto",
                    "mehr als {n} verschachtelte Archive: Inhalt nicht geöffnet"
                ),
            );
        }
        let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
            Ok(a) => a,
            Err(e) => {
                let reason = tr!(
                    "unreadable archive: {e}",
                    "archive illisible : {e}",
                    "archivo comprimido ilegible: {e}",
                    "Archiv nicht lesbar: {e}"
                );
                return report.skip_item(target, reason);
            }
        };
        for number in 0..archive.len() {
            if budget.files == 0 {
                let reason = tr!(
                    "archive contains too many files: stopped",
                    "archive contenant trop de fichiers : arrêt",
                    "el archivo comprimido contiene demasiados archivos: detenido",
                    "Archiv enthält zu viele Dateien: abgebrochen"
                );
                return report.skip_item(target, reason);
            }
            budget.files -= 1;

            let raw_name = archive
                .name_for_index(number)
                .and_then(Result::ok)
                .map(|n| n.into_owned())
                .unwrap_or_else(|| {
                    tr!(
                        "file {number}",
                        "fichier {number}",
                        "archivo {number}",
                        "Datei {number}"
                    )
                });
            let inner = format!("{target} > {raw_name}");
            let mut file = match archive.by_index(number) {
                Ok(f) => f,
                Err(e) => {
                    report.skip_item(
                        inner,
                        tr!(
                            "protected or unreadable: {e}",
                            "protégé ou illisible : {e}",
                            "protegido o ilegible: {e}",
                            "geschützt oder nicht lesbar: {e}"
                        ),
                    );
                    continue;
                }
            };
            if file.is_dir() {
                continue;
            }
            // The declared size may lie: the actual read is limited too.
            let maximum = self.limits.max_file_size.min(budget.bytes);
            let mut content = Vec::new();
            if let Err(e) = (&mut file).take(maximum + 1).read_to_end(&mut content) {
                report.skip_item(
                    inner,
                    tr!(
                        "protected or unreadable: {e}",
                        "protégé ou illisible : {e}",
                        "protegido o ilegible: {e}",
                        "geschützt oder nicht lesbar: {e}"
                    ),
                );
                continue;
            }
            if content.len() as u64 > maximum {
                let reason = tr!(
                    "too large once decompressed: skipped",
                    "trop gros une fois décompressé : ignoré",
                    "demasiado grande al descomprimir: omitido",
                    "entpackt zu groß: übersprungen"
                );
                report.skip_item(inner, reason);
                continue;
            }
            budget.bytes -= content.len() as u64;
            drop(file);

            let name = raw_name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("")
                .to_string();
            let hash = match sha256(&content[..]) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let mut clues = self.hash_clues(&hash);
            if clues.is_empty() && self.trust.contains(&hash) {
                continue;
            }
            clues.extend(self.examine_content(
                &inner,
                &name,
                &content,
                ScanScope::Deep,
                level,
                budget,
                report,
            ));
            if names::has_double_extension(&name) {
                clues.push(Clue::weak(tr!(
                    "Double extension: this program is named to look like a document.",
                    "Double extension : ce programme ressemble à un document par son nom.",
                    "Doble extensión: el nombre de este programa imita a un documento.",
                    "Doppelte Endung: Der Name dieses Programms täuscht ein Dokument vor."
                )));
            }
            if !clues.is_empty() {
                report.alerts.push(Alert::new(inner, clues));
            }
        }
    }
}

struct Budget {
    bytes: u64,
    files: usize,
}

impl Budget {
    fn new(limits: &ArchiveLimits) -> Self {
        Self {
            bytes: limits.max_total_size,
            files: limits.max_files,
        }
    }
}

fn in_scope(path: &Path, scope: ScanScope) -> bool {
    scope != ScanScope::ProgramsOnly || is_program(path)
}

fn cost_of(entry: &walkdir::DirEntry) -> u64 {
    meter::cost(entry.metadata().map_or(0, |m| m.len()))
}

/// Counts the work ahead, without reading any file, so that progress can be
/// shown as a percentage.
pub(crate) fn measure(roots: &[PathBuf], scope: ScanScope, monitor: &Monitor) {
    // `read_dir` rather than WalkDir: Windows gives each file's size along with
    // the listing, which makes counting many times faster.
    let mut folders = Vec::new();
    for root in roots {
        match fs::metadata(root) {
            Ok(info) if info.is_dir() => folders.push(root.clone()),
            Ok(info) => monitor.meter.expect(meter::cost(info.len())),
            Err(_) => {}
        }
    }
    while let Some(folder) = folders.pop() {
        if monitor.cancelled() {
            return;
        }
        let Ok(items) = fs::read_dir(folder) else {
            continue;
        };
        for item in items.flatten() {
            let Ok(kind) = item.file_type() else { continue };
            if kind.is_dir() {
                folders.push(item.path());
            } else if !kind.is_symlink() && in_scope(&item.path(), scope) {
                let size = item.metadata().map_or(0, |m| m.len());
                monitor.meter.expect(meter::cost(size));
            }
        }
    }
    monitor.meter.counting_finished();
}

pub fn is_program(path: &Path) -> bool {
    const EXTENSIONS: [&str; 16] = [
        "exe", "dll", "sys", "msi", "scr", "com", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js",
        "wsf", "hta", "jar",
    ];
    path.extension()
        .is_some_and(|e| EXTENSIONS.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

pub fn explain(error: &io::Error) -> String {
    // 32 and 33: file open or locked by another program.
    match (error.kind(), error.raw_os_error()) {
        (_, Some(32 | 33)) => tr!(
            "file in use by another program",
            "file in use by another program",
            "archivo en uso por otro programa",
            "Datei wird von einem anderen Programm verwendet"
        ),
        // 225: Windows Defender blocks the read.
        (_, Some(225)) => tr!(
            "blocked by the antivirus: check Windows Security",
            "bloqué par l'antivirus : consulte Sécurité Windows",
            "bloqueado por el antivirus: revisa Seguridad de Windows",
            "vom Virenschutz blockiert: siehe Windows-Sicherheit"
        ),
        (io::ErrorKind::PermissionDenied, _) => tr!(
            "access denied (administrator rights may be required)",
            "accès refusé (les droits administrateur peuvent être nécessaires)",
            "acceso denegado (pueden hacer falta permisos de administrador)",
            "Zugriff verweigert (eventuell sind Administratorrechte nötig)"
        ),
        (io::ErrorKind::NotFound, _) => tr!(
            "not found",
            "introuvable",
            "no encontrado",
            "nicht gefunden"
        ),
        _ => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clues::Level;
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use zip::write::SimpleFileOptions;

    fn analyzer(threat: &[u8], data: &Path) -> Analyzer {
        let mut database = HashDatabase::default();
        database
            .add_list(&format!("{};Sample", to_hex(&sha256(threat).unwrap())))
            .unwrap();
        Analyzer::new(
            database,
            RuleSet::load(None),
            TrustList::load(data).unwrap(),
        )
    }

    fn run(analyzer: &Analyzer, root: &Path, scope: ScanScope) -> Report {
        let mut report = Report::default();
        let cancel = AtomicBool::new(false);
        let monitor = Monitor {
            cancel: &cancel,
            progress: &|_| {},
            meter: &Meter::default(),
        };
        analyzer.scan_folder(root, scope, &mut HashSet::new(), &mut report, &monitor);
        report.sort_report();
        report
    }

    fn zip_with(name: &str, content: &[u8]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content).unwrap();
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn known_locked_and_double_extension_files() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("sub")).unwrap();
        fs::write(d.path().join("sub/known.txt"), "harmless fake virus").unwrap();
        fs::write(d.path().join("invoice.pdf.bat"), "rem nothing").unwrap();
        let locked = d.path().join("locked.bin");
        fs::write(&locked, "content").unwrap();
        // share_mode(0) prevents anyone else from opening the file at the same time.
        let _lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();

        let a = analyzer(b"harmless fake virus", data.path());
        let report = run(&a, d.path(), ScanScope::Deep);

        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.alerts.len(), 2);
        assert_eq!(report.alerts[0].level, Level::Malicious);
        assert!(report.alerts[0].target.ends_with("known.txt"));
        assert_eq!(report.alerts[1].level, Level::Information);
        assert_eq!(report.skipped[0].reason, "file in use by another program");
    }

    #[test]
    fn progress_reaches_the_end() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a.txt"), "a").unwrap();
        fs::write(d.path().join("b.txt"), vec![0; 500_000]).unwrap();
        let analyzer = analyzer(b"other", data.path());
        let meter = Meter::default();
        let monitor = Monitor {
            cancel: &AtomicBool::new(false),
            progress: &|_| {},
            meter: &meter,
        };
        assert_eq!(meter.estimate(), None);

        analyzer.run(&crate::Mode::Folder(d.path().to_path_buf()), &monitor);

        assert_eq!(meter.estimate().unwrap().percent, 99);
    }

    #[test]
    fn trusted_file_is_not_reported() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        fs::write(d.path().join("invoice.pdf.bat"), "rem nothing").unwrap();
        let mut a = analyzer(b"other", data.path());
        a.trust
            .add(sha256(&b"rem nothing"[..]).unwrap(), "mine")
            .unwrap();

        assert!(run(&a, d.path(), ScanScope::Deep).alerts.is_empty());
    }

    #[test]
    fn script_hidden_in_nested_archive() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let script = crate::scripts::tests::harmless_command();
        let inner_zip = zip_with("run.bat", script.as_bytes());
        fs::write(
            d.path().join("parcel.zip"),
            zip_with("inside.zip", &inner_zip),
        )
        .unwrap();

        let a = analyzer(b"other", data.path());
        let report = run(&a, d.path(), ScanScope::Deep);

        assert_eq!(report.alerts.len(), 1);
        assert_eq!(report.alerts[0].level, Level::Suspect);
        assert!(
            report.alerts[0]
                .target
                .ends_with("parcel.zip > inside.zip > run.bat")
        );
        // The alert points to the real file, for quarantine.
        assert!(
            report.alerts[0]
                .path
                .as_ref()
                .unwrap()
                .ends_with("parcel.zip")
        );
    }

    #[test]
    fn too_deep_archives_are_not_opened() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let mut content = zip_with("end.txt", b"end");
        for _ in 0..5 {
            content = zip_with("again.zip", &content);
        }
        fs::write(d.path().join("doll.zip"), content).unwrap();

        let a = analyzer(b"other", data.path());
        let report = run(&a, d.path(), ScanScope::Deep);

        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].reason.contains("nested"));
    }

    #[test]
    fn decompression_bomb_is_stopped() {
        let d = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("big.zip"),
            zip_with("zeros.bin", &[0; 100_000]),
        )
        .unwrap();

        let mut a = analyzer(b"other", data.path());
        a.limits.max_file_size = 1000;
        let report = run(&a, d.path(), ScanScope::Deep);

        assert!(report.skipped[0].reason.contains("too large"));
    }
}
