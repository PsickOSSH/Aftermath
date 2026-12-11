//! The scan modes offered to the user.

use crate::clues::{Alert, Clue, Report};
use crate::scan::{self, Analyzer, Monitor, ScanScope};
use crate::{processes, scripts, startup};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Quick,
    /// The drive (or folder) to examine entirely.
    Full(PathBuf),
    Folder(PathBuf),
    RunningOnly,
}

pub fn full_scan_warning() -> String {
    tr!(
        "A full scan examines every file on the drive: it can take several hours.",
        "L'analyse complète examine tous les fichiers du disque : elle peut durer plusieurs heures.",
        "El análisis completo examina todos los archivos del disco: puede durar varias horas.",
        "Die vollständige Prüfung untersucht alle Dateien des Laufwerks: Sie kann mehrere Stunden dauern."
    )
}

impl Analyzer {
    pub fn run(&self, mode: &Mode, monitor: &Monitor) -> Report {
        let mut report = Report::default();
        let mut visited = HashSet::new();
        if !self.rules.rejected.is_empty() {
            let (number_of, list) = (self.rules.rejected.len(), self.rules.rejected.join(" ; "));
            report.notes.push(tr!(
                "{number_of} YARA rule file(s) could not be loaded: {list}",
                "{number_of} fichier(s) de règles YARA n'ont pas pu être chargés : {list}",
                "No se pudieron cargar {number_of} archivo(s) de reglas YARA: {list}",
                "{number_of} YARA-Regeldatei(en) konnten nicht geladen werden: {list}"
            ));
        }
        let (roots, scope) = match mode {
            Mode::Folder(folder) => (vec![folder.clone()], ScanScope::Deep),
            Mode::Quick => (sensitive_folders(), ScanScope::ProgramsOnly),
            Mode::Full(root) => (vec![root.clone()], ScanScope::Everything),
            Mode::RunningOnly => (Vec::new(), ScanScope::Everything),
        };
        std::thread::scope(|threads| {
            // Files are counted while the scan starts.
            if !roots.is_empty() {
                threads.spawn(|| scan::measure(&roots, scope, monitor));
            }
            if !matches!(mode, Mode::Folder(_)) {
                self.scan_startup_and_processes(&mut visited, &mut report, monitor);
            }
            for root in &roots {
                if !report.cancelled {
                    self.scan_folder(root, scope, &mut visited, &mut report, monitor);
                }
            }
        });
        if !processes::is_admin() && !matches!(mode, Mode::Folder(_)) {
            report.notes.push(tr!("The app is not running as administrator: some files, tasks and processes are not visible.", "L'application n'est pas lancée en administrateur : certains fichiers, tâches et processus ne sont pas visibles.", "La aplicación no se ejecuta como administrador: algunos archivos, tareas y procesos no son visibles.", "Die App läuft nicht als Administrator: Manche Dateien, Aufgaben und Prozesse sind nicht sichtbar."));
        }
        report.sort_report();
        report
    }

    fn scan_startup_and_processes(
        &self,
        visited: &mut HashSet<PathBuf>,
        report: &mut Report,
        monitor: &Monitor,
    ) {
        (monitor.progress)(&tr!(
            "Looking for programs that start automatically",
            "Recherche des lancements automatiques",
            "Buscando programas que se inician solos",
            "Suche nach automatisch startenden Programmen"
        ));
        let entries = startup::collect_all(report);
        let mut at_startup = HashSet::new();
        for entry in &entries {
            if monitor.cancelled() {
                report.cancelled = true;
                return;
            }
            // The command itself may contain hidden code.
            let clues = scripts::analyze(&entry.command);
            if !clues.is_empty() {
                let mut all_clues = clues;
                all_clues.push(Clue::weak(tr!(
                    "Starts automatically.",
                    "Se lance automatiquement.",
                    "Se inicia automáticamente.",
                    "Startet automatisch."
                )));
                let mut alert = Alert::new(entry.source.clone(), all_clues);
                let command = scripts::excerpt(&entry.command, 200);
                alert.reasons.push(tr!(
                    "Command: {command}",
                    "Commande : {command}",
                    "Comando: {command}",
                    "Befehl: {command}"
                ));
                report.alerts.push(alert);
            }
            let Some(file) = &entry.file else {
                continue;
            };
            at_startup.insert(file.to_string_lossy().to_lowercase());
            if visited.insert(file.clone()) {
                (monitor.progress)(&file.display().to_string());
                let source = &entry.source;
                let context = [Clue::weak(tr!(
                    "Starts automatically ({source}).",
                    "Se lance automatiquement ({source}).",
                    "Se inicia automáticamente ({source}).",
                    "Startet automatisch ({source})."
                ))];
                let before = report.alerts.len();
                self.scan_file(file, ScanScope::Everything, &context, report);
                // Starting automatically is not unusual on its own.
                drop_trivial_alerts(report, before, &context[0], file);
            }
        }
        match processes::collect_all(monitor) {
            Ok(list) => self.scan_processes(&list, &at_startup, report, monitor),
            Err(e) => report.skip_item(
                tr!(
                    "Running processes",
                    "Processus en cours",
                    "Procesos en ejecución",
                    "Laufende Prozesse"
                ),
                e,
            ),
        }
    }
}

/// Removes an alert whose only reason is that the file starts automatically.
fn drop_trivial_alerts(report: &mut Report, since: usize, context: &Clue, file: &Path) {
    let mut i = since;
    while i < report.alerts.len() {
        let alert = &report.alerts[i];
        if alert.path.as_deref() == Some(file) && alert.reasons == [context.explanation.clone()] {
            report.alerts.remove(i);
        } else {
            i += 1;
        }
    }
}

/// The places where malware most often installs itself.
pub fn sensitive_folders() -> Vec<PathBuf> {
    let variable = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut folders: Vec<PathBuf> = [
        variable("TEMP"),
        variable("APPDATA"),
        variable("LOCALAPPDATA"),
        variable("ProgramData"),
        variable("USERPROFILE").map(|p| p.join("Downloads")),
        variable("SystemRoot").map(|p| p.join("Temp")),
    ]
    .into_iter()
    .flatten()
    .filter(|d| d.is_dir())
    .collect();
    folders.extend(
        startup::startup_folder_paths()
            .into_iter()
            .filter(|d| d.is_dir()),
    );
    folders
}

/// The drives present on the computer.
pub fn drives() -> Vec<PathBuf> {
    ('A'..='Z')
        .map(|l| PathBuf::from(format!(r"{l}:\")))
        .filter(|d| d.exists())
        .collect()
}

impl Analyzer {
    /// Prepares the analyzer with the database, rules and trust list kept in the
    /// data folder.
    pub fn load(data: &Path) -> Result<Self, String> {
        Ok(Self::new(
            crate::bazaar::load_database(data)?,
            crate::rules::RuleSet::load(Some(&data.join("rules"))),
            crate::storage::TrustList::load(data).map_err(|e| {
                tr!(
                    "unreadable trust list: {e}",
                    "liste de confiance illisible : {e}",
                    "lista de confianza ilegible: {e}",
                    "Vertrauensliste nicht lesbar: {e}"
                )
            })?,
        ))
    }
}
