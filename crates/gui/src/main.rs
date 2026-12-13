#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod preferences;
mod results;
mod settings;
mod tasks;
mod updates;

use eframe::egui;
use engine::meter::{Estimate, describe_counting, describe_remaining};
use engine::modes::{Mode, drives, full_scan_warning};
use engine::secrets::{self, Service};
use engine::{Report, processes, quarantine, storage::data_dir, tr};
use preferences::Preferences;
use std::path::PathBuf;

fn main() -> eframe::Result {
    // A folder passed as an argument is scanned immediately.
    let folder = std::env::args_os().nth(1).map(PathBuf::from);
    // The window and taskbar icon.
    let logo = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/logo.png"))
        .expect("the built-in logo is a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(logo.clone())
            .with_inner_size([900.0, 700.0])
            .with_min_inner_size([600.0, 450.0]),
        ..Default::default()
    };
    let preferences = Preferences::load();
    eframe::run_native(
        // Internal name; the displayed title is translated.
        "Aftermath",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_zoom_factor(1.15);
            preferences.apply(&cc.egui_ctx);
            let size = [logo.width as usize, logo.height as usize];
            let texture = cc.egui_ctx.load_texture(
                "logo",
                egui::ColorImage::from_rgba_unmultiplied(size, &logo.rgba),
                // Mipmaps keep it smooth once shrunk.
                egui::TextureOptions {
                    mipmap_mode: Some(egui::TextureFilter::Linear),
                    ..egui::TextureOptions::LINEAR
                },
            );
            let mut app = Application {
                logo: Some(texture),
                preferences,
                ..Default::default()
            };
            if preferences.check_updates {
                app.updates.check(cc.egui_ctx.clone());
            }
            if let Some(folder) = folder.filter(|d| d.exists()) {
                app.choice = Choice::Folder;
                app.folder = Some(folder);
                app.run(&cc.egui_ctx);
            }
            Ok(Box::new(app))
        }),
    )
}

#[derive(Default, PartialEq, Clone, Copy)]
enum Tab {
    #[default]
    Scan,
    Quarantine,
    Settings,
}

#[derive(Default, PartialEq, Clone, Copy)]
enum Choice {
    #[default]
    Quick,
    Full,
    Folder,
    RunningOnly,
}

#[derive(Default)]
enum State {
    #[default]
    Home,
    Running(tasks::ScanTask),
    Results(Report),
}

/// Action waiting for confirmation.
#[derive(Clone)]
enum Action {
    Quarantine {
        path: PathBuf,
        reason: String,
    },
    Trust {
        hash: engine::FileHash,
        name: String,
    },
    Stop {
        pid: u32,
        path: Option<PathBuf>,
    },
    Restore {
        id: String,
        origin: PathBuf,
    },
}

impl Action {
    fn question(&self) -> String {
        match self {
            Self::Quarantine { path, .. } => {
                let location = path.display();
                tr!(
                    "Quarantine this file?\n\n{location}\n\nIt will no longer be able to run. You can restore it.",
                    "Mettre ce fichier en quarantaine ?\n\n{location}\n\nIl ne pourra plus s'exécuter. Tu pourras le restaurer.",
                    "¿Poner este archivo en cuarentena?\n\n{location}\n\nYa no podrá ejecutarse. Podrás restaurarlo.",
                    "Diese Datei in Quarantäne verschieben?\n\n{location}\n\nSie kann dann nicht mehr ausgeführt werden. Du kannst sie wiederherstellen."
                )
            }
            Self::Trust { name, .. } => tr!(
                "Trust this file?\n\n{name}\n\nIt will not be reported again unless it changes. Only do this if you know where it comes from.",
                "Faire confiance à ce fichier ?\n\n{name}\n\nIl ne sera plus signalé tant qu'il ne change pas. Ne le fais que si tu sais d'où il vient.",
                "¿Confiar en este archivo?\n\n{name}\n\nNo se volverá a señalar mientras no cambie. Hazlo solo si sabes de dónde viene.",
                "Dieser Datei vertrauen?\n\n{name}\n\nSie wird nicht mehr gemeldet, solange sie sich nicht ändert. Nur tun, wenn du weißt, woher sie stammt."
            ),
            Self::Stop { pid, path } => {
                let location = path
                    .as_deref()
                    .map(|c| c.display().to_string())
                    .unwrap_or_default();
                tr!(
                    "Stop process {pid}?\n\n{location}\n\nUnsaved work in this program will be lost.",
                    "Arrêter le processus n° {pid} ?\n\n{location}\n\nUn travail non enregistré dans ce programme sera perdu.",
                    "¿Detener el proceso n.º {pid}?\n\n{location}\n\nSe perderá el trabajo no guardado en este programa.",
                    "Prozess {pid} beenden?\n\n{location}\n\nNicht gespeicherte Arbeit in diesem Programm geht verloren."
                )
            }
            Self::Restore { origin, .. } => {
                let location = origin.display();
                tr!(
                    "Put this file back?\n\n{location}\n\nIt will be able to run again.",
                    "Remettre ce fichier à sa place ?\n\n{location}\n\nIl pourra de nouveau s'exécuter.",
                    "¿Devolver este archivo a su sitio?\n\n{location}\n\nPodrá ejecutarse de nuevo.",
                    "Diese Datei zurücklegen?\n\n{location}\n\nSie kann dann wieder ausgeführt werden."
                )
            }
        }
    }

    fn execute(&self) -> Result<String, String> {
        let data = data_dir();
        match self {
            Self::Quarantine { path, reason } => quarantine::put(&data, path, reason).map(|_| {
                tr!(
                    "File quarantined.",
                    "Fichier mis en quarantaine.",
                    "Archivo puesto en cuarentena.",
                    "Datei in Quarantäne verschoben."
                )
            }),
            Self::Trust { hash, name } => engine::storage::TrustList::load(&data)
                .and_then(|mut c| c.add(*hash, name))
                .map(|()| {
                    tr!(
                        "Added to trusted files.",
                        "Ajouté aux fichiers de confiance.",
                        "Añadido a los archivos de confianza.",
                        "Zu vertrauenswürdigen Dateien hinzugefügt."
                    )
                })
                .map_err(|e| e.to_string()),
            Self::Stop { pid, path } => processes::stop(*pid, path.as_deref()).map(|()| {
                tr!(
                    "Process stopped.",
                    "Processus arrêté.",
                    "Proceso detenido.",
                    "Prozess beendet."
                )
            }),
            Self::Restore { id, .. } => quarantine::restore(&data, id).map(|c| {
                let location = c.display();
                tr!(
                    "Restored: {location}",
                    "Restauré : {location}",
                    "Restaurado: {location}",
                    "Wiederhergestellt: {location}"
                )
            }),
        }
    }
}

#[derive(Default)]
struct Application {
    tab: Tab,
    choice: Choice,
    folder: Option<PathBuf>,
    drive: Option<PathBuf>,
    virustotal: bool,
    state: State,
    confirmation: Option<Action>,
    message: Option<String>,
    settings: settings::Settings,
    preferences: Preferences,
    updates: updates::Updates,
    logo: Option<egui::TextureHandle>,
}

impl Application {
    fn mode(&self) -> Option<Mode> {
        Some(match self.choice {
            Choice::Quick => Mode::Quick,
            Choice::RunningOnly => Mode::RunningOnly,
            Choice::Full => Mode::Full(self.drive.clone()?),
            Choice::Folder => Mode::Folder(self.folder.clone()?),
        })
    }

    fn run(&mut self, ctx: &egui::Context) {
        let Some(mode) = self.mode() else { return };
        let key = self
            .virustotal
            .then(|| secrets::read(Service::VirusTotal))
            .flatten();
        self.message = None;
        self.state = State::Running(tasks::ScanTask::begin(mode, key, ctx.clone()));
    }

    fn home_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading(tr!(
            "What do you want to scan?",
            "Que veux-tu analyser ?",
            "¿Qué quieres analizar?",
            "Was möchtest du prüfen?"
        ));
        ui.add_space(8.0);
        for (choice, title, description) in [
            (
                Choice::Quick,
                tr!(
                    "Quick scan",
                    "Analyse rapide",
                    "Análisis rápido",
                    "Schnellprüfung"
                ),
                tr!(
                    "Sensitive folders, startup programs, tasks, services and processes.",
                    "Dossiers sensibles, programmes au démarrage, tâches, services et processus.",
                    "Carpetas sensibles, programas de inicio, tareas, servicios y procesos.",
                    "Kritische Ordner, Autostart, Aufgaben, Dienste und Prozesse."
                ),
            ),
            (
                Choice::Full,
                tr!(
                    "Full scan",
                    "Analyse complète",
                    "Análisis completo",
                    "Vollständige Prüfung"
                ),
                tr!(
                    "Every file on a drive, plus processes.",
                    "Tous les fichiers d'un disque, et les processus.",
                    "Todos los archivos de un disco, y los procesos.",
                    "Alle Dateien eines Laufwerks und die Prozesse."
                ),
            ),
            (
                Choice::Folder,
                tr!(
                    "Scan a folder or project",
                    "Analyse d'un dossier ou projet",
                    "Analizar una carpeta o proyecto",
                    "Ordner oder Projekt prüfen"
                ),
                tr!(
                    "In depth: file contents, scripts and archives.",
                    "En profondeur : contenu des fichiers, scripts et archives.",
                    "A fondo: contenido de los archivos, scripts y archivos comprimidos.",
                    "Gründlich: Dateiinhalte, Skripte und Archive."
                ),
            ),
            (
                Choice::RunningOnly,
                tr!(
                    "Running programs",
                    "Programmes en cours",
                    "Programas en ejecución",
                    "Laufende Programme"
                ),
                tr!(
                    "Only what is running right now.",
                    "Seulement ce qui tourne en ce moment.",
                    "Solo lo que se está ejecutando ahora.",
                    "Nur was gerade läuft."
                ),
            ),
        ] {
            ui.radio_value(
                &mut self.choice,
                choice,
                egui::RichText::new(title).strong(),
            );
            ui.indent(choice as u8, |ui| ui.weak(description));
        }
        ui.add_space(10.0);

        match self.choice {
            Choice::Full => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr!("Drive:", "Disque :", "Disco:", "Laufwerk:"));
                    for drive in drives() {
                        let name = drive.display().to_string();
                        ui.selectable_value(&mut self.drive, Some(drive), name);
                    }
                });
                ui.colored_label(ui.visuals().warn_fg_color, full_scan_warning());
            }
            Choice::Folder => {
                ui.horizontal(|ui| {
                    if ui
                        .button(tr!(
                            "Choose a folder…",
                            "Choisir un dossier…",
                            "Elegir una carpeta…",
                            "Ordner wählen…"
                        ))
                        .clicked()
                        && let Some(d) = rfd::FileDialog::new().pick_folder()
                    {
                        self.folder = Some(d);
                    }
                    match &self.folder {
                        Some(d) => ui.label(d.display().to_string()),
                        None => ui.weak(tr!(
                            "no folder selected",
                            "aucun dossier choisi",
                            "ninguna carpeta elegida",
                            "kein Ordner gewählt"
                        )),
                    };
                });
            }
            _ => {}
        }

        ui.add_space(10.0);
        let has_key = self.settings.has_virustotal_key;
        ui.add_enabled(
            has_key,
            egui::Checkbox::new(
                &mut self.virustotal,
                tr!("Check suspicious files on VirusTotal (sends only their hash)", "Vérifier les fichiers suspects sur VirusTotal (envoie seulement leur empreinte)", "Comprobar archivos sospechosos en VirusTotal (solo envía su huella)", "Verdächtige Dateien bei VirusTotal prüfen (sendet nur den Hashwert)"),
            ),
        );
        if !has_key {
            ui.weak(tr!(
                "Optional: add your free key in the settings.",
                "Facultatif : ajoute ta clé gratuite dans les réglages.",
                "Opcional: añade tu clave gratuita en los ajustes.",
                "Optional: Trage deinen kostenlosen Schlüssel in den Einstellungen ein."
            ));
        }
        if !processes::is_admin() && self.choice != Choice::Folder {
            ui.add_space(6.0);
            ui.weak(
                tr!("Tip: run the app as administrator (right-click) to see all processes and tasks.", "Conseil : lance l'application en administrateur (clic droit) pour voir tous les processus et tâches.", "Consejo: ejecuta la aplicación como administrador (clic derecho) para ver todos los procesos y tareas.", "Tipp: Starte die App als Administrator (Rechtsklick), um alle Prozesse und Aufgaben zu sehen."),
            );
        }

        ui.add_space(14.0);
        let ready = self.mode().is_some();
        let text = tr!(
            "Start scan",
            "Lancer l'analyse",
            "Iniciar análisis",
            "Prüfung starten"
        );
        let button = egui::Button::new(egui::RichText::new(text).size(18.0));
        if ui.add_enabled(ready, button).clicked() {
            let ctx = ui.ctx().clone();
            self.run(&ctx);
        }
    }

    fn quarantine_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading(tr!("Quarantine", "Quarantaine", "Cuarentena", "Quarantäne"));
        let records = quarantine::list(&data_dir());
        if records.is_empty() {
            ui.label(tr!(
                "No files in quarantine.",
                "Aucun fichier en quarantaine.",
                "No hay archivos en cuarentena.",
                "Keine Dateien in Quarantäne."
            ));
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for record in records {
                ui.group(|ui| {
                    ui.label(record.origin.display().to_string());
                    ui.weak(&record.reason);
                    if ui
                        .button(tr!("Restore", "Restaurer", "Restaurar", "Wiederherstellen"))
                        .clicked()
                    {
                        self.confirmation = Some(Action::Restore {
                            id: record.id.clone(),
                            origin: record.origin.clone(),
                        });
                    }
                });
            }
        });
    }

    fn confirmation_window(&mut self, ctx: &egui::Context) {
        let Some(action) = self.confirmation.clone() else {
            return;
        };
        let response = egui::Modal::new(egui::Id::unique("confirmation")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.label(action.question());
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let no = ui
                    .button(tr!("Cancel", "Annuler", "Cancelar", "Abbrechen"))
                    .clicked();
                let yes = ui
                    .button(tr!(
                        "Yes, confirm",
                        "Oui, confirmer",
                        "Sí, confirmar",
                        "Ja, bestätigen"
                    ))
                    .clicked();
                (yes, no)
            })
            .inner
        });
        let (yes, no) = response.inner;
        if yes {
            self.message = Some(match action.execute() {
                Ok(m) => m,
                Err(e) => failure(&e),
            });
            self.confirmation = None;
        } else if no || response.should_close() {
            self.confirmation = None;
        }
    }
}

fn failure(error: &str) -> String {
    tr!(
        "Failed: {error}",
        "Échec : {error}",
        "Error: {error}",
        "Fehlgeschlagen: {error}"
    )
}

/// Shown from the start, empty until the time can be estimated.
fn progress_bar(ui: &mut egui::Ui, estimate: Option<Estimate>) {
    let (fraction, label, detail) = match estimate {
        Some(e) => (
            f32::from(e.percent) / 100.0,
            format!("{} %", e.percent),
            describe_remaining(e.remaining),
        ),
        None => (
            0.0,
            tr!(
                "Calculating…",
                "Calcul en cours…",
                "Calculando…",
                "Wird berechnet…"
            ),
            describe_remaining(None),
        ),
    };
    ui.add(egui::ProgressBar::new(fraction).text(label));
    ui.label(detail);
    ui.add_space(6.0);
}

impl eframe::App for Application {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.updates.poll();
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(logo) = &self.logo {
                    ui.image((logo.id(), egui::vec2(20.0, 20.0)));
                }
                let scan = tr!("Scan", "Analyse", "Análisis", "Prüfung");
                ui.selectable_value(&mut self.tab, Tab::Scan, scan);
                let quarantine_label = tr!("Quarantine", "Quarantaine", "Cuarentena", "Quarantäne");
                ui.selectable_value(&mut self.tab, Tab::Quarantine, quarantine_label);
                let settings = tr!("Settings", "Réglages", "Ajustes", "Einstellungen");
                ui.selectable_value(&mut self.tab, Tab::Settings, settings);
                if let Some(version) = self.updates.available()
                    && ui
                        .link(tr!(
                            "Version {version} is available",
                            "La version {version} est disponible",
                            "La versión {version} está disponible",
                            "Version {version} ist verfügbar"
                        ))
                        .clicked()
                {
                    self.tab = Tab::Settings;
                }
            });
        });
        if let Some(message) = self.message.clone() {
            egui::Panel::bottom("message").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(message);
                    if ui
                        .small_button(tr!("Close", "Fermer", "Cerrar", "Schließen"))
                        .clicked()
                    {
                        self.message = None;
                    }
                });
            });
        }
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Quarantine => self.quarantine_screen(ui),
            Tab::Settings => {
                egui::ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        preferences::show(ui, &mut self.preferences, &mut self.message);
                        ui.add_space(16.0);
                        let before = self.preferences.check_updates;
                        self.updates.show(ui, &mut self.preferences.check_updates);
                        if self.preferences.check_updates != before {
                            preferences::save_or_report(&self.preferences, &mut self.message);
                        }
                        ui.add_space(16.0);
                        self.settings.show(ui, &mut self.message);
                    });
            }
            Tab::Scan => match &self.state {
                State::Home => self.home_screen(ui),
                State::Running(scan) => {
                    if let Some(result) = scan.finished() {
                        match result {
                            Ok(report) => self.state = State::Results(report),
                            Err(e) => {
                                self.message = Some(failure(&e));
                                self.state = State::Home;
                            }
                        }
                        ui.ctx().request_repaint();
                        return;
                    }
                    ui.heading(tr!(
                        "Scanning…",
                        "Analyse en cours…",
                        "Analizando…",
                        "Prüfung läuft…"
                    ));
                    ui.add_space(10.0);
                    if scan.has_files {
                        progress_bar(ui, scan.estimate());
                    } else {
                        ui.spinner();
                    }
                    if let Some(files) = scan.counting() {
                        ui.label(describe_counting(files));
                    }
                    ui.add(egui::Label::new(scan.step()).truncate());
                    ui.add_space(10.0);
                    if scan.cancel_requested() {
                        ui.label(tr!(
                            "Stopping…",
                            "Arrêt en cours…",
                            "Deteniendo…",
                            "Wird abgebrochen…"
                        ));
                    } else if ui
                        .button(tr!("Cancel", "Annuler", "Cancelar", "Abbrechen"))
                        .clicked()
                    {
                        scan.cancel();
                    }
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(200));
                }
                State::Results(report) => {
                    let mut new_scan = false;
                    results::show(
                        ui,
                        report,
                        &mut self.confirmation,
                        &mut self.message,
                        &mut new_scan,
                    );
                    if new_scan {
                        self.state = State::Home;
                    }
                }
            },
        });
        self.confirmation_window(&ctx);
    }
}
