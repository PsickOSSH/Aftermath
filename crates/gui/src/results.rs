//! Results screen.

use crate::Action;
use eframe::egui::{self, Color32, RichText};
use engine::{Alert, Level, Report, tr};

/// Beyond this, the list becomes unreadable (and slow).
const MAX_SHOWN: usize = 200;

pub fn show(
    ui: &mut egui::Ui,
    report: &Report,
    confirmation: &mut Option<Action>,
    new_scan: &mut bool,
) {
    let malicious_count = report.count_level(Level::Malicious);
    let suspects = report.count_level(Level::Suspect);
    ui.horizontal(|ui| {
        ui.heading(if report.cancelled {
            tr!(
                "Scan interrupted",
                "Analyse interrompue",
                "Análisis interrumpido",
                "Prüfung abgebrochen"
            )
        } else {
            tr!(
                "Scan complete",
                "Analyse terminée",
                "Análisis terminado",
                "Prüfung abgeschlossen"
            )
        });
        if ui
            .button(tr!(
                "New scan",
                "Nouvelle analyse",
                "Nuevo análisis",
                "Neue Prüfung"
            ))
            .clicked()
        {
            *new_scan = true;
        }
    });
    let (files, programs) = (report.files_scanned, report.processes_scanned);
    ui.label(tr!(
        "{files} files and {programs} processes examined.",
        "{files} fichiers et {programs} processus examinés.",
        "{files} archivos y {programs} procesos examinados.",
        "{files} Dateien und {programs} Prozesse geprüft."
    ));
    if malicious_count + suspects == 0 {
        ui.label(tr!(
            "Nothing suspicious found. That does not guarantee everything is safe.",
            "Rien de suspect trouvé. Cela ne garantit pas que tout est sûr.",
            "No se ha encontrado nada sospechoso. Eso no garantiza que todo sea seguro.",
            "Nichts Verdächtiges gefunden. Das garantiert nicht, dass alles sicher ist."
        ));
    }
    for note in &report.notes {
        ui.weak(note);
    }
    ui.separator();

    egui::ScrollArea::vertical()
        .auto_shrink(false)
        .show(ui, |ui| {
            // Darker shades on a light background, to stay readable.
            let (red, orange, grey) = if ui.visuals().dark_mode {
                (
                    Color32::from_rgb(235, 85, 85),
                    Color32::from_rgb(240, 150, 40),
                    Color32::from_gray(160),
                )
            } else {
                (
                    Color32::from_rgb(185, 25, 25),
                    Color32::from_rgb(165, 85, 0),
                    Color32::from_gray(80),
                )
            };
            for (level, title, color, open) in [
                (
                    Level::Malicious,
                    tr!(
                        "Known malware",
                        "Malveillant connu",
                        "Malware conocido",
                        "Bekannte Schadsoftware"
                    ),
                    red,
                    true,
                ),
                (
                    Level::Suspect,
                    tr!("Suspicious", "Suspect", "Sospechoso", "Verdächtig"),
                    orange,
                    true,
                ),
                (
                    Level::Information,
                    tr!("Information", "Information", "Información", "Hinweise"),
                    grey,
                    false,
                ),
            ] {
                let alerts: Vec<&Alert> =
                    report.alerts.iter().filter(|a| a.level == level).collect();
                let header = RichText::new(format!("{title} ({})", alerts.len()))
                    .color(color)
                    .size(17.0);
                egui::CollapsingHeader::new(header)
                    .id_salt(level as u8)
                    .default_open(open && !alerts.is_empty())
                    .show(ui, |ui| {
                        for (i, alert) in alerts.iter().take(MAX_SHOWN).enumerate() {
                            ui.push_id((level as u8, i), |ui| alert_card(ui, alert, confirmation));
                        }
                        if alerts.len() > MAX_SHOWN {
                            ui.weak(and_more(alerts.len() - MAX_SHOWN));
                        }
                    });
            }
            let number_of = report.skipped.len();
            egui::CollapsingHeader::new(tr!(
                "Not scanned ({number_of})",
                "Non analysé ({number_of})",
                "No analizado ({number_of})",
                "Nicht geprüft ({number_of})"
            ))
            .id_salt("skipped")
            .show(ui, |ui| {
                for item in report.skipped.iter().take(MAX_SHOWN) {
                    ui.label(clean(&item.target));
                    ui.weak(&item.reason);
                }
                if report.skipped.len() > MAX_SHOWN {
                    ui.weak(and_more(report.skipped.len() - MAX_SHOWN));
                }
            });
        });
}

fn alert_card(ui: &mut egui::Ui, alert: &Alert, confirmation: &mut Option<Action>) {
    ui.group(|ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(clean(&alert.target)).strong());
        for reason in &alert.reasons {
            ui.label(format!("• {}", clean(reason)));
        }
        if let Some(reputation) = &alert.reputation {
            ui.label(format!("• {reputation}"));
        }
        ui.horizontal_wrapped(|ui| {
            if let Some(pid) = alert.pid
                && ui
                    .button(tr!(
                        "Stop process…",
                        "Arrêter le processus…",
                        "Detener proceso…",
                        "Prozess beenden…"
                    ))
                    .clicked()
            {
                *confirmation = Some(Action::Stop {
                    pid,
                    path: alert.path.clone(),
                });
            }
            if let Some(path) = &alert.path
                && ui
                    .button(tr!(
                        "Quarantine…",
                        "Mettre en quarantaine…",
                        "Poner en cuarentena…",
                        "In Quarantäne…"
                    ))
                    .clicked()
            {
                *confirmation = Some(Action::Quarantine {
                    path: path.clone(),
                    reason: alert.reasons.first().cloned().unwrap_or_default(),
                });
            }
            // A known threat cannot be marked as trusted.
            if let Some(hash) = alert.hash
                && alert.level != Level::Malicious
                && ui
                    .button(tr!("Trust…", "Faire confiance…", "Confiar…", "Vertrauen…"))
                    .clicked()
            {
                *confirmation = Some(Action::Trust {
                    hash,
                    name: alert
                        .path
                        .as_ref()
                        .map(|c| c.display().to_string())
                        .unwrap_or_else(|| alert.target.clone()),
                });
            }
        });
    });
}

fn and_more(number_of: usize) -> String {
    tr!(
        "… and {number_of} more.",
        "… et {number_of} autres.",
        "… y {number_of} más.",
        "… und {number_of} weitere."
    )
}

/// Neutralises invisible characters that reverse the direction of text.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
            c => c,
        })
        .collect()
}
