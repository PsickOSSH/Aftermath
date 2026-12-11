//! Settings: the two free options, disabled until a key is entered.

use crate::tasks;
use eframe::egui;
use engine::secrets::{self, Service};
use engine::storage::data_dir;
use engine::tr;
use std::sync::mpsc::Receiver;

pub struct Settings {
    bazaar_input: String,
    virustotal_input: String,
    pub has_bazaar_key: bool,
    pub has_virustotal_key: bool,
    pending_update: Option<Receiver<Result<usize, String>>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            bazaar_input: String::new(),
            virustotal_input: String::new(),
            has_bazaar_key: secrets::read(Service::MalwareBazaar).is_some(),
            has_virustotal_key: secrets::read(Service::VirusTotal).is_some(),
            pending_update: None,
        }
    }
}

impl Settings {
    pub fn show(&mut self, ui: &mut egui::Ui, message: &mut Option<String>) {
        ui.heading(tr!(
            "Optional features",
            "Options facultatives",
            "Funciones opcionales",
            "Optionale Funktionen"
        ));
        ui.label(tr!("The app works without any account or key. Both services are free; each user brings their own key.", "L'application fonctionne sans compte ni clé. Ces deux services sont gratuits ; chacun utilise sa propre clé.", "La aplicación funciona sin cuenta ni clave. Estos dos servicios son gratuitos; cada usuario usa su propia clave.", "Die App funktioniert ohne Konto und Schlüssel. Beide Dienste sind kostenlos; jeder nutzt seinen eigenen Schlüssel."));
        ui.add_space(12.0);

        ui.strong(tr!(
            "MalwareBazaar: list of recent malware hashes",
            "MalwareBazaar : liste d'empreintes de virus récents",
            "MalwareBazaar: lista de huellas de virus recientes",
            "MalwareBazaar: Hashwerte aktueller Schadsoftware"
        ));
        ui.hyperlink_to(get_a_key(), "https://auth.abuse.ch/");
        key_field(
            ui,
            Service::MalwareBazaar,
            &mut self.bazaar_input,
            &mut self.has_bazaar_key,
            message,
        );
        if let Some(receiver) = &self.pending_update {
            match receiver.try_recv() {
                Ok(result) => {
                    *message = Some(match result {
                        Ok(n) => tr!(
                            "Database updated: {n} new hash(es).",
                            "Base mise à jour : {n} nouvelle(s) empreinte(s).",
                            "Base actualizada: {n} huella(s) nueva(s).",
                            "Datenbank aktualisiert: {n} neue Hashwert(e)."
                        ),
                        Err(e) => crate::failure(&e),
                    });
                    self.pending_update = None;
                }
                Err(_) => {
                    ui.spinner();
                }
            }
        } else if self.has_bazaar_key
            && ui
                .button(tr!(
                    "Update database (last 48 hours)",
                    "Mettre à jour la base (48 dernières heures)",
                    "Actualizar la base (últimas 48 horas)",
                    "Datenbank aktualisieren (letzte 48 Stunden)"
                ))
                .clicked()
            && let Some(key) = secrets::read(Service::MalwareBazaar)
        {
            self.pending_update = Some(tasks::update(key, ui.ctx().clone()));
        }
        if ui
            .button(tr!(
                "Import a hash file…",
                "Importer un fichier d'empreintes…",
                "Importar un archivo de huellas…",
                "Hash-Datei importieren…"
            ))
            .clicked()
            && let Some(file) = rfd::FileDialog::new().pick_file()
        {
            let result = std::fs::read(file)
                .map_err(|e| e.to_string())
                .and_then(|o| engine::bazaar::import(&data_dir(), &o));
            *message = Some(match result {
                Ok(n) => tr!(
                    "{n} new hash(es) imported.",
                    "{n} nouvelle(s) empreinte(s) importée(s).",
                    "{n} huella(s) nueva(s) importada(s).",
                    "{n} neue Hashwert(e) importiert."
                ),
                Err(e) => crate::failure(&e),
            });
        }

        ui.add_space(16.0);
        ui.strong(tr!(
            "VirusTotal: opinion of dozens of antivirus engines",
            "VirusTotal : avis de dizaines d'antivirus",
            "VirusTotal: opinión de decenas de antivirus",
            "VirusTotal: Bewertung durch Dutzende Virenscanner"
        ));
        ui.label(tr!("Only the hash of suspicious files is sent. Non-commercial use, 4 requests per minute and 500 per day.", "Seule l'empreinte des fichiers suspects est envoyée. Usage non commercial, 4 requêtes par minute et 500 par jour.", "Solo se envía la huella de los archivos sospechosos. Uso no comercial, 4 consultas por minuto y 500 al día.", "Nur der Hashwert verdächtiger Dateien wird gesendet. Nicht kommerziell, 4 Anfragen pro Minute und 500 pro Tag."));
        ui.hyperlink_to(get_a_key(), "https://www.virustotal.com/");
        key_field(
            ui,
            Service::VirusTotal,
            &mut self.virustotal_input,
            &mut self.has_virustotal_key,
            message,
        );

        ui.add_space(16.0);
        let folder = data_dir();
        let location = folder.display();
        ui.weak(tr!(
            "Application data: {location}",
            "Données de l'application : {location}",
            "Datos de la aplicación: {location}",
            "Anwendungsdaten: {location}"
        ));
    }
}

fn get_a_key() -> String {
    tr!(
        "Get a free key",
        "Obtenir une clé gratuite",
        "Obtener una clave gratuita",
        "Kostenlosen Schlüssel holen"
    )
}

fn key_field(
    ui: &mut egui::Ui,
    service: Service,
    input: &mut String,
    is_present: &mut bool,
    message: &mut Option<String>,
) {
    ui.horizontal(|ui| {
        if *is_present {
            ui.label(tr!(
                "Key saved.",
                "Clé enregistrée.",
                "Clave guardada.",
                "Schlüssel gespeichert."
            ));
            if ui
                .button(tr!(
                    "Delete key",
                    "Effacer la clé",
                    "Borrar clave",
                    "Schlüssel löschen"
                ))
                .clicked()
            {
                match secrets::forget(service) {
                    Ok(()) => *is_present = false,
                    Err(e) => *message = Some(crate::failure(&e)),
                }
            }
        } else {
            ui.add(
                egui::TextEdit::singleline(input)
                    .password(true)
                    .hint_text(tr!(
                        "Paste your key here",
                        "Colle ta clé ici",
                        "Pega tu clave aquí",
                        "Schlüssel hier einfügen"
                    )),
            );
            if ui
                .button(tr!("Save", "Enregistrer", "Guardar", "Speichern"))
                .clicked()
            {
                match secrets::save(service, input) {
                    Ok(()) => {
                        *is_present = true;
                        input.clear();
                    }
                    Err(e) => *message = Some(crate::failure(&e)),
                }
            }
        }
    });
}
