//! "Is there a newer version?", with the release notes.

use eframe::egui;
use engine::tr;
use engine::update::{self, CURRENT_VERSION, Release};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

#[derive(Default)]
enum Status {
    #[default]
    NotChecked,
    Checking(Receiver<Result<Option<Release>, String>>),
    Checked(Result<Option<Release>, String>),
}

#[derive(Default)]
pub struct Updates {
    status: Status,
}

impl Updates {
    pub fn check(&mut self, ctx: egui::Context) {
        let (sender, receiver) = channel();
        std::thread::spawn(move || {
            let _ = sender.send(update::latest());
            ctx.request_repaint();
        });
        self.status = Status::Checking(receiver);
    }

    /// Picks up the answer, if it has arrived.
    pub fn poll(&mut self) {
        let Status::Checking(receiver) = &self.status else {
            return;
        };
        match receiver.try_recv() {
            Ok(result) => self.status = Status::Checked(result),
            Err(TryRecvError::Empty) => {}
            Err(e) => self.status = Status::Checked(Err(e.to_string())),
        }
    }

    /// The newer version, if one was found.
    pub fn available(&self) -> Option<&str> {
        match &self.status {
            Status::Checked(Ok(Some(release))) if release.is_newer() => Some(&release.version),
            _ => None,
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, check_at_startup: &mut bool) {
        ui.heading(tr!("Updates", "Mises à jour", "Actualizaciones", "Updates"));
        let current = CURRENT_VERSION;
        ui.label(tr!(
            "Installed version: {current}",
            "Version installée : {current}",
            "Versión instalada: {current}",
            "Installierte Version: {current}"
        ));
        ui.checkbox(
            check_at_startup,
            tr!(
                "Check automatically when the app starts (contacts GitHub)",
                "Vérifier automatiquement au démarrage (contacte GitHub)",
                "Comprobar automáticamente al abrir la aplicación (contacta con GitHub)",
                "Beim Start automatisch suchen (verbindet sich mit GitHub)"
            ),
        );
        if matches!(self.status, Status::Checking(_)) {
            ui.spinner();
        } else if ui
            .button(tr!(
                "Check for updates",
                "Rechercher une mise à jour",
                "Buscar actualizaciones",
                "Nach Updates suchen"
            ))
            .clicked()
        {
            self.check(ui.ctx().clone());
        }

        match &self.status {
            Status::Checked(Ok(Some(release))) => show_release(ui, release),
            Status::Checked(Ok(None)) => {
                ui.label(tr!(
                    "No release has been published yet.",
                    "Aucune version n'a encore été publiée.",
                    "Todavía no se ha publicado ninguna versión.",
                    "Es wurde noch keine Version veröffentlicht."
                ));
            }
            Status::Checked(Err(e)) => {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    tr!(
                        "Could not check: {e}",
                        "Vérification impossible : {e}",
                        "No se pudo comprobar: {e}",
                        "Suche nicht möglich: {e}"
                    ),
                );
            }
            Status::NotChecked | Status::Checking(_) => {}
        }
    }
}

fn show_release(ui: &mut egui::Ui, release: &Release) {
    let version = &release.version;
    ui.add_space(4.0);
    ui.strong(if release.is_newer() {
        tr!(
            "New version available: {version}",
            "Nouvelle version disponible : {version}",
            "Nueva versión disponible: {version}",
            "Neue Version verfügbar: {version}"
        )
    } else {
        tr!(
            "You are up to date. Latest published version: {version}",
            "Tu es à jour. Dernière version publiée : {version}",
            "Estás al día. Última versión publicada: {version}",
            "Du bist auf dem neuesten Stand. Letzte Version: {version}"
        )
    });
    ui.group(|ui| {
        ui.set_width(ui.available_width());
        ui.strong(&release.title);
        // Shown as plain text: nothing in the notes can be clicked or run.
        if release.notes.trim().is_empty() {
            ui.weak(tr!(
                "This release has no notes.",
                "Cette version n'a pas de notes.",
                "Esta versión no tiene notas.",
                "Diese Version hat keine Hinweise."
            ));
        } else {
            ui.label(plain(&release.notes));
        }
    });
    ui.hyperlink_to(
        tr!(
            "Open the download page",
            "Ouvrir la page de téléchargement",
            "Abrir la página de descarga",
            "Download-Seite öffnen"
        ),
        &release.url,
    );
}

/// Removes the most visible Markdown marks from the notes.
fn plain(notes: &str) -> String {
    notes
        .lines()
        .map(|line| line.trim_start_matches('#').trim_end().replace("**", ""))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}
