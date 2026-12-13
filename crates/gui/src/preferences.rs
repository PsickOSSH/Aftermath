//! Theme and language. "System" (the default) follows the Windows settings.

use eframe::egui;
use engine::language::{self, Language};
use engine::storage::data_dir;
use engine::tr;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Preferences {
    pub theme: Theme,
    /// `None`: the Windows language.
    pub language: Option<Language>,
    /// Off by default: the app only uses the network when asked to.
    pub check_updates: bool,
}

impl Preferences {
    pub fn load() -> Self {
        let text = std::fs::read_to_string(data_dir().join("preferences.txt"));
        Self::parse(&text.unwrap_or_default())
    }

    fn parse(text: &str) -> Self {
        let mut preferences = Self::default();
        for line in text.lines() {
            match line.split_once('=') {
                Some(("theme", "light")) => preferences.theme = Theme::Light,
                Some(("theme", "dark")) => preferences.theme = Theme::Dark,
                Some(("language", code)) => preferences.language = Language::from_code(code),
                Some(("check_updates", "yes")) => preferences.check_updates = true,
                _ => {}
            }
        }
        preferences
    }

    fn serialize(&self) -> String {
        let theme = match self.theme {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        };
        let language = self.language.map_or("system", Language::code);
        let updates = if self.check_updates { "yes" } else { "no" };
        format!("theme={theme}\nlanguage={language}\ncheck_updates={updates}\n")
    }

    pub fn save(&self) -> std::io::Result<()> {
        let folder = data_dir();
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join("preferences.txt"), self.serialize())
    }

    pub fn apply(&self, ctx: &egui::Context) {
        // The default grey is too pale on a light background.
        ctx.style_mut_of(egui::Theme::Light, |style| {
            style.visuals.weak_text_color = Some(egui::Color32::from_gray(90));
        });
        ctx.set_theme(match self.theme {
            Theme::System => egui::ThemePreference::System,
            Theme::Light => egui::ThemePreference::Light,
            Theme::Dark => egui::ThemePreference::Dark,
        });
        language::set_language(self.language.unwrap_or_else(language::system_language));
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(title()));
    }
}

pub fn title() -> String {
    "Aftermath".to_string()
}

/// Appearance and language choices, in the settings.
pub fn show(ui: &mut egui::Ui, preferences: &mut Preferences, message: &mut Option<String>) {
    let before = *preferences;
    let system = || tr!("System", "Système", "Sistema", "System");

    ui.heading(tr!("Appearance", "Apparence", "Apariencia", "Darstellung"));
    ui.horizontal_wrapped(|ui| {
        ui.label(tr!("Theme:", "Thème :", "Tema:", "Design:"));
        let t = &mut preferences.theme;
        ui.selectable_value(t, Theme::System, system());
        ui.selectable_value(t, Theme::Light, tr!("Light", "Clair", "Claro", "Hell"));
        ui.selectable_value(t, Theme::Dark, tr!("Dark", "Sombre", "Oscuro", "Dunkel"));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(tr!("Language:", "Langue :", "Idioma:", "Sprache:"));
        ui.selectable_value(&mut preferences.language, None, system());
        for l in Language::ALL {
            ui.selectable_value(&mut preferences.language, Some(l), l.name());
        }
    });

    if *preferences != before {
        preferences.apply(ui.ctx());
        save_or_report(preferences, message);
    }
}

pub fn save_or_report(preferences: &Preferences, message: &mut Option<String>) {
    if let Err(e) = preferences.save() {
        *message = Some(tr!(
            "Preferences not saved: {e}",
            "Préférences non enregistrées : {e}",
            "No se guardaron las preferencias: {e}",
            "Einstellungen nicht gespeichert: {e}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_follows_the_system_by_default() {
        let p = Preferences::parse("");
        assert_eq!(p.theme, Theme::System);
        assert_eq!(p.language, None);
        assert!(!p.check_updates);
    }

    #[test]
    fn choices_are_read_back() {
        for theme in [Theme::System, Theme::Light, Theme::Dark] {
            for language in [None, Some(Language::German)] {
                for check_updates in [false, true] {
                    let p = Preferences {
                        theme,
                        language,
                        check_updates,
                    };
                    assert_eq!(Preferences::parse(&p.serialize()), p);
                }
            }
        }
    }
}
