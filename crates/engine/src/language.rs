//! Language of the messages. Translations are written next to where they are used,
//! with the macro `tr!("english", "français", "español", "deutsch")`.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    French,
    Spanish,
    German,
}

impl Language {
    pub const ALL: [Language; 4] = [Self::English, Self::French, Self::Spanish, Self::German];

    /// The name of the language, written in that language.
    pub fn name(self) -> &'static str {
        match self {
            Self::French => "Français",
            Self::English => "English",
            Self::Spanish => "Español",
            Self::German => "Deutsch",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::French => "fr",
            Self::English => "en",
            Self::Spanish => "es",
            Self::German => "de",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.code() == code)
    }
}

// 0 = English, the default language.
static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_language(language: Language) {
    CURRENT.store(language as u8, Ordering::Relaxed);
}

pub fn current() -> Language {
    Language::ALL[usize::from(CURRENT.load(Ordering::Relaxed)) % Language::ALL.len()]
}

/// The Windows display language; English if it is not translated.
pub fn system_language() -> Language {
    from_windows_id(unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() })
}

fn from_windows_id(lang_id: u16) -> Language {
    // The lowest 10 bits give the language, without the country.
    match lang_id & 0x3FF {
        0x0C => Language::French,
        0x0A => Language::Spanish,
        0x07 => Language::German,
        _ => Language::English,
    }
}

/// Text in the selected language. Variables are written `{name}`.
#[macro_export]
macro_rules! tr {
    ($en:literal, $fr:literal, $es:literal, $de:literal $(,)?) => {
        match $crate::language::current() {
            $crate::language::Language::French => format!($fr),
            $crate::language::Language::English => format!($en),
            $crate::language::Language::Spanish => format!($es),
            $crate::language::Language::German => format!($de),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_language() {
        assert_eq!(from_windows_id(0x040C), Language::French); // France
        assert_eq!(from_windows_id(0x0C0C), Language::French); // Canada
        assert_eq!(from_windows_id(0x0409), Language::English);
        assert_eq!(from_windows_id(0x080A), Language::Spanish);
        assert_eq!(from_windows_id(0x0407), Language::German);
        assert_eq!(from_windows_id(0x0411), Language::English); // Japanese
    }

    #[test]
    fn language_codes() {
        for language in Language::ALL {
            assert_eq!(Language::from_code(language.code()), Some(language));
        }
    }
}
