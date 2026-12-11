//! Clues, alert levels and the report.
//!
//! A single weak clue proves nothing: each clue has a weight, and a threshold must
//! be reached for an item to become "suspicious". "Known malware" is reserved for
//! certain evidence (a hash or a highly reliable rule).

use crate::hashes::FileHash;
use std::path::PathBuf;

pub const SUSPICIOUS_THRESHOLD: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Information,
    Suspect,
    Malicious,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clue {
    pub weight: u32,
    pub certain: bool,
    pub explanation: String,
}

impl Clue {
    /// Worth reporting, but weighs very little.
    pub fn minor(explanation: impl Into<String>) -> Self {
        Self::with_weight(10, explanation)
    }
    /// Two weak clues are enough to make an item suspicious.
    pub fn weak(explanation: impl Into<String>) -> Self {
        Self::with_weight(25, explanation)
    }
    pub fn medium(explanation: impl Into<String>) -> Self {
        Self::with_weight(35, explanation)
    }
    /// Enough on its own to make an item suspicious.
    pub fn strong(explanation: impl Into<String>) -> Self {
        Self::with_weight(60, explanation)
    }
    /// Identified threat.
    pub fn certain(explanation: impl Into<String>) -> Self {
        Self {
            weight: 100,
            certain: true,
            explanation: explanation.into(),
        }
    }
    fn with_weight(weight: u32, explanation: impl Into<String>) -> Self {
        Self {
            weight,
            certain: false,
            explanation: explanation.into(),
        }
    }
}

pub fn level_of(clues: &[Clue]) -> Level {
    if clues.iter().any(|i| i.certain) {
        Level::Malicious
    } else if clues.iter().map(|i| i.weight).sum::<u32>() >= SUSPICIOUS_THRESHOLD {
        Level::Suspect
    } else {
        Level::Information
    }
}

#[derive(Debug, Clone)]
pub struct Alert {
    /// What the user is shown (path, script inside a project, process).
    pub target: String,
    /// The actual file on disk, if there is one (used for quarantine).
    pub path: Option<PathBuf>,
    /// ID of the process involved, if any.
    pub pid: Option<u32>,
    pub hash: Option<FileHash>,
    pub level: Level,
    pub reasons: Vec<String>,
    /// VirusTotal result, if the option is enabled.
    pub reputation: Option<String>,
}

impl Alert {
    pub fn new(target: impl Into<String>, clues: Vec<Clue>) -> Self {
        Self {
            target: target.into(),
            path: None,
            pid: None,
            hash: None,
            level: level_of(&clues),
            reasons: clues.into_iter().map(|i| i.explanation).collect(),
            reputation: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Skipped {
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub files_scanned: u64,
    pub processes_scanned: u64,
    pub alerts: Vec<Alert>,
    pub skipped: Vec<Skipped>,
    /// General notes (administrator rights, rules that failed to load...).
    pub notes: Vec<String>,
    pub cancelled: bool,
}

impl Report {
    pub fn skip_item(&mut self, target: impl Into<String>, reason: impl Into<String>) {
        self.skipped.push(Skipped {
            target: target.into(),
            reason: reason.into(),
        });
    }

    pub fn merge(&mut self, other: Report) {
        self.files_scanned += other.files_scanned;
        self.processes_scanned += other.processes_scanned;
        self.alerts.extend(other.alerts);
        self.skipped.extend(other.skipped);
        self.notes.extend(other.notes);
        self.cancelled |= other.cancelled;
    }

    /// Most serious first, then by name.
    pub fn sort_report(&mut self) {
        self.alerts
            .sort_by(|a, b| b.level.cmp(&a.level).then_with(|| a.target.cmp(&b.target)));
        self.skipped.sort_by(|a, b| a.target.cmp(&b.target));
    }

    pub fn count_level(&self, level: Level) -> usize {
        self.alerts.iter().filter(|a| a.level == level).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_weak_clue_is_only_information() {
        assert_eq!(level_of(&[Clue::weak("a")]), Level::Information);
    }

    #[test]
    fn two_weak_clues_are_suspicious() {
        assert_eq!(
            level_of(&[Clue::weak("a"), Clue::weak("b")]),
            Level::Suspect
        );
    }

    #[test]
    fn many_clues_never_make_known_malware() {
        let clues = vec![Clue::strong("a"); 10];
        assert_eq!(level_of(&clues), Level::Suspect);
        assert_eq!(level_of(&[Clue::certain("a")]), Level::Malicious);
    }
}
