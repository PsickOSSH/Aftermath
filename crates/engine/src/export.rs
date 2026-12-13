//! The scan results as text (to read or paste) or JSON (for other programs).

use crate::clues::{Alert, Level, Report};
use crate::hashes::to_hex;
use crate::update::CURRENT_VERSION;
use serde_json::{Value, json};
use std::fmt::Write;
use windows::Win32::System::SystemInformation::GetLocalTime;

/// Local date and time, for the report and its file name.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
}

impl Moment {
    pub fn now() -> Self {
        let t = unsafe { GetLocalTime() };
        Self {
            year: t.wYear,
            month: t.wMonth,
            day: t.wDay,
            hour: t.wHour,
            minute: t.wMinute,
        }
    }

    fn readable(self) -> String {
        let Self {
            year,
            month,
            day,
            hour,
            minute,
        } = self;
        format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}")
    }

    /// For example "aftermath-report-2026-01-31_14-05.txt".
    pub fn file_name(self, extension: &str) -> String {
        let moment = self.readable().replace(' ', "_").replace(':', "-");
        format!("aftermath-report-{moment}.{extension}")
    }
}

pub fn to_json(report: &Report, moment: Moment) -> String {
    let alerts: Vec<Value> = report
        .alerts
        .iter()
        .map(|a| {
            json!({
                "level": match a.level {
                    Level::Malicious => "malicious",
                    Level::Suspect => "suspicious",
                    Level::Information => "information",
                },
                "target": a.target,
                "path": a.path.as_ref().map(|p| p.display().to_string()),
                "pid": a.pid,
                "sha256": a.hash.as_ref().map(to_hex),
                "reasons": a.reasons,
                "virustotal": a.reputation,
            })
        })
        .collect();
    let skipped: Vec<Value> = report
        .skipped
        .iter()
        .map(|s| json!({ "target": s.target, "reason": s.reason }))
        .collect();
    let value = json!({
        "tool": "Aftermath",
        "version": CURRENT_VERSION,
        "date": moment.readable(),
        "interrupted": report.cancelled,
        "files_scanned": report.files_scanned,
        "processes_scanned": report.processes_scanned,
        "summary": {
            "malicious": report.count_level(Level::Malicious),
            "suspicious": report.count_level(Level::Suspect),
            "information": report.count_level(Level::Information),
        },
        "alerts": alerts,
        "not_scanned": skipped,
        "notes": report.notes,
    });
    format!("{value:#}\n")
}

pub fn to_text(report: &Report, moment: Moment) -> String {
    let mut out = String::new();
    let (date, version) = (moment.readable(), CURRENT_VERSION);
    let (files, processes) = (report.files_scanned, report.processes_scanned);
    line(
        &mut out,
        &tr!(
            "Aftermath {version}, scan report of {date}",
            "Aftermath {version}, rapport d'analyse du {date}",
            "Aftermath {version}, informe de análisis del {date}",
            "Aftermath {version}, Prüfbericht vom {date}"
        ),
    );
    line(
        &mut out,
        &tr!(
            "{files} files and {processes} processes examined.",
            "{files} fichiers et {processes} processus examinés.",
            "{files} archivos y {processes} procesos examinados.",
            "{files} Dateien und {processes} Prozesse geprüft."
        ),
    );
    if report.cancelled {
        line(
            &mut out,
            &tr!(
                "The scan was interrupted: these results are incomplete.",
                "L'analyse a été interrompue : ces résultats sont incomplets.",
                "El análisis se interrumpió: estos resultados están incompletos.",
                "Die Prüfung wurde abgebrochen: Die Ergebnisse sind unvollständig."
            ),
        );
    }
    if report.count_level(Level::Malicious) + report.count_level(Level::Suspect) == 0 {
        line(
            &mut out,
            &tr!(
                "Nothing suspicious found. That does not guarantee everything is safe.",
                "Rien de suspect trouvé. Cela ne garantit pas que tout est sûr.",
                "No se ha encontrado nada sospechoso. Eso no garantiza que todo sea seguro.",
                "Nichts Verdächtiges gefunden. Das garantiert nicht, dass alles sicher ist."
            ),
        );
    }
    for note in &report.notes {
        line(&mut out, note);
    }

    for (level, title) in [
        (
            Level::Malicious,
            tr!(
                "Known malware",
                "Malveillant connu",
                "Malware conocido",
                "Bekannte Schadsoftware"
            ),
        ),
        (
            Level::Suspect,
            tr!("Suspicious", "Suspect", "Sospechoso", "Verdächtig"),
        ),
        (
            Level::Information,
            tr!("Information", "Information", "Información", "Hinweise"),
        ),
    ] {
        let alerts: Vec<&Alert> = report.alerts.iter().filter(|a| a.level == level).collect();
        if alerts.is_empty() {
            continue;
        }
        let number_of = alerts.len();
        let _ = writeln!(out, "\n=== {title} ({number_of}) ===");
        for alert in alerts {
            line(&mut out, &alert.target);
            for reason in alert.reasons.iter().chain(&alert.reputation) {
                line(&mut out, &format!("    - {reason}"));
            }
            if let Some(hash) = &alert.hash {
                let _ = writeln!(out, "    SHA-256: {}", to_hex(hash));
            }
        }
    }

    if !report.skipped.is_empty() {
        let number_of = report.skipped.len();
        let title = tr!(
            "Not scanned ({number_of})",
            "Non analysé ({number_of})",
            "No analizado ({number_of})",
            "Nicht geprüft ({number_of})"
        );
        let _ = writeln!(out, "\n=== {title} ===");
        for item in &report.skipped {
            line(&mut out, &item.target);
            line(&mut out, &format!("    {}", item.reason));
        }
    }
    out
}

/// Adds one line. A file name must not be able to add lines of its own, or to
/// reverse the direction of the text.
fn line(out: &mut String, text: &str) {
    out.extend(text.chars().map(|c| match c {
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
        c if c.is_control() => '?',
        c => c,
    }));
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clues::Clue;

    fn moment() -> Moment {
        Moment {
            year: 2026,
            month: 1,
            day: 3,
            hour: 9,
            minute: 5,
        }
    }

    fn report() -> Report {
        let mut alert = Alert::new("C:\\x\\a\u{202e}b.exe", vec![Clue::certain("Bad \"file\"")]);
        alert.hash = Some([0xab; 32]);
        let mut report = Report {
            files_scanned: 3,
            alerts: vec![alert],
            ..Default::default()
        };
        report.skip_item("locked.bin", "in use");
        report
    }

    #[test]
    fn json_can_be_read_back() {
        let value: Value = serde_json::from_str(&to_json(&report(), moment())).unwrap();
        assert_eq!(value["date"], "2026-01-03 09:05");
        assert_eq!(value["summary"]["malicious"], 1);
        assert_eq!(value["alerts"][0]["level"], "malicious");
        assert_eq!(value["alerts"][0]["sha256"], "ab".repeat(32));
        assert_eq!(value["alerts"][0]["reasons"][0], "Bad \"file\"");
        assert_eq!(value["not_scanned"][0]["target"], "locked.bin");
    }

    #[test]
    fn text_contains_everything_without_hidden_characters() {
        let text = to_text(&report(), moment());
        for expected in [
            "2026-01-03 09:05",
            "C:\\x\\a?b.exe",
            "    - Bad \"file\"",
            "locked.bin",
            "in use",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert!(!text.contains('\u{202e}'));
    }

    #[test]
    fn file_name_has_no_forbidden_character() {
        assert_eq!(
            moment().file_name("json"),
            "aftermath-report-2026-01-03_09-05.json"
        );
    }
}
