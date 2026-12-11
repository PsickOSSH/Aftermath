//! VirusTotal option, disabled by default. Only the SHA-256 of suspicious files
//! is sent, never the file.

use crate::clues::{Level, Report};
use crate::hashes::{FileHash, to_hex};
use crate::scan::Monitor;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Limits of the free tier.
const PER_MINUTE: usize = 4;
const PER_DAY: usize = 500;

pub struct VirusTotal {
    key: String,
    /// Times of the requests already made, kept between runs.
    log_file: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum Slot {
    Now,
    Wait(u64),
    DailyQuotaReached,
}

fn next_slot(requests: &[u64], now_secs: u64) -> Slot {
    let today = requests
        .iter()
        .filter(|t| **t / 86_400 == now_secs / 86_400)
        .count();
    if today >= PER_DAY {
        return Slot::DailyQuotaReached;
    }
    let recent: Vec<u64> = requests
        .iter()
        .copied()
        .filter(|t| *t + 60 > now_secs)
        .collect();
    if recent.len() < PER_MINUTE {
        Slot::Now
    } else {
        Slot::Wait(recent.iter().min().unwrap() + 61 - now_secs)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl VirusTotal {
    pub fn new(key: String, data: &std::path::Path) -> Self {
        Self {
            key,
            log_file: data.join("virustotal_requests.txt"),
        }
    }

    /// Adds the reputation to suspicious or malicious alerts.
    pub fn annotate(&self, report: &mut Report, monitor: &Monitor) {
        let mut responses: HashMap<FileHash, String> = HashMap::new();
        for i in 0..report.alerts.len() {
            let alert = &report.alerts[i];
            let (Some(hash), true) = (alert.hash, alert.level >= Level::Suspect) else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(e) = responses.entry(hash) {
                match self.query(&hash, monitor) {
                    Ok(text) => {
                        e.insert(text);
                    }
                    Err(e) => {
                        report.notes.push(tr!(
                            "VirusTotal interrupted: {e}",
                            "VirusTotal interrompu : {e}",
                            "VirusTotal interrumpido: {e}",
                            "VirusTotal abgebrochen: {e}"
                        ));
                        return;
                    }
                }
            }
            report.alerts[i].reputation = responses.get(&hash).cloned();
        }
    }

    fn query(&self, hash: &FileHash, monitor: &Monitor) -> Result<String, String> {
        let mut requests = self.read_log();
        loop {
            if monitor.cancelled() {
                return Err(tr!(
                    "scan cancelled",
                    "analyse annulée",
                    "análisis cancelado",
                    "Prüfung abgebrochen"
                ));
            }
            match next_slot(&requests, now_secs()) {
                Slot::Now => break,
                Slot::Wait(s) => {
                    (monitor.progress)(&tr!(
                        "VirusTotal: waiting {s} s (free limit)",
                        "VirusTotal : attente de {s} s (limite gratuite)",
                        "VirusTotal: esperando {s} s (límite gratuito)",
                        "VirusTotal: warte {s} s (Gratis-Limit)"
                    ));
                    std::thread::sleep(Duration::from_secs(1));
                }
                Slot::DailyQuotaReached => {
                    return Err(tr!(
                        "free limit of 500 requests per day reached",
                        "limite gratuite de 500 requêtes par jour atteinte",
                        "se alcanzó el límite gratuito de 500 consultas al día",
                        "Gratis-Limit von 500 Anfragen pro Tag erreicht"
                    ));
                }
            }
        }
        requests.push(now_secs());
        self.write_log(&requests)?;

        let url = format!("https://www.virustotal.com/api/v3/files/{}", to_hex(hash));
        match ureq::get(&url).header("x-apikey", &self.key).call() {
            Ok(mut response) => {
                let body = response
                    .body_mut()
                    .read_to_string()
                    .map_err(|e| e.to_string())?;
                interpret(&body)
            }
            Err(ureq::Error::StatusCode(404)) => Ok(tr!(
                "VirusTotal does not know this file. That does not mean it is safe.",
                "VirusTotal ne connaît pas ce fichier. Cela ne veut pas dire qu'il est sûr.",
                "VirusTotal no conoce este archivo. Eso no significa que sea seguro.",
                "VirusTotal kennt diese Datei nicht. Das heißt nicht, dass sie sicher ist."
            )),
            Err(ureq::Error::StatusCode(401 | 403)) => Err(tr!(
                "key refused",
                "clé refusée",
                "clave rechazada",
                "Schlüssel abgelehnt"
            )),
            Err(ureq::Error::StatusCode(429)) => Err(tr!(
                "request limit reached",
                "limite de requêtes atteinte",
                "se alcanzó el límite de consultas",
                "Anfragelimit erreicht"
            )),
            Err(e) => Err(e.to_string()),
        }
    }

    fn read_log(&self) -> Vec<u64> {
        let yesterday = now_secs().saturating_sub(86_400);
        std::fs::read_to_string(&self.log_file)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.parse().ok())
            .filter(|t| *t > yesterday)
            .collect()
    }

    fn write_log(&self, requests: &[u64]) -> Result<(), String> {
        if let Some(parent) = self.log_file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let text: String = requests.iter().map(|t| format!("{t}\n")).collect();
        std::fs::write(&self.log_file, text).map_err(|e| e.to_string())
    }
}

fn interpret(json: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let stats = &value["data"]["attributes"]["last_analysis_stats"];
    let read = |name: &str| stats[name].as_u64().unwrap_or(0);
    let positives = read("malicious") + read("suspicious");
    let total = positives + read("undetected") + read("harmless");
    if total == 0 {
        return Err(tr!(
            "unexpected response",
            "réponse inattendue",
            "respuesta inesperada",
            "unerwartete Antwort"
        ));
    }
    Ok(if positives == 0 {
        tr!(
            "VirusTotal: none of the {total} engines detects it. That does not guarantee it is safe.",
            "VirusTotal : aucun des {total} moteurs ne le détecte. Cela ne garantit pas qu'il est sûr.",
            "VirusTotal: ninguno de los {total} motores lo detecta. Eso no garantiza que sea seguro.",
            "VirusTotal: Keine der {total} Engines erkennt sie. Das garantiert nicht, dass sie sicher ist."
        )
    } else {
        tr!(
            "VirusTotal: detected by {positives} of {total} engine(s).",
            "VirusTotal : détecté par {positives} moteur(s) sur {total}.",
            "VirusTotal: detectado por {positives} de {total} motor(es).",
            "VirusTotal: von {positives} von {total} Engine(s) erkannt."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_per_minute() {
        assert_eq!(next_slot(&[100, 101, 102], 110), Slot::Now);
        assert_eq!(next_slot(&[100, 101, 102, 103], 110), Slot::Wait(51));
        assert_eq!(next_slot(&[100, 101, 102, 103], 161), Slot::Now);
    }

    #[test]
    fn five_hundred_per_day() {
        let requests = vec![1000; 500];
        assert_eq!(next_slot(&requests, 5000), Slot::DailyQuotaReached);
        assert_eq!(next_slot(&requests, 90_000), Slot::Now);
    }

    #[test]
    fn reads_the_response() {
        let json = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":3,"suspicious":1,"undetected":60,"harmless":6}}}}"#;
        assert_eq!(
            interpret(json).unwrap(),
            "VirusTotal: detected by 4 of 70 engine(s)."
        );
        assert!(interpret("{}").is_err());
    }
}
