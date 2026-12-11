//! Reading scripts (PowerShell, batch, VBScript, JavaScript).
//! The text is only read: no script is ever executed.

use crate::clues::Clue;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use std::sync::LazyLock;

pub fn is_script(name: &str) -> bool {
    const EXTENSIONS: [&str; 10] = [
        "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta",
    ];
    name.rsplit_once('.')
        .is_some_and(|(_, e)| EXTENSIONS.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Decodes a text file, in UTF-16 (common on Windows) or UTF-8.
pub fn to_text(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

static ENCODED_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    // PowerShell accepts every abbreviation of -EncodedCommand.
    Regex::new(
        r#"(?i)(?:^|\s)[-/](?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[\s:]+["']?([A-Za-z0-9+/]{16,}={0,2})"#,
    )
    .unwrap()
});

/// If the line contains an encoded PowerShell command, returns its decoded content.
pub fn encoded_command(line: &str) -> Option<String> {
    if !line.to_lowercase().contains("powershell") && !line.to_lowercase().contains("pwsh") {
        return None;
    }
    let base64 = ENCODED_COMMAND.captures(line)?.get(1)?.as_str();
    let bytes = STANDARD.decode(base64).ok()?;
    Some(utf16(&bytes))
}

/// Shortens a text for display.
pub fn excerpt(text: &str, maximum: usize) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() <= maximum {
        clean.to_string()
    } else {
        format!("{}…", clean.chars().take(maximum).collect::<String>())
    }
}

struct Pattern {
    expression: Regex,
    weight: fn(String) -> Clue,
    explanation: fn() -> String,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let m = |e: &str, weight: fn(String) -> Clue, explanation: fn() -> String| Pattern {
        expression: Regex::new(e).unwrap(),
        weight,
        explanation,
    };
    vec![
        m(
            r"(?i)\b(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|start-bitstransfer)\b",
            Clue::weak,
            || {
                tr!(
                    "Downloads something from the Internet",
                    "Télécharge quelque chose sur Internet",
                    "Descarga algo de Internet",
                    "Lädt etwas aus dem Internet herunter"
                )
            },
        ),
        m(
            r"(?i)\b(invoke-expression\b|iex\s*[\(\$])|\|\s*iex\b",
            Clue::weak,
            || {
                tr!(
                    "Runs text as code",
                    "Exécute du texte comme du code",
                    "Ejecuta texto como código",
                    "Führt Text als Code aus"
                )
            },
        ),
        m(r"(?i)frombase64string|\batob\s*\(", Clue::weak, || {
            tr!(
                "Decodes hidden content",
                "Décode du contenu caché",
                "Descodifica contenido oculto",
                "Dekodiert versteckten Inhalt"
            )
        }),
        m(r"(?i)-w(indowstyle)?\s+hidden\b", Clue::weak, || {
            tr!(
                "Runs in a hidden window",
                "S'exécute dans une fenêtre cachée",
                "Se ejecuta en una ventana oculta",
                "Läuft in einem versteckten Fenster"
            )
        }),
        m(
            r"(?i)add-mppreference\s+-exclusion|disablerealtimemonitoring",
            Clue::strong,
            || {
                tr!(
                    "Tries to weaken Microsoft Defender",
                    "Essaie d'affaiblir Microsoft Defender",
                    "Intenta debilitar Microsoft Defender",
                    "Versucht, Microsoft Defender zu schwächen"
                )
            },
        ),
        m(
            r"(?i)certutil(\.exe)?\s.*-(urlcache|decode)\b",
            Clue::medium,
            || {
                tr!(
                    "Misuses the certutil tool to download or decode a file",
                    "Détourne l'outil certutil pour télécharger ou décoder un fichier",
                    "Usa indebidamente certutil para descargar o descodificar un archivo",
                    "Missbraucht certutil, um eine Datei herunterzuladen oder zu dekodieren"
                )
            },
        ),
        m(
            r#"(?i)mshta(\.exe)?\s+["']?(https?:|javascript:|vbscript:)"#,
            Clue::strong,
            || {
                tr!(
                    "Runs remote code with mshta",
                    "Lance du code distant avec mshta",
                    "Ejecuta código remoto con mshta",
                    "Führt mit mshta Code aus dem Netz aus"
                )
            },
        ),
        m(
            r"(?i)schtasks(\.exe)?\s.*/create\b|currentversion\\run\b",
            Clue::weak,
            || {
                tr!(
                    "Sets itself up to start automatically",
                    "Se programme pour démarrer automatiquement",
                    "Se programa para iniciarse automáticamente",
                    "Richtet sich so ein, dass es automatisch startet"
                )
            },
        ),
        m(
            r"(?i)vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete",
            Clue::strong,
            || {
                tr!(
                    "Deletes Windows backups",
                    "Supprime les sauvegardes de Windows",
                    "Elimina las copias de seguridad de Windows",
                    "Löscht Windows-Sicherungen"
                )
            },
        ),
        m(
            r#"(?i)createobject\s*\(\s*["'](wscript\.shell|msxml2\.xmlhttp|adodb\.stream)|new\s+activexobject"#,
            Clue::weak,
            || {
                tr!(
                    "Controls Windows from a script (ActiveX object)",
                    "Pilote Windows depuis un script (objet ActiveX)",
                    "Controla Windows desde un script (objeto ActiveX)",
                    "Steuert Windows aus einem Skript (ActiveX-Objekt)"
                )
            },
        ),
    ]
});

pub fn analyze(text: &str) -> Vec<Clue> {
    let mut clues = Vec::new();
    let mut found = vec![false; PATTERNS.len()];
    let (mut encoded_found, mut long_block_found) = (false, false);

    for (number, line) in text.lines().enumerate() {
        let number = number + 1;
        if !encoded_found && let Some(content) = encoded_command(line) {
            encoded_found = true;
            let code = excerpt(&content, 160);
            clues.push(Clue::strong(tr!("Line {number}: encoded (hidden) PowerShell command. Decoded content: '{code}'", "Ligne {number} : commande PowerShell encodée (cachée). Contenu décodé : « {code} »", "Línea {number}: comando de PowerShell codificado (oculto). Contenido descodificado: «{code}»", "Zeile {number}: kodierter (versteckter) PowerShell-Befehl. Entschlüsselt: „{code}“")));
            // Also examine what the hidden command does.
            for pattern in PATTERNS.iter().filter(|m| m.expression.is_match(&content)) {
                let detail = (pattern.explanation)();
                clues.push((pattern.weight)(tr!(
                    "In the hidden command: {detail}",
                    "Dans la commande cachée : {detail}",
                    "En el comando oculto: {detail}",
                    "Im versteckten Befehl: {detail}"
                )));
            }
        }
        for (pattern, was_found) in PATTERNS.iter().zip(&mut found) {
            if !*was_found && pattern.expression.is_match(line) {
                *was_found = true;
                let (detail, code) = ((pattern.explanation)(), excerpt(line, 80));
                clues.push((pattern.weight)(tr!(
                    "Line {number}: {detail} ('{code}')",
                    "Ligne {number} : {detail} (« {code} »)",
                    "Línea {number}: {detail} («{code}»)",
                    "Zeile {number}: {detail} („{code}“)"
                )));
            }
        }
        if !long_block_found && contains_long_encoded_block(line) {
            long_block_found = true;
            clues.push(Clue::weak(tr!(
                "Line {number}: very long block of encoded text.",
                "Ligne {number} : très long bloc de texte encodé.",
                "Línea {number}: bloque muy largo de texto codificado.",
                "Zeile {number}: sehr langer kodierter Textblock."
            )));
        }
    }
    clues
}

fn contains_long_encoded_block(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
        .any(|word| word.len() >= 500)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::clues::{Level, level_of};

    /// Builds a harmless encoded command.
    pub fn harmless_command() -> String {
        let bytes: Vec<u8> = "Write-Output 'hello'"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        format!("powershell.exe -NoProfile -enc {}", STANDARD.encode(bytes))
    }

    #[test]
    fn decodes_an_encoded_command() {
        assert_eq!(
            encoded_command(&harmless_command()).as_deref(),
            Some("Write-Output 'hello'")
        );
        assert_eq!(level_of(&analyze(&harmless_command())), Level::Suspect);
    }

    #[test]
    fn similar_options_are_not_confused() {
        assert_eq!(encoded_command("powershell -ExecutionPolicy Bypass"), None);
        assert_eq!(encoded_command("tar -e AAAAAAAAAAAAAAAAAAAAAAAA"), None);
    }

    #[test]
    fn ordinary_script_triggers_nothing() {
        let script = "$a = Get-ChildItem\nforeach ($f in $a) { Write-Host $f.Name }";
        assert!(analyze(script).is_empty());
    }

    #[test]
    fn single_download_is_only_information() {
        let clues = analyze("Invoke-WebRequest https://example.com -OutFile page.html");
        assert_eq!(level_of(&clues), Level::Information);
    }
}
