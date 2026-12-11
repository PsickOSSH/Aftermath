//! YARA rules.

use crate::clues::Clue;
use std::path::Path;
use std::time::Duration;
use yara_x::{Compiler, MetaValue, Rules, Scanner};

include!(concat!(env!("OUT_DIR"), "/rules.rs"));

pub struct RuleSet {
    compiled: Rules,
    /// Rule files that could not be loaded.
    pub rejected: Vec<String>,
}

impl RuleSet {
    /// Built-in rules, plus those in the user's folder.
    pub fn load(user_folder: Option<&Path>) -> Self {
        let mut sources: Vec<(String, String, String)> = BUILTIN_RULES
            .iter()
            .map(|(o, n, s)| (o.to_string(), n.to_string(), s.to_string()))
            .collect();
        let mut unreadable = Vec::new();
        if let Some(items) = user_folder.and_then(|d| std::fs::read_dir(d).ok()) {
            for item in items.flatten() {
                let path = item.path();
                if !path.extension().is_some_and(|e| e == "yar" || e == "yara") {
                    continue;
                }
                let name = item.file_name().to_string_lossy().into_owned();
                match std::fs::read_to_string(&path) {
                    Ok(text) => sources.push(("user".to_string(), name, text)),
                    Err(e) => unreadable.push(format!("{name} : {e}")),
                }
            }
        }
        let mut rules = Self::from_sources(&sources);
        rules.rejected.extend(unreadable);
        rules
    }

    /// Each source is a triple (origin, file name, content).
    pub fn from_sources(sources: &[(String, String, String)]) -> Self {
        let mut compiler = Compiler::new();
        compiler.relaxed_re_syntax(true);
        let mut rejected = Vec::new();
        for (number, (origin, name, text)) in sources.iter().enumerate() {
            compiler.new_namespace(&format!("{origin}_{number}"));
            if let Err(e) = compiler.add_source(text.as_str()) {
                let first_line = e.to_string().lines().next().unwrap_or("").to_string();
                rejected.push(format!("{name} : {first_line}"));
            }
        }
        Self {
            compiled: compiler.build(),
            rejected,
        }
    }

    pub fn analyze(&self, content: &[u8]) -> Result<Vec<Clue>, String> {
        let mut scanner = Scanner::new(&self.compiled);
        scanner.set_timeout(Duration::from_secs(20));
        let results = scanner.scan(content).map_err(|e| e.to_string())?;
        let mut clues = Vec::new();
        for rule in results.matching_rules() {
            let name = rule.identifier();
            let mut level = None;
            let mut description = None;
            let mut translated = None;
            // "description_fr", "description_es"... are optional.
            let translated_key = format!("description_{}", crate::language::current().code());
            for (key, value) in rule.metadata() {
                if let MetaValue::String(v) = value {
                    match key {
                        "level" => level = Some(v),
                        "description" => description = Some(v),
                        c if c == translated_key => translated = Some(v),
                        _ => {}
                    }
                }
            }
            let text = |fallback: String| {
                let detail = translated.or(description).map_or(fallback, str::to_string);
                tr!(
                    "YARA rule '{name}': {detail}",
                    "Règle YARA « {name} » : {detail}",
                    "Regla YARA «{name}»: {detail}",
                    "YARA-Regel „{name}“: {detail}"
                )
            };
            clues.push(if rule.namespace().starts_with("reversinglabs_") {
                Clue::certain(tr!("Matches the signature of known malware (ReversingLabs rule '{name}').", "Correspond à la signature d'un logiciel malveillant connu (règle ReversingLabs « {name} »).", "Coincide con la firma de un programa malicioso conocido (regla ReversingLabs «{name}»).", "Entspricht der Signatur bekannter Schadsoftware (ReversingLabs-Regel „{name}“)."))
            } else {
                match level {
                    Some("malicious") => Clue::certain(text(tr!("known threat", "menace connue", "amenaza conocida", "bekannte Bedrohung"))),
                    Some("info") => Clue::minor(text(tr!("worth knowing", "élément à connaître", "elemento a tener en cuenta", "zur Kenntnis"))),
                    _ => Clue::strong(text(tr!("suspicious behaviour", "comportement suspect", "comportamiento sospechoso", "verdächtiges Verhalten"))),
                }
            });
        }
        Ok(clues)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    pub static RULES: LazyLock<RuleSet> = LazyLock::new(|| RuleSet::load(None));

    #[test]
    fn test_rule_matches() {
        // The marker is assembled here so that this file does not detect itself.
        let text = ["AFTERMATH-", "SCANNER-TEST-MARKER"].concat();
        let clues = RULES.analyze(text.as_bytes()).unwrap();
        assert_eq!(clues.len(), 1);
        assert!(clues[0].explanation.contains("Scanner_Test_Marker"));
    }

    #[test]
    fn ordinary_text_triggers_nothing() {
        assert!(RULES.analyze(b"Hello world").unwrap().is_empty());
    }

    #[test]
    fn builtin_rules_load() {
        assert!(BUILTIN_RULES.len() > 100);
        assert!(RULES.rejected.is_empty(), "{:#?}", RULES.rejected);
    }

    #[test]
    fn broken_rule_does_not_block_others() {
        let sources = [
            ("user".into(), "broken.yar".into(), "rule {".into()),
            (
                "user".into(),
                "good.yar".into(),
                "rule ok { strings: $a = \"abc\" condition: $a }".into(),
            ),
        ];
        let rules = RuleSet::from_sources(&sources);
        assert_eq!(rules.rejected.len(), 1);
        assert_eq!(rules.analyze(b"abc").unwrap().len(), 1);
    }
}
