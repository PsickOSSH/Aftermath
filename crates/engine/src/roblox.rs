//! Roblox projects: extracting scripts and looking for backdoors.

use crate::clues::Clue;
use rbx_dom_weak::WeakDom;
use rbx_dom_weak::types::{Ref, Variant};
use regex::Regex;
use std::sync::LazyLock;

pub fn is_project(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, e)| {
        ["rbxl", "rbxm", "rbxlx", "rbxmx"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

#[derive(Debug)]
pub struct SuspiciousScript {
    /// Location inside the project, for example "Workspace.Door.Script".
    pub path: String,
    /// First line concerned.
    pub line: usize,
    pub clues: Vec<Clue>,
}

pub struct Summary {
    pub scripts: usize,
    pub suspects: Vec<SuspiciousScript>,
}

pub fn analyze(name: &str, bytes: &[u8]) -> Result<Summary, String> {
    let xml = name.to_lowercase().ends_with('x');
    let dom = if xml {
        rbx_xml::from_reader_default(bytes).map_err(|e| e.to_string())?
    } else {
        rbx_binary::from_reader(bytes).map_err(|e| e.to_string())?
    };
    let mut summary = Summary {
        scripts: 0,
        suspects: Vec::new(),
    };
    walk(&dom, &mut summary);
    Ok(summary)
}

/// Walks without recursion: a booby-trapped project can be very deep.
fn walk(dom: &WeakDom, summary: &mut Summary) {
    let mut to_visit: Vec<(Ref, String)> = dom
        .root()
        .children()
        .iter()
        .rev()
        .map(|r| (*r, String::new()))
        .collect();
    while let Some((reference, parent)) = to_visit.pop() {
        let Some(instance) = dom.get_by_ref(reference) else {
            continue;
        };
        let path = if parent.is_empty() {
            instance.name.to_string()
        } else {
            format!("{parent}.{}", instance.name)
        };
        let class_name = instance.class.as_str();
        if matches!(class_name, "Script" | "LocalScript" | "ModuleScript") {
            summary.scripts += 1;
            if let Some(Variant::String(source)) = instance.properties.get(&"Source".into()) {
                let found = examine(source);
                if let Some(line) = found.iter().map(|(l, _)| *l).min() {
                    summary.suspects.push(SuspiciousScript {
                        path: format!("{path} ({class_name})"),
                        line,
                        clues: found.into_iter().map(|(_, i)| i).collect(),
                    });
                }
            }
        }
        for child in instance.children().iter().rev() {
            to_visit.push((*child, path.clone()));
        }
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
            r"\brequire\s*\(?\s*(0x[0-9a-fA-F]+|\d{4,})",
            Clue::medium,
            || {
                tr!(
                    "require() with a number: loads a remote module you cannot read",
                    "require() avec un numéro : charge un module distant que tu ne peux pas relire",
                    "require() con un número: carga un módulo remoto que no puedes revisar",
                    "require() mit einer Nummer: lädt ein fremdes Modul, das du nicht lesen kannst"
                )
            },
        ),
        m(r"\bloadstring\b", Clue::medium, || {
            tr!(
                "loadstring: turns text into code and runs it",
                "loadstring : transforme du texte en code et l'exécute",
                "loadstring: convierte texto en código y lo ejecuta",
                "loadstring: macht aus Text Code und führt ihn aus"
            )
        }),
        m(r"\bgetfenv\b", Clue::weak, || {
            tr!(
                "getfenv: often used to hide calls",
                "getfenv : souvent utilisé pour cacher des appels",
                "getfenv: se usa a menudo para ocultar llamadas",
                "getfenv: wird oft benutzt, um Aufrufe zu verstecken"
            )
        }),
        m(
            r"\bHttpService\b|\b(HttpGet|HttpPost|HttpGetAsync|HttpPostAsync|RequestAsync|PostAsync)\b",
            Clue::minor,
            || {
                tr!(
                    "HTTP call: talks to an external server",
                    "Appel HTTP : communique avec un serveur extérieur",
                    "Llamada HTTP: se comunica con un servidor externo",
                    "HTTP-Aufruf: kommuniziert mit einem externen Server"
                )
            },
        ),
        m(
            r"(\\\d{1,3}){12,}|(\\x[0-9a-fA-F]{2}){12,}|string\.char\s*\(\s*(\d+\s*,\s*){12,}",
            Clue::medium,
            || {
                tr!(
                    "Obfuscated code: text written as numeric codes to make it unreadable",
                    "Code obfusqué : texte écrit en codes numériques pour le rendre illisible",
                    "Código ofuscado: texto escrito con códigos numéricos para que no se pueda leer",
                    "Verschleierter Code: Text als Zahlencodes, um ihn unlesbar zu machen"
                )
            },
        ),
    ]
});

/// Returns, for each kind of problem, the first line and its explanation.
fn examine(source: &str) -> Vec<(usize, Clue)> {
    let mut found = Vec::new();
    let mut seen = vec![false; PATTERNS.len()];
    let mut very_long_found = false;
    for (number, line) in source.lines().enumerate() {
        let number = number + 1;
        // A line that is entirely a comment does nothing.
        if line.trim_start().starts_with("--") && !line.contains("]]") {
            continue;
        }
        for (pattern, already_seen) in PATTERNS.iter().zip(&mut seen) {
            if !*already_seen && pattern.expression.is_match(line) {
                *already_seen = true;
                let detail = (pattern.explanation)();
                let code = crate::scripts::excerpt(line, 80);
                found.push((
                    number,
                    (pattern.weight)(tr!(
                        "Line {number}: {detail} ('{code}')",
                        "Ligne {number} : {detail} (« {code} »)",
                        "Línea {number}: {detail} («{code}»)",
                        "Zeile {number}: {detail} („{code}“)"
                    )),
                ));
            }
        }
        if !very_long_found && line.len() > 2000 {
            very_long_found = true;
            let length = line.len();
            found.push((
                number,
                Clue::weak(tr!(
                    "Line {number}: a line of {length} characters, typical of obfuscated code.",
                    "Ligne {number} : ligne de {length} caractères, typique d'un code obfusqué.",
                    "Línea {number}: línea de {length} caracteres, típica de código ofuscado.",
                    "Zeile {number}: {length} Zeichen lang, typisch für verschleierten Code."
                )),
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clues::{Level, level_of};

    /// Harmless fake project: the "dangerous" lines are never executed.
    pub const PROJECT: &str = r#"<roblox version="4">
  <Item class="Workspace" referent="1">
    <Properties><string name="Name">Workspace</string></Properties>
    <Item class="Model" referent="2">
      <Properties><string name="Name">Door</string></Properties>
      <Item class="Script" referent="3">
        <Properties>
          <string name="Name">Script</string>
          <ProtectedString name="Source"><![CDATA[print("hello")
local m = require(123456789)
loadstring("print(1)")()]]></ProtectedString>
        </Properties>
      </Item>
      <Item class="ModuleScript" referent="4">
        <Properties>
          <string name="Name">Clean</string>
          <ProtectedString name="Source"><![CDATA[local m = require(script.Parent.Config)
return m]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
  </Item>
</roblox>"#;

    #[test]
    fn finds_script_path_and_line() {
        let summary = analyze("game.rbxlx", PROJECT.as_bytes()).unwrap();
        assert_eq!(summary.scripts, 2);
        assert_eq!(summary.suspects.len(), 1);
        let script = &summary.suspects[0];
        assert_eq!(script.path, "Workspace.Door.Script (Script)");
        assert_eq!(script.line, 2);
        assert_eq!(level_of(&script.clues), Level::Suspect);
    }

    #[test]
    fn binary_format_is_read_too() {
        let dom = rbx_xml::from_reader_default(PROJECT.as_bytes()).unwrap();
        let mut binary = Vec::new();
        rbx_binary::to_writer(&mut binary, &dom, dom.root().children()).unwrap();

        let summary = analyze("game.rbxl", &binary).unwrap();
        assert_eq!(summary.suspects.len(), 1);
    }

    #[test]
    fn damaged_file_is_an_error() {
        assert!(analyze("x.rbxl", b"not a project").is_err());
    }
}
