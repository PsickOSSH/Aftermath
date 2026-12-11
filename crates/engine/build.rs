//! Embeds the YARA rules from the `rules/` folder into the program.

use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut entries = Vec::new();
    for (origin, folder) in [
        ("builtin", root.join("builtin")),
        ("reversinglabs", root.join("third-party/reversinglabs/yara")),
    ] {
        println!("cargo:rerun-if-changed={}", folder.display());
        list_files(&folder, origin, &mut entries);
    }
    entries.sort();

    let mut code = String::from("pub static BUILTIN_RULES: &[(&str, &str, &str)] = &[\n");
    for (origin, name, path) in entries {
        code += &format!("    ({origin:?}, {name:?}, include_str!({path:?})),\n");
    }
    code += "];\n";
    let output = Path::new(&std::env::var("OUT_DIR").unwrap()).join("rules.rs");
    std::fs::write(output, code).unwrap();
}

fn list_files(
    folder: &Path,
    origin: &'static str,
    output: &mut Vec<(&'static str, String, String)>,
) {
    let Ok(items) = std::fs::read_dir(folder) else {
        return;
    };
    for item in items.flatten() {
        let path = item.path();
        if path.is_dir() {
            list_files(&path, origin, output);
        } else if path.extension().is_some_and(|e| e == "yar" || e == "yara") {
            output.push((
                origin,
                path.file_name().unwrap().to_string_lossy().into_owned(),
                path.display().to_string(),
            ));
        }
    }
}
