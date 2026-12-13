use engine::meter::{Meter, describe_remaining};
use engine::modes::{Mode, full_scan_warning};
use engine::scan::Monitor;
use engine::secrets::{self, Service};
use engine::storage::{TrustList, data_dir};
use engine::update;
use engine::virustotal::VirusTotal;
use engine::{Analyzer, Level, Report, bazaar, hashes, processes, quarantine};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const HELP: &str = "Aftermath: post-infection scanner

Scans:
  aftermath-cli folder <folder>     file contents, scripts and archives
  aftermath-cli quick               sensitive folders, startup and processes
  aftermath-cli full <drive>        every file on the drive, and processes
  aftermath-cli processes           running programs only
  Options: --hashes <list.txt>    extra malicious hashes
           --virustotal           check suspicious hashes (key required)

Actions (confirmation is always asked):
  aftermath-cli quarantine add <file>
  aftermath-cli quarantine list
  aftermath-cli quarantine restore <id>
  aftermath-cli trust add <file>
  aftermath-cli trust list
  aftermath-cli trust remove <sha256>
  aftermath-cli stop <process id>
  aftermath-cli update            check for a newer version (contacts GitHub)

Free optional services (each user brings their own key):
  aftermath-cli bazaar key | update | import <file> | forget
  aftermath-cli virustotal key | forget

Exit codes: 0 = nothing suspicious, 1 = suspicious or malicious item,
            2 = error.";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    let virustotal = take_flag(&mut arguments, "--virustotal");
    let mut extra_hashes = None;
    if let Some(i) = arguments.iter().position(|a| a == "--hashes") {
        if i + 1 >= arguments.len() {
            return Err("missing file after --hashes".into());
        }
        extra_hashes = Some(PathBuf::from(arguments.remove(i + 1)));
        arguments.remove(i);
    }

    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let mode = match words.as_slice() {
        [] | ["help"] | ["--help"] => {
            println!("{HELP}");
            return Ok(ExitCode::SUCCESS);
        }
        ["folder", folder] => Mode::Folder(existing(folder)?),
        ["quick"] => Mode::Quick,
        ["full", drive] => Mode::Full(existing(drive)?),
        ["processes"] => Mode::RunningOnly,
        ["quarantine", rest @ ..] => return quarantine_command(rest),
        ["trust", rest @ ..] => return trust_command(rest),
        ["bazaar", rest @ ..] => return bazaar_command(rest),
        ["virustotal", "key"] => return enter_key(Service::VirusTotal),
        ["virustotal", "forget"] => {
            secrets::forget(Service::VirusTotal)?;
            println!("VirusTotal key deleted.");
            return Ok(ExitCode::SUCCESS);
        }
        ["stop", id] => return stop_command(id),
        ["update"] => return update_command(),
        // A folder on its own means "folder".
        [folder] if Path::new(folder).exists() => Mode::Folder(folder.into()),
        _ => return Err("unknown command. Type \"aftermath-cli help\".".into()),
    };
    run_scan(mode, extra_hashes.as_deref(), virustotal)
}

fn take_flag(arguments: &mut Vec<String>, flag: &str) -> bool {
    let before = arguments.len();
    arguments.retain(|a| a != flag);
    arguments.len() != before
}

fn existing(path: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(path);
    if path.exists() {
        Ok(path)
    } else {
        Err(format!("not found: {}", path.display()))
    }
}

fn run_scan(mode: Mode, extra_hashes: Option<&Path>, virustotal: bool) -> Result<ExitCode, String> {
    let data = data_dir();
    let key = if virustotal {
        Some(
            secrets::read(Service::VirusTotal)
                .ok_or("no VirusTotal key. Add one with \"aftermath-cli virustotal key\".")?,
        )
    } else {
        None
    };
    if matches!(mode, Mode::Full(_)) {
        println!("Warning: {}", full_scan_warning());
    }
    println!("Loading rules...");
    let mut analyzer = Analyzer::load(&data)?;
    if let Some(file) = extra_hashes {
        let text =
            std::fs::read_to_string(file).map_err(|e| format!("cannot read the hash list: {e}"))?;
        analyzer.database.add_list(&text)?;
    }

    println!("Scanning (Ctrl+C to stop)...");
    let cancel = AtomicBool::new(false);
    let counter = AtomicU64::new(0);
    let meter = Meter::default();
    let progress = |text: &str| {
        if counter.fetch_add(1, Ordering::Relaxed).is_multiple_of(50) {
            let status = meter.estimate().map_or(String::new(), |e| {
                format!(
                    "{:>2} % | {} | ",
                    e.percent,
                    describe_remaining(e.remaining)
                )
            });
            let shown: String = format!("{status}{}", sanitize(text))
                .chars()
                .take(100)
                .collect();
            eprint!("\r{shown:<100}");
        }
    };
    let monitor = Monitor {
        cancel: &cancel,
        progress: &progress,
        meter: &meter,
    };
    let mut report = analyzer.run(&mode, &monitor);
    if let Some(key) = key {
        VirusTotal::new(key, &data).annotate(&mut report, &monitor);
    }
    eprint!("\r{:<100}\r", "");
    print_report(&report);

    Ok(if report.alerts.iter().any(|a| a.level >= Level::Suspect) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_report(report: &Report) {
    for (level, title) in [
        (Level::Malicious, "KNOWN MALWARE"),
        (Level::Suspect, "SUSPICIOUS"),
        (Level::Information, "INFORMATION"),
    ] {
        let alerts: Vec<_> = report.alerts.iter().filter(|a| a.level == level).collect();
        if alerts.is_empty() {
            continue;
        }
        println!("\n=== {title} ({}) ===", alerts.len());
        // There can be thousands of information items.
        let maximum = if level == Level::Information {
            20
        } else {
            usize::MAX
        };
        let hidden = alerts.len().saturating_sub(maximum);
        for alert in alerts.into_iter().take(maximum) {
            println!("{}", sanitize(&alert.target));
            for reason in &alert.reasons {
                println!("    - {}", sanitize(reason));
            }
            if let Some(r) = &alert.reputation {
                println!("    - {r}");
            }
        }
        if hidden > 0 {
            println!("... and {hidden} more information items, not shown.");
        }
    }
    if !report.skipped.is_empty() {
        println!("\n=== NOT SCANNED ({}) ===", report.skipped.len());
        for item in &report.skipped {
            println!("{}\n    {}", sanitize(&item.target), sanitize(&item.reason));
        }
    }
    println!();
    for note in &report.notes {
        println!("Note: {}", sanitize(note));
    }
    println!(
        "{} file(s) and {} process(es) scanned: {} malicious, {} suspicious, {} information.",
        report.files_scanned,
        report.processes_scanned,
        report.count_level(Level::Malicious),
        report.count_level(Level::Suspect),
        report.count_level(Level::Information),
    );
    if report.count_level(Level::Malicious) + report.count_level(Level::Suspect) == 0 {
        println!("Nothing suspicious found. That does not guarantee everything is safe.");
    }
}

/// Neutralises invisible characters that reverse the direction of text or
/// manipulate the console.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
            c if c.is_control() => '?',
            c => c,
        })
        .collect()
}

fn confirm(question: &str) -> Result<bool, String> {
    print!("{question} (yes/no): ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    let yes = answer.trim().eq_ignore_ascii_case("yes");
    if !yes {
        println!("Cancelled, nothing was changed.");
    }
    Ok(yes)
}

fn quarantine_command(words: &[&str]) -> Result<ExitCode, String> {
    let data = data_dir();
    match words {
        ["add", file] => {
            let path = existing(file)?;
            if confirm(&format!("Quarantine \"{file}\"?"))? {
                let record = quarantine::put(&data, &path, "added manually")?;
                println!(
                    "Done. To undo: aftermath-cli quarantine restore {}",
                    record.id
                );
            }
        }
        ["list"] => {
            let records = quarantine::list(&data);
            if records.is_empty() {
                println!("The quarantine is empty.");
            }
            for r in records {
                println!("{}  {}", r.id, sanitize(&r.origin.display().to_string()));
            }
        }
        ["restore", id] => {
            if confirm("Put this file back in its original location?")? {
                let path = quarantine::restore(&data, id)?;
                println!("Restored: {}", path.display());
            }
        }
        _ => return Err("use: quarantine add | list | restore".into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn trust_command(words: &[&str]) -> Result<ExitCode, String> {
    let mut trusted = TrustList::load(&data_dir()).map_err(|e| e.to_string())?;
    match words {
        ["add", file] => {
            let hash = std::fs::File::open(file)
                .and_then(engine::sha256)
                .map_err(|e| e.to_string())?;
            if confirm(&format!(
                "Trust \"{file}\"? It will not be reported again unless it changes."
            ))? {
                trusted.add(hash, file).map_err(|e| e.to_string())?;
                println!("Added.");
            }
        }
        ["list"] => {
            for (hash, name) in trusted.list() {
                println!("{}  {}", engine::to_hex(hash), sanitize(name));
            }
        }
        ["remove", hex] => {
            let hash = hashes::from_hex(hex).ok_or("invalid SHA-256")?;
            if trusted.remove(&hash).map_err(|e| e.to_string())? {
                println!("Removed.");
            } else {
                println!("That hash was not in the list.");
            }
        }
        _ => return Err("use: trust add | list | remove".into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn bazaar_command(words: &[&str]) -> Result<ExitCode, String> {
    let data = data_dir();
    match words {
        ["key"] => return enter_key(Service::MalwareBazaar),
        ["forget"] => {
            secrets::forget(Service::MalwareBazaar)?;
            println!("MalwareBazaar key deleted.");
        }
        ["update"] => {
            let key = secrets::read(Service::MalwareBazaar)
                .ok_or("no key. Add one with \"aftermath-cli bazaar key\".")?;
            println!("Downloading...");
            let n = bazaar::update(&data, &key)?;
            println!("{n} new hash(es).");
        }
        ["import", file] => {
            let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
            let n = bazaar::import(&data, &bytes)?;
            println!("{n} new hash(es).");
        }
        _ => return Err("use: bazaar key | update | import | forget".into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn enter_key(service: Service) -> Result<ExitCode, String> {
    let key = rpassword::prompt_password("Paste your key (it stays hidden), then press Enter: ")
        .map_err(|e| e.to_string())?;
    secrets::save(service, &key)?;
    println!("Key saved in the Windows Credential Manager.");
    Ok(ExitCode::SUCCESS)
}

fn update_command() -> Result<ExitCode, String> {
    println!("Installed version: {}", update::CURRENT_VERSION);
    let Some(release) = update::latest()? else {
        println!("No release has been published yet.");
        return Ok(ExitCode::SUCCESS);
    };
    if release.is_newer() {
        println!("New version available: {}", release.version);
    } else {
        println!(
            "You are up to date. Latest published version: {}",
            release.version
        );
    }
    println!("\n{}", sanitize(&release.title));
    for line in release.notes.lines() {
        println!("{}", sanitize(line));
    }
    println!("\n{}", release.url);
    Ok(ExitCode::SUCCESS)
}

fn stop_command(id: &str) -> Result<ExitCode, String> {
    let pid: u32 = id.parse().map_err(|_| "invalid process id")?;
    if confirm(&format!(
        "Stop process {pid}? Unsaved work in that program will be lost."
    ))? {
        processes::stop(pid, None)?;
        println!("Process stopped.");
    }
    Ok(ExitCode::SUCCESS)
}
