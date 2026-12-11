//! Analysis of running programs.
//! No process is ever stopped without an explicit request.

use crate::clues::{Alert, Clue, Report, SUSPICIOUS_THRESHOLD};
use crate::scan::{Analyzer, Monitor};
use crate::signature::{self, Signature};
use crate::{gpu, names, scripts};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Share of the whole processor above which usage is considered high.
const HIGH_CPU: f32 = 50.0;
const HIGH_GPU: f32 = 70.0;
const SAMPLES: u32 = 5;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
    pub parent: Option<(u32, String)>,
    pub command: String,
    /// Processor percentage held during the whole measurement (the lowest reading).
    pub cpu: f32,
    pub gpu: f32,
    pub memory: u64,
    pub connections: Vec<String>,
}

pub fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool()
}

fn refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
}

/// Lists processes. Measuring takes about ten seconds, so that only sustained
/// usage gets reported.
pub fn collect_all(monitor: &Monitor) -> Result<Vec<ProcessInfo>, String> {
    let mut system = System::new().map_err(|e| e.to_string())?;
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind());
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f32;
    let gpu_sample = gpu::GpuSample::begin();

    let mut minimum: HashMap<Pid, f32> = HashMap::new();
    for sample in 1..=SAMPLES {
        if monitor.cancelled() {
            break;
        }
        (monitor.progress)(&tr!(
            "Watching running programs ({sample}/{SAMPLES})",
            "Observation des programmes en cours ({sample}/{SAMPLES})",
            "Observando los programas en ejecución ({sample}/{SAMPLES})",
            "Laufende Programme werden beobachtet ({sample}/{SAMPLES})"
        ));
        std::thread::sleep(SAMPLE_INTERVAL);
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind());
        for (pid, p) in system.processes() {
            let usage = p.cpu_usage() / cores;
            minimum
                .entry(*pid)
                .and_modify(|m| *m = m.min(usage))
                .or_insert(usage);
        }
    }
    let gpu = gpu_sample.map(gpu::GpuSample::finish).unwrap_or_default();
    let connections = established_connections();

    let mut list: Vec<ProcessInfo> = system
        .processes()
        .iter()
        // 0 and 4 are the Windows kernel. The scanner does not scan itself.
        .filter(|(pid, p)| {
            pid.as_u32() > 4 && pid.as_u32() != std::process::id() && p.thread_kind().is_none()
        })
        .map(|(pid, p)| ProcessInfo {
            pid: pid.as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            path: p.exe().filter(|e| e.is_absolute()).map(Path::to_path_buf),
            parent: p.parent().and_then(|parent| {
                system
                    .process(parent)
                    .map(|q| (parent.as_u32(), q.name().to_string_lossy().into_owned()))
            }),
            command: p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" "),
            cpu: minimum.get(pid).copied().unwrap_or(0.0),
            gpu: gpu.get(&pid.as_u32()).copied().unwrap_or(0.0),
            memory: p.memory(),
            connections: connections.get(&pid.as_u32()).cloned().unwrap_or_default(),
        })
        .collect();
    list.sort_by_key(|p| p.pid);
    Ok(list)
}

/// Established outbound TCP connections, per process.
fn established_connections() -> HashMap<u32, Vec<String>> {
    let mut result: HashMap<u32, Vec<String>> = HashMap::new();
    let families = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let Ok(sockets) = netstat2::get_sockets_info(families, ProtocolFlags::TCP) else {
        return result;
    };
    for socket in sockets {
        let ProtocolSocketInfo::Tcp(tcp) = &socket.protocol_socket_info else {
            continue;
        };
        if tcp.state != TcpState::Established || tcp.remote_addr.is_loopback() {
            continue;
        }
        for pid in &socket.associated_pids {
            result
                .entry(*pid)
                .or_default()
                .push(format!("{}:{}", tcp.remote_addr, tcp.remote_port));
        }
    }
    result
}

/// Clues based on a process's behaviour and location.
pub fn behaviour_clues(
    p: &ProcessInfo,
    signature: Option<&Signature>,
    starts_automatically: bool,
) -> Vec<Clue> {
    let mut clues = Vec::new();
    // An expired signature still identifies a publisher.
    let signed = matches!(
        signature,
        Some(Signature::Valid { .. } | Signature::Expired)
    );

    match signature {
        Some(s @ Signature::Invalid { .. }) => {
            clues.push(Clue::strong(format!("{}.", s.describe())));
        }
        Some(Signature::Missing) => {
            clues.push(Clue::minor(tr!(
                "Unsigned program: its publisher cannot be verified.",
                "Programme non signé : son éditeur ne peut pas être vérifié.",
                "Programa sin firma: no se puede verificar su editor.",
                "Unsigniertes Programm: Der Herausgeber kann nicht geprüft werden."
            )));
        }
        Some(Signature::Expired) => {
            clues.push(Clue::minor(tr!(
                "Expired signature: common with old software.",
                "Signature expirée : fréquent sur d'anciens logiciels.",
                "Firma caducada: habitual en programas antiguos.",
                "Abgelaufene Signatur: bei alter Software üblich."
            )));
        }
        _ => {}
    }

    if let Some(path) = &p.path {
        if !signed {
            if names::in_temp(path) {
                clues.push(Clue::medium(tr!(
                    "It is unsigned and was started from a temporary folder.",
                    "Il est non signé et lancé depuis un dossier temporaire.",
                    "No está firmado y se ejecutó desde una carpeta temporal.",
                    "Es ist unsigniert und wurde aus einem temporären Ordner gestartet."
                )));
                clues.push(Clue::minor(tr!(
                    "Normal programs rarely stay in that folder.",
                    "Les programmes normaux restent rarement dans ce dossier.",
                    "Los programas normales rara vez permanecen en esa carpeta.",
                    "Normale Programme bleiben selten in diesem Ordner."
                )));
            } else if names::in_appdata(path) {
                clues.push(Clue::weak(
                    tr!("It is unsigned and runs from AppData, a hidden folder in your profile.", "Il est non signé et lancé depuis AppData, un dossier caché de ton profil.", "No está firmado y se ejecuta desde AppData, una carpeta oculta de tu perfil.", "Es ist unsigniert und läuft aus AppData, einem versteckten Ordner deines Profils."),
                ));
            }
        }
        if names::is_misplaced_system_file(path) {
            clues.push(Clue::strong(
                tr!("It has the name of a Windows program but is not in the Windows folder.", "Il porte le nom d'un programme de Windows, mais ne se trouve pas dans le dossier de Windows.", "Tiene el nombre de un programa de Windows, pero no está en la carpeta de Windows.", "Es trägt den Namen eines Windows-Programms, liegt aber nicht im Windows-Ordner."),
            ));
        }
    }
    if !signed && let Some(real) = names::imitates_system_name(&p.name) {
        let name = &p.name;
        clues.push(Clue::strong(tr!(
            "Its name '{name}' imitates '{real}', a Windows program.",
            "Son nom « {name} » imite « {real} », un programme de Windows.",
            "Su nombre «{name}» imita a «{real}», un programa de Windows.",
            "Der Name „{name}“ ahmt „{real}“ nach, ein Windows-Programm."
        )));
    }
    if let Some(content) = scripts::encoded_command(&p.command) {
        let code = scripts::excerpt(&content, 160);
        clues.push(Clue::strong(tr!(
            "PowerShell started with a hidden (encoded) command: '{code}'",
            "PowerShell lancé avec une commande cachée (encodée) : « {code} »",
            "PowerShell iniciado con un comando oculto (codificado): «{code}»",
            "PowerShell mit verstecktem (kodiertem) Befehl gestartet: „{code}“"
        )));
    }
    if let Some((_, parent)) = &p.parent
        && is_unusual_parent(parent, &p.name)
    {
        let name = &p.name;
        clues.push(Clue::strong(tr!("'{parent}' started '{name}'. A document or a browser should not open a console.", "« {parent} » a lancé « {name} ». Un document ou un navigateur ne devrait pas ouvrir une console.", "«{parent}» ha iniciado «{name}». Un documento o un navegador no debería abrir una consola.", "„{parent}“ hat „{name}“ gestartet. Ein Dokument oder Browser sollte keine Konsole öffnen.")));
    }
    if p.cpu >= HIGH_CPU {
        let percent = p.cpu.round();
        clues.push(Clue::weak(tr!("Constantly uses at least {percent}% of the processor (possible cryptocurrency mining, or just heavy work).", "Utilise en continu au moins {percent} % du processeur (possible minage de cryptomonnaie, ou simple calcul lourd).", "Usa continuamente al menos el {percent} % del procesador (posible minado de criptomonedas, o simplemente un cálculo pesado).", "Nutzt dauerhaft mindestens {percent} % des Prozessors (mögliches Krypto-Mining oder einfach rechenintensive Arbeit).")));
    }
    if p.gpu >= HIGH_GPU {
        let percent = p.gpu.round();
        clues.push(Clue::weak(tr!(
            "Uses {percent}% of the graphics card (normal for a game, odd otherwise).",
            "Utilise {percent} % de la carte graphique (normal pour un jeu, étrange sinon).",
            "Usa el {percent} % de la tarjeta gráfica (normal en un juego, raro en otro caso).",
            "Nutzt {percent} % der Grafikkarte (bei Spielen normal, sonst ungewöhnlich)."
        )));
    }
    if starts_automatically && !signed {
        clues.push(Clue::weak(tr!(
            "It is unsigned and starts by itself when Windows starts.",
            "Il est non signé et se lance tout seul au démarrage.",
            "No está firmado y se inicia solo al arrancar.",
            "Es ist unsigniert und startet automatisch mit Windows."
        )));
    }
    // Connecting to the Internet is ordinary: it only adds weight to a program
    // that is already suspicious.
    if !p.connections.is_empty()
        && clues.iter().map(|i| i.weight).sum::<u32>() >= SUSPICIOUS_THRESHOLD
    {
        let addresses = p
            .connections
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        clues.push(Clue::weak(tr!(
            "This already suspicious program is talking to the Internet ({addresses}).",
            "Ce programme déjà suspect communique avec Internet ({addresses}).",
            "Este programa, ya sospechoso, se comunica con Internet ({addresses}).",
            "Dieses bereits verdächtige Programm kommuniziert mit dem Internet ({addresses})."
        )));
    }
    clues
}

fn is_unusual_parent(parent: &str, child: &str) -> bool {
    const DOCUMENTS: [&str; 10] = [
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "acrord32.exe",
        "acrobat.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
    ];
    // cmd is excluded: browsers use it for their extensions.
    const CONSOLES: [&str; 5] = [
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
    ];
    DOCUMENTS.contains(&parent.to_lowercase().as_str())
        && CONSOLES.contains(&child.to_lowercase().as_str())
}

impl Analyzer {
    pub fn scan_processes(
        &self,
        processes: &[ProcessInfo],
        at_startup: &HashSet<String>,
        report: &mut Report,
        monitor: &Monitor,
    ) {
        // Many processes share the same file: check it only once.
        let mut cache: HashMap<PathBuf, CheckedFile> = HashMap::new();
        let mut inaccessible = 0;
        for p in processes {
            if monitor.cancelled() {
                report.cancelled = true;
                return;
            }
            report.processes_scanned += 1;
            let (name, pid) = (&p.name, p.pid);
            let target = tr!(
                "Process {name} (ID {pid})",
                "Processus {name} (n° {pid})",
                "Proceso {name} (n.º {pid})",
                "Prozess {name} (ID {pid})"
            );
            let file = match &p.path {
                Some(path) => {
                    (monitor.progress)(&path.display().to_string());
                    Some(
                        cache
                            .entry(path.clone())
                            .or_insert_with(|| self.check_executable(path)),
                    )
                }
                None => {
                    inaccessible += 1;
                    None
                }
            };

            let mut clues = Vec::new();
            let mut signature = None;
            if let Some(f) = file {
                if let Some(error) = &f.error {
                    report.skip_item(target.clone(), error.clone());
                }
                if f.trusted {
                    continue;
                }
                clues.extend(f.clues.iter().cloned());
                signature = f.signature.as_ref();
            }
            let automatic = p
                .path
                .as_ref()
                .is_some_and(|c| at_startup.contains(&c.to_string_lossy().to_lowercase()));
            clues.extend(behaviour_clues(p, signature, automatic));
            if clues.is_empty() {
                continue;
            }

            let mut alert = Alert::new(target, clues);
            alert.pid = Some(p.pid);
            alert.path = p.path.clone();
            alert.hash = file_hash(&cache, p);
            if let Some(path) = &p.path {
                let location = path.display();
                alert.reasons.push(tr!(
                    "Location: {location}",
                    "Emplacement : {location}",
                    "Ubicación: {location}",
                    "Speicherort: {location}"
                ));
            }
            if let Some((pid, name)) = &p.parent {
                alert.reasons.push(tr!(
                    "Started by: {name} (ID {pid})",
                    "Lancé par : {name} (n° {pid})",
                    "Iniciado por: {name} (n.º {pid})",
                    "Gestartet von: {name} (ID {pid})"
                ));
            }
            if !p.command.is_empty() {
                let command = scripts::excerpt(&p.command, 200);
                alert.reasons.push(tr!(
                    "Command line: {command}",
                    "Ligne de commande : {command}",
                    "Línea de comandos: {command}",
                    "Befehlszeile: {command}"
                ));
            }
            let (cpu, memory, connections) =
                (p.cpu.round(), p.memory / 1_048_576, p.connections.len());
            alert.reasons.push(tr!(
                "Processor: {cpu}%, memory: {memory} MB, connections: {connections}",
                "Processeur : {cpu} %, mémoire : {memory} Mo, connexions : {connections}",
                "Procesador: {cpu} %, memoria: {memory} MB, conexiones: {connections}",
                "Prozessor: {cpu} %, Speicher: {memory} MB, Verbindungen: {connections}"
            ));
            report.alerts.push(alert);
        }
        if inaccessible > 0 {
            let advice = if is_admin() {
                tr!(
                    "they are protected by Windows",
                    "ils sont protégés par Windows",
                    "están protegidos por Windows",
                    "sie sind durch Windows geschützt"
                )
            } else {
                tr!(
                    "restart the app as administrator to check them",
                    "relance l'application en tant qu'administrateur pour les vérifier",
                    "reinicia la aplicación como administrador para revisarlos",
                    "starte die App als Administrator neu, um sie zu prüfen"
                )
            };
            report.notes.push(tr!(
                "{inaccessible} processes could not be examined in detail: {advice}.",
                "{inaccessible} processus n'ont pas pu être examinés en détail : {advice}.",
                "No se pudieron examinar en detalle {inaccessible} procesos: {advice}.",
                "{inaccessible} Prozesse konnten nicht genau geprüft werden: {advice}."
            ));
        }
    }

    fn check_executable(&self, path: &Path) -> CheckedFile {
        let mut f = CheckedFile::default();
        match std::fs::read(path) {
            Ok(bytes) => {
                if let Ok(hash) = crate::sha256(&bytes[..]) {
                    f.hash = Some(hash);
                    if let Some(name) = self.database.lookup(&hash) {
                        f.clues.push(Clue::certain(tr!(
                            "Its file is identical to a known threat: {name}.",
                            "Son fichier est identique à une menace connue : {name}.",
                            "Su archivo es idéntico a una amenaza conocida: {name}.",
                            "Seine Datei ist identisch mit einer bekannten Bedrohung: {name}."
                        )));
                    } else if self.trust.contains(&hash) {
                        f.trusted = true;
                        return f;
                    }
                }
                match self.rules.analyze(&bytes) {
                    Ok(i) => f.clues.extend(i),
                    Err(e) => {
                        f.error = Some(tr!(
                            "YARA rules interrupted: {e}",
                            "règles YARA interrompues : {e}",
                            "reglas YARA interrumpidas: {e}",
                            "YARA-Regeln abgebrochen: {e}"
                        ))
                    }
                }
                f.signature = Some(signature::verify(path));
            }
            Err(e) => f.error = Some(crate::scan::explain(&e)),
        }
        f
    }
}

#[derive(Default)]
struct CheckedFile {
    hash: Option<crate::FileHash>,
    signature: Option<Signature>,
    clues: Vec<Clue>,
    trusted: bool,
    error: Option<String>,
}

fn file_hash(cache: &HashMap<PathBuf, CheckedFile>, p: &ProcessInfo) -> Option<crate::FileHash> {
    cache.get(p.path.as_ref()?)?.hash
}

/// Stops a process, after the user confirmed. The path is checked again: the
/// ID may have been reused by another program.
pub fn stop(pid: u32, expected_path: Option<&Path>) -> Result<(), String> {
    let mut system = System::new().map_err(|e| e.to_string())?;
    let target = Pid::from_u32(pid);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[target]), true, refresh_kind());
    let processes = system.process(target).ok_or_else(|| {
        tr!(
            "this process no longer exists",
            "ce processus n'existe plus",
            "este proceso ya no existe",
            "dieser Prozess existiert nicht mehr"
        )
    })?;
    if let Some(expected) = expected_path
        && processes.exe() != Some(expected)
    {
        return Err(tr!(
            "this ID now belongs to another program: run the scan again",
            "ce numéro désigne maintenant un autre programme : relance l'analyse",
            "ese número ahora corresponde a otro programa: repite el análisis",
            "diese ID gehört jetzt zu einem anderen Programm: Prüfung erneut starten"
        ));
    }
    if processes.kill() {
        Ok(())
    } else {
        Err(tr!(
            "Windows refused. Restart the app as administrator.",
            "Windows a refusé. Relance l'application en tant qu'administrateur.",
            "Windows lo ha denegado. Reinicia la aplicación como administrador.",
            "Windows hat abgelehnt. Starte die App als Administrator neu."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clues::{Level, level_of};

    fn processes(name: &str, path: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 100,
            name: name.into(),
            path: Some(path.into()),
            ..Default::default()
        }
    }

    fn signed() -> Signature {
        Signature::Valid {
            publisher: "Publisher".into(),
        }
    }

    #[test]
    fn unsigned_alone_is_only_information() {
        let p = processes("tool.exe", r"C:\Tools\tool.exe");
        let i = behaviour_clues(&p, Some(&Signature::Missing), false);
        assert_eq!(level_of(&i), Level::Information);
    }

    #[test]
    fn unsigned_in_temp_is_suspicious() {
        let p = processes("x.exe", r"C:\Users\a\AppData\Local\Temp\x.exe");
        let i = behaviour_clues(&p, Some(&Signature::Missing), false);
        assert_eq!(level_of(&i), Level::Suspect);
    }

    #[test]
    fn signed_appdata_autostart_reports_nothing() {
        let p = processes("app.exe", r"C:\Users\a\AppData\Local\App\app.exe");
        assert!(behaviour_clues(&p, Some(&signed()), true).is_empty());
    }

    #[test]
    fn high_cpu_alone_is_not_enough() {
        let mut p = processes("game.exe", r"C:\Games\game.exe");
        p.cpu = 95.0;
        p.connections = vec!["1.2.3.4:443".into()];
        let i = behaviour_clues(&p, Some(&signed()), false);
        assert_eq!(i.len(), 1);
        assert_eq!(level_of(&i), Level::Information);
    }

    #[test]
    fn word_launching_powershell() {
        let mut p = processes(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        );
        p.parent = Some((5, "WINWORD.EXE".into()));
        assert_eq!(
            level_of(&behaviour_clues(&p, Some(&signed()), false)),
            Level::Suspect
        );
    }

    #[test]
    fn fake_svchost() {
        let p = processes("svch0st.exe", r"C:\Users\a\svch0st.exe");
        let i = behaviour_clues(&p, Some(&Signature::Missing), false);
        assert_eq!(level_of(&i), Level::Suspect);
    }
}
