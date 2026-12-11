//! Long tasks, run separately so the window stays responsive.

use eframe::egui;
use engine::meter::{Estimate, Meter};
use engine::virustotal::VirusTotal;
use engine::{Analyzer, Mode, Monitor, Report, bazaar, storage::data_dir, tr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};

pub struct ScanTask {
    result: Receiver<Result<Report, String>>,
    cancel: Arc<AtomicBool>,
    step: Arc<Mutex<String>>,
    meter: Arc<Meter>,
    /// False when there are no files to scan, so no percentage to show.
    pub has_files: bool,
}

impl ScanTask {
    pub fn begin(mode: Mode, virustotal_key: Option<String>, ctx: egui::Context) -> Self {
        let (sender, result) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let step = Arc::new(Mutex::new(tr!(
            "Loading rules",
            "Chargement des règles",
            "Cargando reglas",
            "Regeln werden geladen"
        )));
        let meter = Arc::new(Meter::default());
        let has_files = mode != Mode::RunningOnly;
        let (a, e, m) = (cancel.clone(), step.clone(), meter.clone());
        std::thread::spawn(move || {
            let data = data_dir();
            let report = Analyzer::load(&data).map(|analyzer| {
                let progress = |text: &str| {
                    if let Ok(mut step) = e.lock() {
                        text.clone_into(&mut step);
                    }
                };
                let monitor = Monitor {
                    cancel: &a,
                    progress: &progress,
                    meter: &m,
                };
                let mut report = analyzer.run(&mode, &monitor);
                if let Some(key) = virustotal_key {
                    VirusTotal::new(key, &data).annotate(&mut report, &monitor);
                }
                report
            });
            let _ = sender.send(report);
            ctx.request_repaint();
        });
        Self {
            result,
            cancel,
            step,
            meter,
            has_files,
        }
    }

    pub fn estimate(&self) -> Option<Estimate> {
        self.meter.estimate()
    }

    pub fn counting(&self) -> Option<u64> {
        self.meter.counting()
    }

    pub fn step(&self) -> String {
        self.step.lock().map(|e| e.clone()).unwrap_or_default()
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn cancel_requested(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn finished(&self) -> Option<Result<Report, String>> {
        match self.result.try_recv() {
            Ok(r) => Some(r),
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
            Err(_) => Some(Err(tr!(
                "the scan stopped unexpectedly",
                "l'analyse s'est arrêtée de façon inattendue",
                "el análisis se ha detenido inesperadamente",
                "die Prüfung wurde unerwartet beendet"
            ))),
        }
    }
}

/// Updates the MalwareBazaar database.
pub fn update(key: String, ctx: egui::Context) -> Receiver<Result<usize, String>> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let _ = sender.send(bazaar::update(&data_dir(), &key));
        ctx.request_repaint();
    });
    receiver
}
