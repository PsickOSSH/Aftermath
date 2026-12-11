//! Progress of a scan: percentage done and estimated time left.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Opening a file takes time whatever its size, counted as this many bytes.
const COST_PER_FILE: u64 = 64 * 1024;
const MAX_COUNTED_SIZE: u64 = 256 * 1024 * 1024;

/// How much work a file of this size represents.
pub fn cost(size: u64) -> u64 {
    COST_PER_FILE + size.min(MAX_COUNTED_SIZE)
}

#[derive(Default)]
pub struct Meter {
    total: AtomicU64,
    done: AtomicU64,
    files: AtomicU64,
    /// True once every file to scan has been counted.
    counted: AtomicBool,
    started: OnceLock<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    pub percent: u8,
    /// `None` while it is too early to tell.
    pub remaining: Option<Duration>,
}

impl Meter {
    pub fn expect(&self, cost: u64) {
        self.total.fetch_add(cost, Ordering::Relaxed);
        self.files.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of files found so far, while they are still being counted.
    pub fn counting(&self) -> Option<u64> {
        let files = self.files.load(Ordering::Relaxed);
        (files > 0 && !self.counted.load(Ordering::Acquire)).then_some(files)
    }

    pub fn counting_finished(&self) {
        self.counted.store(true, Ordering::Release);
    }

    /// Starts the clock, when the first folder begins to be scanned.
    pub fn start(&self) {
        self.started.get_or_init(Instant::now);
    }

    pub fn advance(&self, cost: u64) {
        self.done.fetch_add(cost, Ordering::Relaxed);
    }

    /// `None` until the files have been counted and their scan has started.
    pub fn estimate(&self) -> Option<Estimate> {
        if !self.counted.load(Ordering::Acquire) {
            return None;
        }
        estimate(
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            self.started.get()?.elapsed(),
        )
    }
}

fn estimate(done: u64, total: u64, elapsed: Duration) -> Option<Estimate> {
    if total == 0 {
        return None;
    }
    // Files can appear during the scan, so `done` may exceed `total`.
    let fraction = (done as f64 / total as f64).min(1.0);
    let enough_to_judge = elapsed >= Duration::from_secs(5) && fraction >= 0.01;
    Some(Estimate {
        // 100 % is only shown by the results screen.
        percent: ((fraction * 100.0) as u8).min(99),
        remaining: enough_to_judge.then(|| elapsed.mul_f64((1.0 - fraction) / fraction)),
    })
}

pub fn describe_counting(files: u64) -> String {
    tr!(
        "Counting files to estimate the time: {files} so far…",
        "Comptage des fichiers pour estimer la durée : {files} pour l'instant…",
        "Contando archivos para estimar el tiempo: {files} por ahora…",
        "Dateien werden gezählt, um die Dauer zu schätzen: bisher {files}…"
    )
}

/// The time left, in plain words.
pub fn describe_remaining(remaining: Option<Duration>) -> String {
    let Some(remaining) = remaining else {
        return tr!(
            "Estimating time left…",
            "Estimation du temps restant…",
            "Calculando el tiempo restante…",
            "Restzeit wird geschätzt…"
        );
    };
    let total_minutes = remaining.as_secs().div_ceil(60);
    let (hours, minutes) = (total_minutes / 60, total_minutes % 60);
    if remaining.as_secs() < 60 {
        tr!(
            "Less than a minute left",
            "Moins d'une minute restante",
            "Queda menos de un minuto",
            "Weniger als eine Minute übrig"
        )
    } else if hours == 0 {
        tr!(
            "About {minutes} min left",
            "Environ {minutes} min restantes",
            "Quedan unos {minutes} min",
            "Noch etwa {minutes} Min."
        )
    } else {
        tr!(
            "About {hours} h {minutes} min left",
            "Environ {hours} h {minutes} min restantes",
            "Quedan unas {hours} h {minutes} min",
            "Noch etwa {hours} Std. {minutes} Min."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quarter_done_leaves_three_times_the_elapsed_time() {
        let e = estimate(25, 100, Duration::from_secs(60)).unwrap();
        assert_eq!(e.percent, 25);
        assert_eq!(e.remaining, Some(Duration::from_secs(180)));
    }

    #[test]
    fn no_time_is_announced_too_early() {
        let e = estimate(50, 100, Duration::from_secs(1)).unwrap();
        assert_eq!(e.remaining, None);
    }

    #[test]
    fn never_goes_past_99_percent() {
        let e = estimate(150, 100, Duration::from_secs(10)).unwrap();
        assert_eq!(e.percent, 99);
        assert_eq!(estimate(0, 0, Duration::ZERO), None);
    }

    #[test]
    fn remaining_time_in_words() {
        let words = |s| describe_remaining(Some(Duration::from_secs(s)));
        assert_eq!(words(30), "Less than a minute left");
        assert_eq!(words(90), "About 2 min left");
        assert_eq!(words(3900), "About 1 h 5 min left");
    }
}
