//! Graphics card usage per process, using the Windows performance counters
//! (the same ones as Task Manager).

use std::collections::HashMap;
use windows::Win32::System::Performance::*;
use windows::core::w;

pub struct GpuSample {
    pdh_query: PDH_HQUERY,
    counter: PDH_HCOUNTER,
}

impl GpuSample {
    /// First reading; the second one is done by `finish`.
    pub fn begin() -> Option<Self> {
        unsafe {
            let mut pdh_query = PDH_HQUERY::default();
            if PdhOpenQueryW(None, 0, &mut pdh_query) != 0 {
                return None;
            }
            let mut counter = PDH_HCOUNTER::default();
            let path = w!("\\GPU Engine(*)\\Utilization Percentage");
            if PdhAddEnglishCounterW(pdh_query, path, 0, &mut counter) != 0
                || PdhCollectQueryData(pdh_query) != 0
            {
                PdhCloseQuery(pdh_query);
                return None;
            }
            Some(Self { pdh_query, counter })
        }
    }

    /// Percentage per process ID (the busiest engine).
    pub fn finish(self) -> HashMap<u32, f32> {
        let mut result: HashMap<u32, f32> = HashMap::new();
        unsafe {
            if PdhCollectQueryData(self.pdh_query) != 0 {
                return result;
            }
            let (mut size, mut number_of) = (0u32, 0u32);
            PdhGetFormattedCounterArrayW(
                self.counter,
                PDH_FMT_DOUBLE,
                &mut size,
                &mut number_of,
                None,
            );
            if size == 0 {
                return result;
            }
            // A u64 buffer guarantees correct alignment of the structures.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let items = buffer.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
            if PdhGetFormattedCounterArrayW(
                self.counter,
                PDH_FMT_DOUBLE,
                &mut size,
                &mut number_of,
                Some(items),
            ) != 0
            {
                return result;
            }
            for item in std::slice::from_raw_parts(items, number_of as usize) {
                let Ok(name) = item.szName.to_string() else {
                    continue;
                };
                // The name looks like "pid_1234_luid_..._engtype_3D".
                let Some(pid) = name
                    .strip_prefix("pid_")
                    .and_then(|r| r.split('_').next())
                    .and_then(|n| n.parse::<u32>().ok())
                else {
                    continue;
                };
                let value = item.FmtValue.Anonymous.doubleValue as f32;
                let current_value = result.entry(pid).or_default();
                *current_value = current_value.max(value);
            }
        }
        result
    }
}

impl Drop for GpuSample {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.pdh_query);
        }
    }
}
