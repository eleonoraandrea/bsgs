//! Rilevamento della memoria disponibile e dimensionamento delle tabelle.
//!
//! Condiviso fra i binari `bsgs` e `ecbsgs` (`#[path = "mem.rs"] mod mem;`).
//! `available_mb` è l'unico punto che dipende dal sistema operativo: tutto il
//! dimensionamento passa da `max_entries`, che è puro e quindi testabile su
//! qualunque piattaforma.

#![allow(dead_code)]

/// Frazione della RAM disponibile che accettiamo di occupare, in percentuale.
pub const USABLE_PERCENT: u128 = 80;

/// Numero massimo di entry che stanno nella frazione utilizzabile della RAM.
///
/// `avail_mb` è la RAM disponibile in MB, `bytes_per_entry` il costo stimato
/// per entry e `overhead_mb` l'overhead fisso (thread, buffer) da riservare.
pub fn max_entries(avail_mb: u128, bytes_per_entry: u128, overhead_mb: u128) -> u128 {
    // saturating_sub: con poca RAM il risultato è 0, non un numero enorme.
    let usable_mb = (avail_mb * USABLE_PERCENT / 100).saturating_sub(overhead_mb);
    usable_mb * (1024 * 1024) / bytes_per_entry
}

/// RAM disponibile in MB, se il sistema operativo sa dirlo.
///
/// `None` significa "non rilevabile su questa piattaforma": i chiamanti devono
/// trattarlo come guard cieco e ripiegare su un limite conservativo, non
/// assumere che ci sia memoria a sufficienza.
pub fn available_mb() -> Option<u128> {
    platform::available_mb()
}

/// RAM residente corrente del processo in MB.
pub fn rss_mb() -> Option<u64> {
    platform::rss_mb()
}

#[cfg(target_os = "linux")]
mod platform {
    /// Campo `MemAvailable` di `/proc/meminfo`.
    pub fn available_mb() -> Option<u128> {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kb: u128 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    }

    /// Campo `VmRSS` di `/proc/self/status`.
    pub fn rss_mb() -> Option<u64> {
        let s = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    }
}

#[cfg(windows)]
mod platform {
    use std::os::raw::c_void;

    /// <https://learn.microsoft.com/windows/win32/api/sysinfoapi/ns-sysinfoapi-memorystatusex>
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    /// <https://learn.microsoft.com/windows/win32/api/psapi/ns-psapi-process_memory_counters>
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        // In kernel32, quindi nessun link esplicito a psapi.
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    pub fn available_mb() -> Option<u128> {
        // SAFETY: dw_length dichiara la dimensione della struct, come richiede
        // l'API; la chiamata scrive solo dentro `status`.
        let mut status: MemoryStatusEx = unsafe { std::mem::zeroed() };
        status.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
            return None;
        }
        Some(status.ull_avail_phys as u128 / (1024 * 1024))
    }

    pub fn rss_mb() -> Option<u64> {
        // SAFETY: come sopra; `cb` dichiara la dimensione della struct e
        // GetCurrentProcess restituisce uno pseudo-handle sempre valido.
        let mut counters: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
        counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok == 0 {
            return None;
        }
        Some((counters.working_set_size as u64) / (1024 * 1024))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    /// Nessun rilevamento su questa piattaforma (macOS, BSD): meglio
    /// dichiararsi ciechi che far credere al chiamante di avere memoria.
    pub fn available_mb() -> Option<u128> {
        None
    }

    pub fn rss_mb() -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Invariante del guard: non deve mai autorizzare una tabella più grande
    /// della RAM che ha dichiarato di avere a disposizione.
    #[test]
    fn never_authorizes_more_than_available() {
        for avail_mb in [0, 1, 64, 512, 2048, 8192, 32768, 1_048_576] {
            for bytes_per_entry in [48, 85, 256] {
                let entries = max_entries(avail_mb, bytes_per_entry, 150);
                let authorized = entries * bytes_per_entry;
                let available = avail_mb * 1024 * 1024;
                assert!(
                    authorized <= available,
                    "con {avail_mb} MB e {bytes_per_entry} B/entry autorizza \
                     {authorized} byte contro {available} disponibili"
                );
            }
        }
    }

    /// Con poca RAM il risultato deve essere 0, non un numero enorme per
    /// underflow della sottrazione dell'overhead.
    #[test]
    fn tiny_memory_yields_zero_entries() {
        assert_eq!(max_entries(0, 85, 150), 0);
        assert_eq!(max_entries(100, 85, 150), 0);
    }
}
