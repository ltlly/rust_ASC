// Auth: MG1937
// Strict 1:1 translation from Python apk_handler.py

use std::collections::VecDeque;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Instant, SystemTime};

type CachedResourceSlot = Arc<OnceLock<Result<Option<Arc<crate::asc_client::resource_handler::ResourceTable>>, String>>>;

struct CachedApk {
    path: String,
    len: u64,
    mtime: Option<SystemTime>,
    mmap: Arc<Mmap>,
    entries: Arc<Vec<DexEntry>>,
    resources: CachedResourceSlot,
}

static APK_CACHE: OnceLock<Mutex<VecDeque<CachedApk>>> = OnceLock::new();
const MAX_CACHED_APKS: usize = 8;

use cesu8::to_java_cesu8;
use memmap2::{Mmap, MmapOptions};

use crate::asc_client::apk::dex_reader::{
    _dex_defines_class as _defines_class, class_defines_prefix_len, class_names_prefix_len,
    list_dex_classes, list_dex_strings, write_dex_class_names as _write_classes,
    write_dex_strings as _write_strings,
};
use crate::asc_client::apk::loader::{
    _inflate_dex_into_with, _inflate_dex_prefix_into,
    _parse_cd_dex_entries_checked as _parse_entries_checked, _read_zip_entry_cow, DexEntry,
};
use crate::asc_client::dex_container::{
    dex041_logical_offsets, into_logical_dex_buffers, iter_logical_dex_buffers,
};
use crate::asc_client::resource_handler::ResourceTable;
use crate::asc_core::findrefs::findrefs_manager::FindRefInput;
use crate::asc_core::findrefs::scan::callgraph::{
    CallDirection, CallGraph, CallGraphEdge, CallGraphNode, MethodKey,
    extract_callees_from_dex, extract_callers_from_dex, resolve_class_methods_in_dex,
};
use crate::asc_core::findrefs::scan::method_id_scan::render_dex_methods;
use crate::asc_core::utils::decompiler::{
    MemberReference, MethodDecompileOutput, ResourceReference, ResourceResolver,
};
use crate::asc_core::utils::normalize::{normalize_class_descriptor, normalize_class_prefix};

type DexChunkResult = Result<(Vec<Vec<u8>>, usize), String>;
pub type BatchClassEntry = (String, String, Vec<MemberReference>);
pub type BatchClassResult = Vec<(String, Option<BatchClassEntry>)>;
pub type BatchClassEntryFull = (
    String,
    String,
    Vec<MemberReference>,
    Vec<ResourceReference>,
);
pub type BatchClassResultFull = Vec<(String, Option<BatchClassEntryFull>)>;

/// Shared state for the ordered streaming pipeline.
struct StreamState {
    slots: Vec<Option<DexChunkResult>>,
    /// Next entry index the consumer still has to emit. Producers may not run
    /// further than `window` ahead of it, which bounds retained buffers.
    next_emit: usize,
    live: usize,
    stop: bool,
}

/// Decrements the live-worker count even if a worker unwinds, so the consumer
/// never blocks forever on a dead producer.
struct LiveGuard<'a> {
    state: &'a Mutex<StreamState>,
    ready: &'a Condvar,
}

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.live -= 1;
        }
        self.ready.notify_all();
    }
}

fn _inflate_and_hit(
    mm: &[u8],
    entry: &DexEntry,
    target_bytes: &[u8],
    stop_event: Option<&AtomicBool>,
    scratch: &mut Vec<u8>,
    decompressor: &mut libdeflater::Decompressor,
    log: &dyn Fn(&str),
) -> (bool, Option<String>, Option<Vec<u8>>) {
    let tid = format!("{:?}", thread::current().id());
    let tid = tid
        .strip_prefix("ThreadId(")
        .and_then(|tid| tid.strip_suffix(')'))
        .and_then(|tid| tid.parse::<u16>().ok())
        .unwrap_or_default();
    let name = &entry.name;
    // Multi-DEX lookup shares this event so a hit stops queued inflates and
    // logical-DEX scans. The single-entry fast path passes None.
    if stop_event.is_some_and(|stop_event| stop_event.load(Ordering::SeqCst)) {
        return (false, None, None);
    }

    let t0 = Instant::now();
    // Membership only needs the DEX id tables plus one descriptor string, so
    // most rejected entries decompress a small prefix instead of the whole file.
    let prefix_need = |data: &[u8]| class_defines_prefix_len(data, target_bytes);
    if _inflate_dex_prefix_into(mm, entry, scratch, decompressor, prefix_need).is_err() {
        return (false, None, None);
    }
    if stop_event.is_some_and(|stop_event| stop_event.load(Ordering::SeqCst)) {
        return (false, None, None);
    }
    if !matches!(iter_logical_dex_buffers(name, scratch).first(), Some((_, dex_buf)) if _defines_class(dex_buf, target_bytes).unwrap_or(false))
    {
        return (false, None, None);
    }
    // Confirmed: inflate this entry in full, then locate the class inside it.
    if _inflate_dex_into_with(mm, entry, scratch, decompressor).is_err() {
        return (false, None, None);
    }
    let t1 = Instant::now();
    if stop_event.is_some_and(|stop_event| stop_event.load(Ordering::SeqCst)) {
        return (false, None, None);
    }

    let mut hit = false;
    let mut hit_name = None;
    let mut hit_data = None;
    for (dex_name, dex_buf) in into_logical_dex_buffers(name, std::mem::take(scratch)) {
        if stop_event.is_some_and(|stop_event| stop_event.load(Ordering::SeqCst)) {
            return (false, None, None);
        }
        match _defines_class(&dex_buf, target_bytes) {
            Ok(true) => {
                hit = true;
                hit_name = Some(dex_name);
                hit_data = Some(dex_buf);
                break;
            }
            Ok(false) | Err(_) => {}
        }
    }
    let t2 = Instant::now();
    if hit {
        if let Some(stop_event) = stop_event {
            stop_event.store(true, Ordering::SeqCst);
        }
    }
    log(&format!(
        "[APK] [T{tid:04x}] '{name}' inflate={:.2} us lookup={:.2} us hit={hit}",
        (t1 - t0).as_secs_f64() * 1_000_000.0,
        (t2 - t1).as_secs_f64() * 1_000_000.0,
    ));
    (hit, hit_name, hit_data)
}

pub struct ApkHandler {
    pub apk_path: String,
    pub debug: bool,
    pub max_workers: usize,
}

impl ApkHandler {
    pub fn new(apk_path: &str, debug: bool, max_workers: usize) -> Self {
        ApkHandler {
            apk_path: apk_path.to_owned(),
            debug,
            max_workers,
        }
    }

    fn _log(&self, msg: &str) {
        if self.debug {
            eprintln!("{msg}");
        }
    }

    fn _open_apk_cached_with_resources(
        &self,
    ) -> Result<(Arc<Mmap>, Arc<Vec<DexEntry>>, CachedResourceSlot), String> {
        let meta = std::fs::metadata(&self.apk_path)
            .map_err(|error| format!("cannot open APK: {error}"))?;
        let len = meta.len();
        let mtime = meta.modified().ok();
        let cache_lock = APK_CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
        if let Ok(mut cache) = cache_lock.lock()
            && let Some(pos) = cache.iter().position(|item| {
                item.path == self.apk_path && item.len == len && item.mtime == mtime
            })
        {
            let found = cache.remove(pos).unwrap();
            let res = (
                Arc::clone(&found.mmap),
                Arc::clone(&found.entries),
                Arc::clone(&found.resources),
            );
            cache.push_front(found);
            return Ok(res);
        }

        let fp = File::open(&self.apk_path).map_err(|error| format!("cannot open APK: {error}"))?;
        let mmap = Arc::new(unsafe {
            MmapOptions::new()
                .map(&fp)
                .map_err(|error| format!("cannot memory-map APK: {error}"))?
        });
        let entries = Arc::new(_parse_entries_checked(&mmap)?);
        let resources: CachedResourceSlot = Arc::new(OnceLock::new());
        if let Ok(mut cache) = cache_lock.lock() {
            if cache.len() >= MAX_CACHED_APKS {
                cache.pop_back();
            }
            cache.push_front(CachedApk {
                path: self.apk_path.clone(),
                len,
                mtime,
                mmap: Arc::clone(&mmap),
                entries: Arc::clone(&entries),
                resources: Arc::clone(&resources),
            });
        }
        Ok((mmap, entries, resources))
    }

    pub(crate) fn _open_apk_cached(&self) -> Result<(Arc<Mmap>, Arc<Vec<DexEntry>>), String> {
        let (mmap, entries, _) = self._open_apk_cached_with_resources()?;
        Ok((mmap, entries))
    }

    /// Lazily parse `resources.arsc` directly from the mmap-backed APK and cache
    /// the resulting immutable [`ResourceTable`] inside the process LRU entry.
    /// Returns `Ok(None)` when the APK contains no `resources.arsc` entry.
    pub fn try_get_resources(&self) -> Result<Option<Arc<ResourceTable>>, String> {
        let t_start = Instant::now();
        let (mmap, _, slot) = self._open_apk_cached_with_resources()?;
        let cached = slot.get_or_init(|| {
            let Some(bytes) = _read_zip_entry_cow(&mmap, "resources.arsc")? else {
                return Ok(None);
            };
            let table = ResourceTable::parse(&bytes)?;
            Ok(Some(Arc::new(table)))
        });
        if self.debug {
            self._log(&format!(
                "[APK] resources.arsc load={:.2} us",
                t_start.elapsed().as_secs_f64() * 1_000_000.0
            ));
        }
        cached.clone()
    }

    /// Like [`Self::try_get_resources`], returning an actionable error when the
    /// APK does not contain `resources.arsc`.
    pub fn try_require_resources(&self) -> Result<Arc<ResourceTable>, String> {
        self.try_get_resources()?
            .ok_or_else(|| "resources.arsc not found in APK".to_owned())
    }

    pub fn resource_resolver(&self) -> Option<Arc<dyn ResourceResolver>> {
        match self.try_get_resources() {
            Ok(Some(table)) => Some(table as Arc<dyn ResourceResolver>),
            Ok(None) => None,
            Err(error) => {
                if self.debug {
                    self._log(&format!("[APK] resources.arsc unavailable: {error}"));
                }
                None
            }
        }
    }

    pub fn get_class_dex(&self, dalvik_class: &str) -> Option<(String, Vec<u8>)> {
        self.try_get_class_dex(dalvik_class).ok().flatten()
    }

    pub fn try_get_class_dex(&self, dalvik_class: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        // DEX string_data_item uses MUTF-8. Non-BMP descriptors therefore need
        // CESU-8 bytes to preserve the table's UTF-16 code-unit ordering.
        let target_bytes =
            if !dalvik_class.is_ascii() && dalvik_class.chars().any(|ch| ch > '\u{ffff}') {
                to_java_cesu8(dalvik_class).into_owned()
            } else {
                dalvik_class.as_bytes().to_vec()
            };
        let t_start = Instant::now();
        let (mm, cached_entries) = self._open_apk_cached()?;
        let mut entries = (*cached_entries).clone();
        // Small compressed entries finish first, increasing the chance that
        // a hit cancels expensive inflates which have not started yet.
        entries.sort_by_key(|entry| entry.comp_size);
        if self.debug {
            self._log(&format!(
                "[APK] scan setup={:.2} us entries={}",
                t_start.elapsed().as_secs_f64() * 1_000_000.0,
                entries.len()
            ));
        }
        if entries.is_empty() {
            return Ok(None);
        }

        let (hit_name, hit_data) = if entries.len() == 1 && self.max_workers > 0 {
            // A thread pool cannot parallelize one item. Skipping it also lets
            // Deflate use the faster non-cancellable one-shot path.
            let mut scratch = Vec::new();
            let mut decompressor = libdeflater::Decompressor::new();
            let (ok, hit_name, hit_data) = _inflate_and_hit(
                &mm,
                &entries[0],
                &target_bytes,
                None,
                &mut scratch,
                &mut decompressor,
                &|msg| self._log(msg),
            );
            if ok {
                (hit_name, hit_data)
            } else {
                (None, None)
            }
        } else {
            let stop_event = Arc::new(AtomicBool::new(false));
            // Limit outstanding inflates even when the configured executor is
            // large; decompressed DEX buffers can consume substantial RAM.
            let cap = entries.len().min(6.max(self.max_workers.min(12)));
            let worker_count = cap.min(self.max_workers);
            let entries = Arc::new(entries);
            let work_queue = Arc::new(Mutex::new(0usize));
            let result = Arc::new(Mutex::new(None));
            let mut handles = Vec::with_capacity(worker_count);

            for _ in 0..worker_count {
                let mm = Arc::clone(&mm);
                let entries = Arc::clone(&entries);
                let work_queue = Arc::clone(&work_queue);
                let result = Arc::clone(&result);
                let stop_event = Arc::clone(&stop_event);
                let target_bytes = target_bytes.clone();
                let debug = self.debug;
                handles.push(thread::spawn(move || {
                    // Reused across entries so decoded pages stay warm.
                    let mut scratch = Vec::new();
                    let mut decompressor = libdeflater::Decompressor::new();
                    loop {
                    if stop_event.load(Ordering::SeqCst) {
                        return;
                    }
                    let index = {
                        let mut next = work_queue.lock().unwrap();
                        if *next >= entries.len() {
                            return;
                        }
                        let index = *next;
                        *next += 1;
                        index
                    };
                    let (ok, hit_name, hit_data) = _inflate_and_hit(
                        &mm,
                        &entries[index],
                        &target_bytes,
                        Some(&stop_event),
                        &mut scratch,
                        &mut decompressor,
                        &|msg| {
                            if debug {
                                eprintln!("{msg}");
                            }
                        },
                    );
                    if ok {
                        if let (Some(hit_name), Some(hit_data)) = (hit_name, hit_data) {
                            let mut result = result.lock().unwrap();
                            if result.is_none() {
                                *result = Some((hit_name, hit_data));
                            }
                        }
                        return;
                    }
                    }
                }));
            }
            for handle in handles {
                let _ = handle.join();
            }
            let result = result.lock().unwrap().take();
            match result {
                Some((hit_name, hit_data)) => (Some(hit_name), Some(hit_data)),
                None => (None, None),
            }
        };

        if self.debug {
            self._log(&format!(
                "[APK] getclass total={:.2} us",
                t_start.elapsed().as_secs_f64() * 1_000_000.0
            ));
        }
        Ok(hit_name.zip(hit_data))
    }

    /// List class descriptors as individual strings, preserving the row API.
    /// CLI consumers can use `for_each_class_chunk` to avoid collecting rows.
    pub fn list_classes(&self, prefix: Option<&str>) -> Result<Vec<String>, String> {
        if self.max_workers == 0 {
            return Err("Worker count must be greater than zero".to_owned());
        }
        let prefix = prefix.map(normalize_class_prefix).transpose()?;
        let prefix_bytes = prefix
            .as_deref()
            .filter(|prefix| prefix.is_ascii())
            .map(str::as_bytes);
        let mut rows = Vec::new();
        self._stream_dex_items(
            "class",
            |buf| {
                // Keep record boundaries instead of splitting serialized CLI
                // lines; the historical API does not validate descriptor syntax.
                let names = list_dex_classes(buf, prefix.as_deref(), prefix_bytes)?;
                let count = names.len();
                Ok((names.into_iter().map(String::into_bytes).collect(), count))
            },
            Some(&class_names_prefix_len),
            |bytes| {
                let name = String::from_utf8(bytes)
                    .map_err(|error| format!("invalid UTF-8 class name: {error}"))?;
                rows.push(name);
                Ok(())
            },
        )?;
        Ok(rows)
    }

    /// List defined method signatures in DEX declaration order.
    pub fn list_methods(
        &self,
        class: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Vec<String>, String> {
        Ok(self
            .list_method_chunks(class, filter)?
            .iter()
            .flat_map(|text| text.lines().map(str::to_owned))
            .collect())
    }

    pub(crate) fn list_method_chunks(
        &self,
        class: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Vec<String>, String> {
        self.list_method_bytes(class, filter).map(|chunks| {
            chunks
                .into_iter()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .collect()
        })
    }

    pub(crate) fn list_method_bytes(
        &self,
        class: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Vec<Vec<u8>>, String> {
        let class = class.map(normalize_class_descriptor).transpose()?;
        let filter = filter.map(str::to_lowercase);
        self._list_dex_items("method", |buf| {
            let (text, count) = render_dex_methods(buf, class.as_deref(), filter.as_deref())?;
            Ok((vec![text.into_bytes()], count))
        })
    }

    /// Streams per-DEX output in central-directory order through `emit`.
    ///
    /// Entries are inflated and rendered in parallel, but only one window of
    /// rendered buffers is retained at a time: a full list of every method in a
    /// 400 MB APK is hundreds of MB of text, and holding it all until the end
    /// dominated peak memory. Output order is unchanged (entry order), so the
    /// emitted bytes are identical.
    fn _stream_dex_items<F, E>(
        &self,
        kind: &str,
        list: F,
        need: Option<&(dyn Fn(&[u8]) -> Result<usize, String> + Sync)>,
        mut emit: E,
    ) -> Result<usize, String>
    where
        F: Fn(&[u8]) -> Result<(Vec<Vec<u8>>, usize), String> + Sync,
        E: FnMut(Vec<u8>) -> Result<(), String>,
    {
        if self.max_workers == 0 {
            return Err("Worker count must be greater than zero".to_owned());
        }

        let t_start = Instant::now();
        let (mm, entries) = self._open_apk_cached()?;
        if entries.is_empty() {
            return Ok(0);
        }

        let workers = entries.len().min(self.max_workers);
        let mut total_count;

        // Bounded reorder pipeline: workers inflate and render out of order,
        // the consumer emits in central-directory order and the producer side
        // stalls once `window` rendered buffers are waiting. No barriers, so
        // parallelism is preserved while retained text stays bounded.
        let window = workers.max(1);
        let state = Mutex::new(StreamState {
            slots: vec![None; entries.len()],
            next_emit: 0,
            live: workers,
            stop: false,
        });
        let ready = Condvar::new();
        let next = AtomicUsize::new(0);

        total_count = thread::scope(|scope| -> Result<usize, String> {
            for _ in 0..workers {
                scope.spawn(|| {
                    let _live = LiveGuard { state: &state, ready: &ready };
                    // Reused across entries: keeps the decompressed pages warm.
                    let mut inflate_buf = Vec::new();
                    let mut decompressor = libdeflater::Decompressor::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(entry) = entries.get(index) else {
                            break;
                        };
                        let mut inflate = |buf: &mut Vec<u8>| match need {
                            Some(need) => {
                                _inflate_dex_prefix_into(&mm, entry, buf, &mut decompressor, need)
                            }
                            None => {
                                _inflate_dex_into_with(&mm, entry, buf, &mut decompressor)
                            }
                        };
                        let result = inflate(&mut inflate_buf).and_then(|()| {
                            let mut items = Vec::new();
                            let mut count = 0;
                            let mut offsets = dex041_logical_offsets(&inflate_buf);
                            if offsets.len() <= 1 {
                                let (dex_items, dex_count) = list(&inflate_buf)?;
                                items.extend(dex_items);
                                count += dex_count;
                            } else {
                                // DEX 041 containers need every logical DEX in
                                // full; the prefix path cannot be used for them.
                                offsets.clear();
                                _inflate_dex_into_with(
                                    &mm,
                                    entry,
                                    &mut inflate_buf,
                                    &mut decompressor,
                                )?;
                                for (_, dex_buf) in
                                    iter_logical_dex_buffers(&entry.name, &inflate_buf)
                                {
                                    let (dex_items, dex_count) = list(&dex_buf)?;
                                    items.extend(dex_items);
                                    count += dex_count;
                                }
                            }
                            Ok((items, count))
                        });
                        let mut guard = state.lock().unwrap();
                        // The consumer is waiting for the lowest unfinished
                        // index and never blocks producers at that index, so
                        // this wait can always be released.
                        while index >= guard.next_emit + window && !guard.stop {
                            guard = ready.wait(guard).unwrap();
                        }
                        if guard.stop {
                            return;
                        }
                        guard.slots[index] = Some(result);
                        drop(guard);
                        ready.notify_all();
                    }
                });
            }

            let mut emitted = 0usize;
            for index in 0..entries.len() {
                let result = {
                    let mut guard = state.lock().unwrap();
                    while guard.slots[index].is_none() {
                        if guard.live == 0 {
                            break;
                        }
                        guard = ready.wait(guard).unwrap();
                    }
                    match guard.slots[index].take() {
                        Some(result) => {
                            guard.next_emit = index + 1;
                            ready.notify_all();
                            result
                        }
                        None => Err(format!(
                            "list{kind} worker did not return a result for '{}'",
                            entries[index].name
                        )),
                    }
                };
                let (dex_items, count) = match result {
                    Ok(value) => value,
                    Err(error) => {
                        // Release blocked producers before unwinding.
                        state.lock().unwrap().stop = true;
                        ready.notify_all();
                        return Err(error);
                    }
                };
                if self.debug {
                    self._log(&format!(
                        "[APK] '{}' {kind}_count={count}",
                        entries[index].name
                    ));
                }
                for item in dex_items {
                    if let Err(error) = emit(item) {
                        state.lock().unwrap().stop = true;
                        ready.notify_all();
                        return Err(error);
                    }
                }
                emitted += count;
            }
            Ok(emitted)
        })?;

        if self.debug {
            self._log(&format!(
                "[APK] list{kind} total={:.2} us count={total_count} workers={workers}",
                t_start.elapsed().as_secs_f64() * 1_000_000.0,
            ));
        }
        Ok(total_count)
    }

    fn _list_dex_items<F>(&self, kind: &str, list: F) -> Result<Vec<Vec<u8>>, String>
    where
        F: Fn(&[u8]) -> Result<(Vec<Vec<u8>>, usize), String> + Sync,
    {
        let mut items = Vec::new();
        self._stream_dex_items(kind, list, None, |chunk| {
            items.push(chunk);
            Ok(())
        })?;
        Ok(items)
    }

    /// Stream class names (one per line) in DEX declaration order.
    pub fn for_each_class_chunk<E>(&self, prefix: Option<&str>, mut emit: E) -> Result<usize, String>
    where
        E: FnMut(&[u8]) -> Result<(), String>,
    {
        let prefix = prefix.map(normalize_class_prefix).transpose()?;
        let prefix_bytes = prefix
            .as_deref()
            .filter(|prefix| prefix.is_ascii())
            .map(str::as_bytes);

        self._stream_dex_items(
            "class",
            |buf| {
                let mut names = Vec::new();
                let count = _write_classes(buf, prefix.as_deref(), prefix_bytes, &mut names)?;
                Ok((vec![names], count))
            },
            Some(&class_names_prefix_len),
            |chunk| emit(&chunk),
        )
    }

    /// Stream rendered method lines in DEX declaration order.
    pub fn for_each_method_chunk<E>(
        &self,
        class: Option<&str>,
        filter: Option<&str>,
        mut emit: E,
    ) -> Result<usize, String>
    where
        E: FnMut(&[u8]) -> Result<(), String>,
    {
        let class = class.map(normalize_class_descriptor).transpose()?;
        let filter = filter.map(str::to_lowercase);
        self._stream_dex_items(
            "method",
            |buf| {
                let (text, count) = render_dex_methods(buf, class.as_deref(), filter.as_deref())?;
                Ok((vec![text.into_bytes()], count))
            },
            None,
            |chunk| emit(&chunk),
        )
    }

    /// List string pool values as individual records, preserving the row API.
    /// CLI consumers can use `for_each_string_chunk` to avoid collecting rows.
    pub fn list_strings(&self, filter: Option<&str>) -> Result<Vec<String>, String> {
        let filter = filter.map(str::to_lowercase);
        let mut rows = Vec::new();
        self._stream_dex_items(
            "string",
            |buf| {
                // One record per value: a pool can hold strings with newlines,
                // and the row API must not reframe them as CLI lines.
                let values = list_dex_strings(buf, filter.as_deref())?;
                let count = values.len();
                Ok((values.into_iter().map(String::into_bytes).collect(), count))
            },
            // Every string is potentially needed, so entries inflate in full.
            None,
            |bytes| {
                let value = String::from_utf8(bytes)
                    .map_err(|error| format!("invalid UTF-8 string value: {error}"))?;
                rows.push(value);
                Ok(())
            },
        )?;
        Ok(rows)
    }

    /// Stream string values (one per line) in DEX table order.
    pub fn for_each_string_chunk<E>(&self, filter: Option<&str>, mut emit: E) -> Result<usize, String>
    where
        E: FnMut(&[u8]) -> Result<(), String>,
    {
        let filter = filter.map(str::to_lowercase);
        self._stream_dex_items(
            "string",
            |buf| {
                let mut out = Vec::new();
                let count = _write_strings(buf, filter.as_deref(), &mut out)?;
                Ok((vec![out], count))
            },
            None,
            |chunk| emit(&chunk),
        )
    }

    /// Stream individual string records in DEX table order.
    pub fn for_each_string_record<E>(
        &self,
        filter: Option<&str>,
        mut emit: E,
    ) -> Result<usize, String>
    where
        E: FnMut(String) -> Result<(), String>,
    {
        let filter = filter.map(str::to_lowercase);
        self._stream_dex_items(
            "string",
            |buf| {
                let values = list_dex_strings(buf, filter.as_deref())?;
                let count = values.len();
                Ok((values.into_iter().map(String::into_bytes).collect(), count))
            },
            None,
            |bytes| {
                let value = String::from_utf8(bytes)
                    .map_err(|error| format!("invalid UTF-8 string value: {error}"))?;
                emit(value)
            },
        )
    }

    pub fn for_each_findrefs(
        &self,
        find_type: &str,
        find: &FindRefInput,
    ) -> Vec<(String, Vec<String>)> {
        self.try_for_each_findrefs(
            find_type,
            find,
            crate::asc_client::asc_handler::FindRefsDisplayOptions::default(),
        )
        .unwrap_or_default()
    }

    pub fn try_for_each_findrefs(
        &self,
        find_type: &str,
        find: &FindRefInput,
        display: crate::asc_client::asc_handler::FindRefsDisplayOptions,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        let no_match = display.no_match;
        let records = self.try_for_each_findrefs_records(find_type, find, display)?;
        Ok(records
            .into_iter()
            .map(|(dex_name, recs)| {
                let lines = recs
                    .into_iter()
                    .map(|record| record.format_line(no_match))
                    .collect();
                (dex_name, lines)
            })
            .collect())
    }

    pub fn try_for_each_findrefs_records(
        &self,
        find_type: &str,
        find: &FindRefInput,
        display: crate::asc_client::asc_handler::FindRefsDisplayOptions,
    ) -> Result<Vec<(String, Vec<crate::asc_client::asc_handler::FindRefJsonRecord>)>, String> {
        let t_start = Instant::now();
        let (apk_buf, cached_entries) = self._open_apk_cached()?;
        let mut entries = (*cached_entries).clone();
        entries.sort_by_key(|entry| {
            std::cmp::Reverse(entry.comp_size as u64 + entry.uncomp_size as u64 * 2 / 3)
        });
        if entries.is_empty() || self.max_workers == 0 {
            return Ok(Vec::new());
        }

        let entries = Arc::new(entries);
        let work_queue = Arc::new(Mutex::new(0usize));
        let find = Arc::new(find.clone());
        let display = Arc::new(display);
        let workers = entries.len().min(self.max_workers);
        let mut handles = Vec::with_capacity(workers);

        for _ in 1..workers {
            let apk_buf = Arc::clone(&apk_buf);
            let entries = Arc::clone(&entries);
            let work_queue = Arc::clone(&work_queue);
            let find_type = find_type.to_owned();
            let find = Arc::clone(&find);
            let display = Arc::clone(&display);
            handles.push(thread::spawn(move || {
                let mut results = Vec::new();
                // One warm decompression buffer per worker, reused per entry.
                let mut inflate_buf = Vec::new();
                let mut decompressor = libdeflater::Decompressor::new();
                loop {
                    let index = {
                        let mut next = work_queue.lock().unwrap();
                        if *next >= entries.len() {
                            break;
                        }
                        let index = *next;
                        *next += 1;
                        index
                    };
                    if let Ok(result) =
                        crate::asc_client::apk::worker::_findrefs_worker_records_from_buf_into(
                            &apk_buf,
                            &entries[index],
                            &find_type,
                            &find,
                            true,
                            &display,
                            &mut inflate_buf,
                            &mut decompressor,
                        )
                    {
                        results.push(result);
                    }
                }
                results
            }));
        }

        let mut final_results = Vec::new();
        let mut inflate_buf = Vec::new();
        let mut decompressor = libdeflater::Decompressor::new();
        loop {
            let index = {
                let mut next = work_queue.lock().unwrap();
                if *next >= entries.len() {
                    break;
                }
                let index = *next;
                *next += 1;
                index
            };
            if let Ok(result) =
                crate::asc_client::apk::worker::_findrefs_worker_records_from_buf_into(
                    &apk_buf,
                    &entries[index],
                    find_type,
                    &find,
                    true,
                    &display,
                    &mut inflate_buf,
                    &mut decompressor,
                )
            {
                final_results.push(result);
            }
        }
        for handle in handles {
            if let Ok(mut results) = handle.join() {
                final_results.append(&mut results);
            }
        }

        // Findrefs is intentionally streamed in completion order in Python.
        // The Rust CLI consumes this Vec after workers complete, so retain its
        // established deterministic name ordering.
        final_results.sort_by(|left, right| left.0.cmp(&right.0));
        if self.debug {
            for (dex_name, _records, inflate_us, process_us, pid) in &final_results {
                self._log(&format!(
                    "[APK] [P{pid}] '{dex_name}' inflate={inflate_us:.2} us process={process_us:.2} us"
                ));
            }
            self._log(&format!(
                "[APK] for_each_findrefs total={:.2} us count={} workers={}",
                t_start.elapsed().as_secs_f64() * 1_000_000.0,
                entries.len(),
                self.max_workers,
            ));
        }
        Ok(final_results
            .into_iter()
            .map(|(dex_name, records, _inflate_us, _process_us, _pid)| (dex_name, records))
            .collect())
    }

    pub fn try_get_method(
        &self,
        dalvik_class: &str,
        method_name: &str,
        descriptor: Option<&str>,
    ) -> Result<(String, MethodDecompileOutput), String> {
        let Some((dex_name, dex_buf)) = self.try_get_class_dex(dalvik_class)? else {
            return Err(format!("Class {dalvik_class} not found in APK."));
        };
        let resources = self.resource_resolver();
        let asc = crate::asc_client::asc_handler::AscHandler::new(self.debug);
        let Some(output) =
            asc.getmethod_with_resources(&dex_buf, dalvik_class, method_name, descriptor, resources)?
        else {
            return Err(format!("Class {dalvik_class} not found in APK."));
        };
        if output.matched_methods.is_empty() {
            let query_desc = match descriptor {
                Some(desc) => format!("{method_name}{desc}"),
                None => method_name.to_owned(),
            };
            let preview: Vec<&str> = output
                .available_methods
                .iter()
                .take(15)
                .map(String::as_str)
                .collect();
            let suffix = if output.available_methods.len() > preview.len() {
                format!(", ... ({} total)", output.available_methods.len())
            } else {
                String::new()
            };
            let hint = if preview.is_empty() {
                "Class defines no methods.".to_owned()
            } else {
                format!("Available methods: {}{suffix}", preview.join(", "))
            };
            return Err(format!(
                "Method '{query_desc}' not found in {dalvik_class}. {hint}"
            ));
        }
        Ok((dex_name, output))
    }

    /// Build a bounded multi-DEX call graph starting from `(dalvik_class, method_name)`
    /// (with optional descriptor disambiguation).
    pub fn try_callgraph(
        &self,
        dalvik_class: &str,
        method_name: &str,
        descriptor: Option<&str>,
        direction: CallDirection,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<CallGraph, String> {
        use std::collections::{BTreeMap, HashMap, HashSet};

        if self.max_workers == 0 {
            return Err("Worker count must be greater than zero".to_owned());
        }
        if max_nodes == 0 {
            return Err("max-nodes must be greater than zero".to_owned());
        }

        let Some((root_dex_name, root_dex_buf)) = self.try_get_class_dex(dalvik_class)? else {
            return Err(format!("Class {dalvik_class} not found in APK."));
        };
        let (root_keys, available_methods) =
            resolve_class_methods_in_dex(&root_dex_buf, dalvik_class, method_name, descriptor)?;
        if root_keys.is_empty() {
            let query_desc = match descriptor {
                Some(desc) => format!("{method_name}{desc}"),
                None => method_name.to_owned(),
            };
            let preview: Vec<&str> = available_methods
                .iter()
                .take(15)
                .map(String::as_str)
                .collect();
            let suffix = if available_methods.len() > preview.len() {
                format!(", ... ({} total)", available_methods.len())
            } else {
                String::new()
            };
            let hint = if preview.is_empty() {
                "Class defines no methods.".to_owned()
            } else {
                format!("Available methods: {}{suffix}", preview.join(", "))
            };
            return Err(format!(
                "Method '{query_desc}' not found in {dalvik_class}. {hint}"
            ));
        }

        let mut nodes_by_key: HashMap<MethodKey, CallGraphNode> = HashMap::new();
        let mut roots = Vec::new();
        let mut frontier: HashSet<MethodKey> = HashSet::new();
        let mut truncated = false;

        for key in root_keys {
            if nodes_by_key.len() >= max_nodes {
                truncated = true;
                break;
            }
            let sig = key.signature();
            roots.push(sig.clone());
            nodes_by_key.insert(
                key.clone(),
                CallGraphNode {
                    id: sig,
                    class: key.class.clone(),
                    name: key.name.clone(),
                    descriptor: key.descriptor.clone(),
                    depth: 0,
                    dex: Some(root_dex_name.clone()),
                    external: false,
                },
            );
            frontier.insert(key);
        }

        let mut edges: Vec<CallGraphEdge> = Vec::new();
        let mut seen_edges: HashSet<(String, String)> = HashSet::new();

        let (mm, cached_entries) = self._open_apk_cached()?;
        let entries: Vec<DexEntry> = (*cached_entries).clone();

        for depth in 0..max_depth {
            if frontier.is_empty() {
                break;
            }
            let mut next_frontier: HashSet<MethodKey> = HashSet::new();

            match direction {
                CallDirection::Callees => {
                    let wanted_classes: HashSet<String> =
                        frontier.iter().map(|k| k.class.clone()).collect();
                    let per_entry = self._scan_entries_for_callees(
                        &mm,
                        &entries,
                        &wanted_classes,
                        &frontier,
                    )?;
                    let mut found_in_dex: BTreeMap<MethodKey, (String, Vec<MethodKey>)> =
                        BTreeMap::new();
                    for (dex_name, caller_key, callees) in per_entry {
                        found_in_dex
                            .entry(caller_key)
                            .or_insert_with(|| (dex_name, callees));
                    }

                    for key in &frontier {
                        if !found_in_dex.contains_key(key)
                            && let Some(node) = nodes_by_key.get_mut(key)
                            && node.dex.is_none()
                        {
                            node.external = true;
                        }
                    }

                    for (caller_key, (dex_name, callees)) in found_in_dex {
                        if let Some(node) = nodes_by_key.get_mut(&caller_key) {
                            node.dex = Some(dex_name);
                            node.external = false;
                        }
                        let from_sig = caller_key.signature();
                        for callee_key in callees {
                            let to_sig = callee_key.signature();
                            if let Some(existing) = nodes_by_key.get(&callee_key) {
                                let is_cycle = callee_key == caller_key || existing.depth <= depth;
                                if seen_edges.insert((from_sig.clone(), to_sig.clone())) {
                                    edges.push(CallGraphEdge {
                                        from: from_sig.clone(),
                                        to: to_sig,
                                        depth: depth + 1,
                                        cycle: is_cycle,
                                    });
                                }
                            } else if nodes_by_key.len() >= max_nodes {
                                truncated = true;
                            } else {
                                nodes_by_key.insert(
                                    callee_key.clone(),
                                    CallGraphNode {
                                        id: to_sig.clone(),
                                        class: callee_key.class.clone(),
                                        name: callee_key.name.clone(),
                                        descriptor: callee_key.descriptor.clone(),
                                        depth: depth + 1,
                                        dex: None,
                                        external: false,
                                    },
                                );
                                if seen_edges.insert((from_sig.clone(), to_sig.clone())) {
                                    edges.push(CallGraphEdge {
                                        from: from_sig.clone(),
                                        to: to_sig,
                                        depth: depth + 1,
                                        cycle: false,
                                    });
                                }
                                next_frontier.insert(callee_key);
                            }
                        }
                    }
                }
                CallDirection::Callers => {
                    let mut hits = self._scan_entries_for_callers(&mm, &entries, &frontier)?;
                    hits.sort();
                    for (dex_name, caller_key, callee_key) in hits {
                        let from_sig = caller_key.signature();
                        let to_sig = callee_key.signature();
                        if let Some(existing) = nodes_by_key.get(&caller_key) {
                            let is_cycle = caller_key == callee_key || existing.depth <= depth;
                            if seen_edges.insert((from_sig.clone(), to_sig.clone())) {
                                edges.push(CallGraphEdge {
                                    from: from_sig,
                                    to: to_sig,
                                    depth: depth + 1,
                                    cycle: is_cycle,
                                });
                            }
                        } else if nodes_by_key.len() >= max_nodes {
                            truncated = true;
                        } else {
                            nodes_by_key.insert(
                                caller_key.clone(),
                                CallGraphNode {
                                    id: from_sig.clone(),
                                    class: caller_key.class.clone(),
                                    name: caller_key.name.clone(),
                                    descriptor: caller_key.descriptor.clone(),
                                    depth: depth + 1,
                                    dex: Some(dex_name),
                                    external: false,
                                },
                            );
                            if seen_edges.insert((from_sig.clone(), to_sig.clone())) {
                                edges.push(CallGraphEdge {
                                    from: from_sig,
                                    to: to_sig,
                                    depth: depth + 1,
                                    cycle: false,
                                });
                            }
                            next_frontier.insert(caller_key);
                        }
                    }
                }
            }

            frontier = next_frontier;
        }

        // Resolve defining DEX vs external status for leaf callees at max_depth.
        if direction == CallDirection::Callees && !frontier.is_empty() {
            let leaf_classes: HashSet<String> = frontier
                .iter()
                .filter(|k| nodes_by_key.get(*k).is_some_and(|n| n.dex.is_none()))
                .map(|k| k.class.clone())
                .collect();
            if !leaf_classes.is_empty() {
                let class_dex_map =
                    self._locate_classes_in_entries(&mm, &entries, &leaf_classes)?;
                for key in &frontier {
                    if let Some(node) = nodes_by_key.get_mut(key)
                        && node.dex.is_none()
                    {
                        if let Some(dex_name) = class_dex_map.get(&key.class) {
                            node.dex = Some(dex_name.clone());
                            node.external = false;
                        } else {
                            node.external = true;
                        }
                    }
                }
            }
        }

        let mut nodes: Vec<CallGraphNode> = nodes_by_key.into_values().collect();
        nodes.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        edges.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.from.cmp(&b.from))
                .then_with(|| a.to.cmp(&b.to))
        });

        Ok(CallGraph {
            direction,
            max_depth,
            max_nodes,
            truncated,
            roots,
            nodes,
            edges,
        })
    }

    fn _locate_classes_in_entries(
        &self,
        mm: &[u8],
        entries: &[DexEntry],
        wanted_classes: &std::collections::HashSet<String>,
    ) -> Result<std::collections::HashMap<String, String>, String> {
        use std::collections::HashMap;
        let workers = entries.len().min(self.max_workers.max(1));
        let next = AtomicUsize::new(0);
        let maps: Vec<HashMap<String, String>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = HashMap::new();
                    let mut scratch = Vec::new();
                    let mut decompressor = libdeflater::Decompressor::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(entry) = entries.get(idx) else {
                            break;
                        };
                        if _inflate_dex_prefix_into(
                            mm,
                            entry,
                            &mut scratch,
                            &mut decompressor,
                            class_names_prefix_len,
                        )
                        .is_err()
                        {
                            continue;
                        }
                        if dex041_logical_offsets(&scratch).len() <= 1 {
                            if let Ok(names) = list_dex_classes(&scratch, None, None) {
                                for name in names {
                                    if wanted_classes.contains(&name) {
                                        local.entry(name).or_insert_with(|| entry.name.clone());
                                    }
                                }
                            }
                        } else if _inflate_dex_into_with(mm, entry, &mut scratch, &mut decompressor)
                            .is_ok()
                        {
                            for (dex_name, dex_buf) in
                                iter_logical_dex_buffers(&entry.name, &scratch)
                            {
                                if let Ok(names) = list_dex_classes(&dex_buf, None, None) {
                                    for name in names {
                                        if wanted_classes.contains(&name) {
                                            local.entry(name).or_insert_with(|| dex_name.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        let mut combined = HashMap::new();
        for map in maps {
            for (k, v) in map {
                combined.entry(k).or_insert(v);
            }
        }
        Ok(combined)
    }

    fn _scan_entries_for_callees(
        &self,
        mm: &[u8],
        entries: &[DexEntry],
        wanted_classes: &std::collections::HashSet<String>,
        frontier: &std::collections::HashSet<MethodKey>,
    ) -> Result<Vec<(String, MethodKey, Vec<MethodKey>)>, String> {
        let workers = entries.len().min(self.max_workers.max(1));
        let next = AtomicUsize::new(0);
        let groups: Vec<Vec<(String, MethodKey, Vec<MethodKey>)>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    let mut scratch = Vec::new();
                    let mut decompressor = libdeflater::Decompressor::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(entry) = entries.get(idx) else {
                            break;
                        };
                        if _inflate_dex_prefix_into(
                            mm,
                            entry,
                            &mut scratch,
                            &mut decompressor,
                            class_names_prefix_len,
                        )
                        .is_err()
                        {
                            continue;
                        }
                        let is_container = dex041_logical_offsets(&scratch).len() > 1;
                        let has_match = if !is_container {
                            list_dex_classes(&scratch, None, None)
                                .map(|names| names.iter().any(|n| wanted_classes.contains(n)))
                                .unwrap_or(false)
                        } else {
                            true
                        };
                        if !has_match {
                            continue;
                        }
                        if _inflate_dex_into_with(mm, entry, &mut scratch, &mut decompressor)
                            .is_err()
                        {
                            continue;
                        }
                        if !is_container {
                            if let Ok(found) = extract_callees_from_dex(&scratch, frontier) {
                                for (caller, callees) in found {
                                    local.push((entry.name.clone(), caller, callees));
                                }
                            }
                        } else {
                            for (dex_name, dex_buf) in
                                iter_logical_dex_buffers(&entry.name, &scratch)
                            {
                                if let Ok(found) = extract_callees_from_dex(&dex_buf, frontier) {
                                    for (caller, callees) in found {
                                        local.push((dex_name.clone(), caller, callees));
                                    }
                                }
                            }
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        let mut out = Vec::new();
        for mut group in groups {
            out.append(&mut group);
        }
        Ok(out)
    }

    fn _scan_entries_for_callers(
        &self,
        mm: &[u8],
        entries: &[DexEntry],
        frontier: &std::collections::HashSet<MethodKey>,
    ) -> Result<Vec<(String, MethodKey, MethodKey)>, String> {
        let workers = entries.len().min(self.max_workers.max(1));
        let next = AtomicUsize::new(0);
        let groups: Vec<Vec<(String, MethodKey, MethodKey)>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    let mut scratch = Vec::new();
                    let mut decompressor = libdeflater::Decompressor::new();
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(entry) = entries.get(idx) else {
                            break;
                        };
                        if _inflate_dex_into_with(mm, entry, &mut scratch, &mut decompressor)
                            .is_err()
                        {
                            continue;
                        }
                        if dex041_logical_offsets(&scratch).len() <= 1 {
                            if let Ok(pairs) =
                                extract_callers_from_dex(&scratch, &entry.name, frontier)
                            {
                                for (caller, callee) in pairs {
                                    local.push((entry.name.clone(), caller, callee));
                                }
                            }
                        } else {
                            for (dex_name, dex_buf) in
                                iter_logical_dex_buffers(&entry.name, &scratch)
                            {
                                if let Ok(pairs) =
                                    extract_callers_from_dex(&dex_buf, &dex_name, frontier)
                                {
                                    for (caller, callee) in pairs {
                                        local.push((dex_name.clone(), caller, callee));
                                    }
                                }
                            }
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        let mut out = Vec::new();
        for mut group in groups {
            out.append(&mut group);
        }
        Ok(out)
    }

    pub fn try_get_classes_batch(
        &self,
        dalvik_classes: &[String],
        include_metadata: bool,
    ) -> Result<BatchClassResult, String> {
        let full = self.try_get_classes_batch_full(dalvik_classes, include_metadata)?;
        Ok(full
            .into_iter()
            .map(|(cls, entry)| {
                (
                    cls,
                    entry.map(|(dex, src, members, _resources)| (dex, src, members)),
                )
            })
            .collect())
    }

    pub fn try_get_classes_batch_full(
        &self,
        dalvik_classes: &[String],
        include_metadata: bool,
    ) -> Result<BatchClassResultFull, String> {
        use std::collections::{HashMap, HashSet};
        if dalvik_classes.is_empty() {
            return Ok(Vec::new());
        }
        let resources = self.resource_resolver();
        if dalvik_classes.len() == 1 {
            let cls = &dalvik_classes[0];
            let Some((dex_name, dex_buf)) = self.try_get_class_dex(cls)? else {
                return Ok(vec![(cls.clone(), None)]);
            };
            let asc = crate::asc_client::asc_handler::AscHandler::new(self.debug);
            let (source, refs, res_refs) = if include_metadata {
                asc.getclass_with_full_metadata(&dex_buf, cls, resources)
            } else {
                (
                    asc.getclass_with_resources(&dex_buf, cls, resources),
                    Vec::new(),
                    Vec::new(),
                )
            };
            return Ok(vec![(cls.clone(), Some((dex_name, source, refs, res_refs)))]);
        }

        let (mm, cached_entries) = self._open_apk_cached()?;
        let mut entries = (*cached_entries).clone();
        entries.sort_by_key(|entry| entry.comp_size);
        if entries.is_empty() {
            return Ok(dalvik_classes
                .iter()
                .map(|c| (c.clone(), None))
                .collect());
        }

        let target_set: HashSet<&str> = dalvik_classes.iter().map(String::as_str).collect();
        let mut remaining: HashSet<String> = dalvik_classes.iter().cloned().collect();
        let mut decompiled_map: HashMap<String, BatchClassEntryFull> =
            HashMap::with_capacity(target_set.len());

        let mut scratch = Vec::new();
        let mut decompressor = libdeflater::Decompressor::new();
        let worker_count = self.max_workers.max(1);

        for entry in &entries {
            if remaining.is_empty() {
                break;
            }
            if _inflate_dex_prefix_into(
                &mm,
                entry,
                &mut scratch,
                &mut decompressor,
                class_names_prefix_len,
            )
            .is_err()
            {
                continue;
            }
            let offsets = dex041_logical_offsets(&scratch);
            let has_match = if offsets.len() <= 1 {
                list_dex_classes(&scratch, None, None)
                    .map(|names| names.iter().any(|n| remaining.contains(n.as_str())))
                    .unwrap_or(false)
            } else {
                true
            };
            if !has_match {
                continue;
            }
            if _inflate_dex_into_with(&mm, entry, &mut scratch, &mut decompressor).is_err() {
                continue;
            }
            for (dex_name, dex_buf) in
                into_logical_dex_buffers(&entry.name, std::mem::take(&mut scratch))
            {
                if remaining.is_empty() {
                    break;
                }
                let Ok(names) = list_dex_classes(&dex_buf, None, None) else {
                    continue;
                };
                let mut matched_in_dex = Vec::new();
                for name in names {
                    if remaining.remove(&name) {
                        matched_in_dex.push(name);
                    }
                }
                if matched_in_dex.is_empty() {
                    continue;
                }
                let arc_bytes: Arc<[u8]> = Arc::from(dex_buf);
                let Ok(decompiler) =
                    radguard::Decompiler::parse_owned(Arc::clone(&arc_bytes)).map(|d| {
                        d.with_debug(self.debug)
                            .with_optional_resource_resolver(resources.clone())
                    })
                else {
                    let asc = crate::asc_client::asc_handler::AscHandler::new(self.debug);
                    for cls in matched_in_dex {
                        let (src, refs, res_refs) = if include_metadata {
                            asc.getclass_with_full_metadata(&arc_bytes, &cls, resources.clone())
                        } else {
                            (
                                asc.getclass_with_resources(&arc_bytes, &cls, resources.clone()),
                                Vec::new(),
                                Vec::new(),
                            )
                        };
                        decompiled_map.insert(cls, (dex_name.clone(), src, refs, res_refs));
                    }
                    continue;
                };
                let pool_size = worker_count.min(matched_in_dex.len());
                if pool_size <= 1 {
                    let asc = crate::asc_client::asc_handler::AscHandler::new(self.debug);
                    for cls in matched_in_dex {
                        let (src, mut refs, mut res_refs) = asc.getclass_from_decompiler_full(
                            &decompiler,
                            &arc_bytes,
                            &cls,
                            resources.clone(),
                        );
                        if !include_metadata {
                            refs.clear();
                            res_refs.clear();
                        }
                        decompiled_map.insert(cls, (dex_name.clone(), src, refs, res_refs));
                    }
                } else {
                    let chunk_size = matched_in_dex.len().div_ceil(pool_size);
                    let debug = self.debug;
                    let res_ref = &resources;
                    let chunk_results: Vec<Vec<BatchClassEntryFull>> = thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(pool_size);
                        for chunk in matched_in_dex.chunks(chunk_size) {
                            let decompiler = &decompiler;
                            let arc_bytes = &arc_bytes;
                            handles.push(scope.spawn(move || {
                                let asc = crate::asc_client::asc_handler::AscHandler::new(debug);
                                chunk
                                    .iter()
                                    .map(|cls| {
                                        let (src, mut refs, mut res_refs) = asc
                                            .getclass_from_decompiler_full(
                                                decompiler,
                                                arc_bytes,
                                                cls,
                                                res_ref.clone(),
                                            );
                                        if !include_metadata {
                                            refs.clear();
                                            res_refs.clear();
                                        }
                                        (cls.clone(), src, refs, res_refs)
                                    })
                                    .collect()
                            }));
                        }
                        handles
                            .into_iter()
                            .filter_map(|h| h.join().ok())
                            .collect()
                    });
                    for group in chunk_results {
                        for (cls, src, refs, res_refs) in group {
                            decompiled_map.insert(cls, (dex_name.clone(), src, refs, res_refs));
                        }
                    }
                }
            }
        }

        Ok(dalvik_classes
            .iter()
            .map(|cls| (cls.clone(), decompiled_map.get(cls).cloned()))
            .collect())
    }
}
