use pgplanvet_core::{analyze_explain_json, to_sarif_json};
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

static LAST_OUT_LEN: AtomicUsize = AtomicUsize::new(0);
static LAST_OUT_CAP: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// Must only be called with a pointer and capacity previously returned by `wasm_alloc` or `wasm_analyze`.
#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

#[no_mangle]
pub extern "C" fn wasm_last_len() -> usize {
    LAST_OUT_LEN.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn wasm_last_cap() -> usize {
    LAST_OUT_CAP.load(Ordering::Relaxed)
}

/// # Safety
/// `ptr` must point to `len` valid UTF-8 bytes allocated in WASM linear memory via `wasm_alloc`.
#[no_mangle]
pub unsafe extern "C" fn wasm_analyze(ptr: *const u8, len: usize, emit_sarif: u32) -> *mut u8 {
    let bytes = if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    };
    let payload = match std::str::from_utf8(bytes) {
        Ok(text) => match analyze_explain_json(text) {
            Ok(report) => {
                if emit_sarif != 0 {
                    serde_json::json!({
                        "ok": true,
                        "report": report,
                        "sarif": to_sarif_json(&report, "playground.explain.json")
                    })
                } else {
                    serde_json::json!({ "ok": true, "report": report })
                }
            }
            Err(err) => serde_json::json!({ "ok": false, "error": err }),
        },
        Err(e) => serde_json::json!({ "ok": false, "error": format!("Invalid UTF-8: {e}") }),
    };
    let mut json = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    LAST_OUT_LEN.store(json.len(), Ordering::Relaxed);
    LAST_OUT_CAP.store(json.capacity(), Ordering::Relaxed);
    let out_ptr = json.as_mut_ptr();
    std::mem::forget(json);
    out_ptr
}
