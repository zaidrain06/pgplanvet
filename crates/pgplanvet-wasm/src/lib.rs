use pgplanvet_core::{analyze_explain_json, diff_explain_json, diff_to_sarif_json, to_sarif_json};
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

/// # Safety
/// `base_ptr` and `cand_ptr` must point to valid UTF-8 bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn wasm_diff(
    base_ptr: *const u8,
    base_len: usize,
    cand_ptr: *const u8,
    cand_len: usize,
) -> *mut u8 {
    let b_slice = if base_ptr.is_null() || base_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(base_ptr, base_len)
    };
    let c_slice = if cand_ptr.is_null() || cand_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(cand_ptr, cand_len)
    };
    let payload = match (std::str::from_utf8(b_slice), std::str::from_utf8(c_slice)) {
        (Ok(b_txt), Ok(c_txt)) => match diff_explain_json(b_txt, c_txt) {
            Ok(rep) => serde_json::json!({
                "ok": true,
                "report": rep,
                "sarif": diff_to_sarif_json(&rep, "candidate.explain.json")
            }),
            Err(e) => serde_json::json!({ "ok": false, "error": e }),
        },
        _ => serde_json::json!({ "ok": false, "error": "Invalid UTF-8 input" }),
    };
    let mut json = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    LAST_OUT_LEN.store(json.len(), Ordering::Relaxed);
    LAST_OUT_CAP.store(json.capacity(), Ordering::Relaxed);
    let out_ptr = json.as_mut_ptr();
    std::mem::forget(json);
    out_ptr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_ffi_alloc_analyze_and_free_roundtrip() {
        let sample = br#"[{"Plan":{"Node Type":"Gather","Workers Planned":4,"Workers Launched":1,"Plan Rows":500,"Actual Rows":500,"Actual Loops":1,"Actual Total Time":42.0},"JIT":{"Functions":18,"Timing":{"Optimization":19.0,"Emission":9.0,"Total":31.0}},"Execution Time":45.0}]"#;
        unsafe {
            let in_ptr = wasm_alloc(sample.len());
            std::ptr::copy_nonoverlapping(sample.as_ptr(), in_ptr, sample.len());
            let out_ptr = wasm_analyze(in_ptr, sample.len(), 1);
            wasm_free(in_ptr, sample.len());

            let out_len = wasm_last_len();
            let out_cap = wasm_last_cap();
            let bytes = std::slice::from_raw_parts(out_ptr, out_len);
            let parsed: serde_json::Value = serde_json::from_slice(bytes).expect("valid wasm json");
            wasm_free(out_ptr, out_cap);

            assert_eq!(parsed["ok"], true);
            let findings = parsed["report"]["findings"].as_array().unwrap();
            assert!(findings.iter().any(|f| f["rule_id"] == "PV009"));
            assert!(findings.iter().any(|f| f["rule_id"] == "PV010"));
            assert_eq!(parsed["sarif"]["version"], "2.1.0");
        }
    }
}
