use pgplanvet_core::{analyze_explain_json, to_sarif_json, Severity};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

fn print_usage() {
    eprintln!(
        "pgplanvet v{} - PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) Query Plan Auditor\n\
         Usage: pgplanvet [--format text|json|sarif] [--sarif-out <file>] [--fail-on error|warning|none] [<plan.json>|-]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut format = "text".to_string();
    let mut fail_on = "error".to_string();
    let mut sarif_out: Option<String> = None;
    let mut file_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "-V" | "--version" => {
                println!("pgplanvet {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].clone();
                i += 2;
            }
            "--fail-on" if i + 1 < args.len() => {
                fail_on = args[i + 1].clone();
                i += 2;
            }
            "--sarif-out" if i + 1 < args.len() => {
                sarif_out = Some(args[i + 1].clone());
                i += 2;
            }
            other if other.starts_with('-') && other != "-" => {
                eprintln!("Unknown flag: {other}");
                print_usage();
                process::exit(2);
            }
            path => {
                file_arg = Some(path.to_string());
                i += 1;
            }
        }
    }

    let (uri, raw) = match file_arg.as_deref() {
        None | Some("-") => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("Failed reading stdin: {e}");
                process::exit(2);
            }
            ("stdin.explain.json".to_string(), buf)
        }
        Some(p) => match fs::read_to_string(p) {
            Ok(s) => (p.to_string(), s),
            Err(e) => {
                eprintln!("Failed reading '{p}': {e}");
                process::exit(2);
            }
        },
    };

    let report = match analyze_explain_json(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("pgplanvet parse error: {e}");
            process::exit(2);
        }
    };

    match format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        "sarif" => {
            let sarif = to_sarif_json(&report, &uri);
            println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
        }
        _ => {
            println!(
                "pgplanvet v{} | nodes={} | exec={:.2}ms | cache_hit={:.1}% | hit={:.2}MB read={:.2}MB spill={:.2}MB",
                report.engine_version,
                report.summary.node_count,
                report.summary.execution_time_ms.unwrap_or(0.0),
                report.summary.buffer_cache_hit_ratio_pct,
                report.summary.shared_hit_mb,
                report.summary.shared_read_mb,
                report.summary.temp_spill_mb
            );
            if report.findings.is_empty() {
                println!("No execution hazards detected (PV001-PV010 clean).");
            } else {
                for f in &report.findings {
                    let sev = match f.severity {
                        Severity::Error => "ERROR",
                        Severity::Warning => "WARN ",
                        Severity::Info => "INFO ",
                    };
                    println!("[{sev}] {} ({}) - {}", f.rule_id, f.node_path, f.message);
                    println!("        fix: {}", f.remediation);
                }
            }
        }
    }

    if let Some(ref out_path) = sarif_out {
        let sarif = to_sarif_json(&report, &uri);
        let serialized = serde_json::to_string_pretty(&sarif).unwrap();
        if let Err(e) = fs::write(out_path, format!("{serialized}\n")) {
            eprintln!("Failed writing SARIF output to '{out_path}': {e}");
            process::exit(2);
        }
    }

    let should_fail = match fail_on.as_str() {
        "none" => false,
        "warning" => report.summary.error_count > 0 || report.summary.warning_count > 0,
        _ => report.summary.error_count > 0,
    };
    if should_fail {
        process::exit(1);
    }
}
