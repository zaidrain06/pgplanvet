use std::process::Command;

#[test]
fn cli_passes_healthy_fixture_and_emits_sarif_file() {
    let bin = env!("CARGO_BIN_EXE_pgplanvet");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let healthy = root.join("fixtures/healthy_partitioned_explain.json");
    let sarif_tmp = std::env::temp_dir().join("pgplanvet_cli_test.sarif");

    let out = Command::new(bin)
        .arg("--sarif-out")
        .arg(&sarif_tmp)
        .arg(&healthy)
        .output()
        .expect("run pgplanvet");

    assert!(out.status.success(), "healthy fixture should exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PV001-PV010 clean"));

    let sarif_raw = std::fs::read_to_string(&sarif_tmp).expect("sarif written");
    let _ = std::fs::remove_file(&sarif_tmp);
    assert!(sarif_raw.contains("\"PV010\""));
}

#[test]
fn cli_exits_nonzero_on_incident_fixture_by_default() {
    let bin = env!("CARGO_BIN_EXE_pgplanvet");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let incident = root.join("fixtures/checkout_incident_explain.json");

    let out = Command::new(bin)
        .arg(&incident)
        .output()
        .expect("run pgplanvet on incident");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cli_diff_catches_regression_between_healthy_and_incident_plans() {
    let bin = env!("CARGO_BIN_EXE_pgplanvet");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let healthy = root.join("fixtures/healthy_partitioned_explain.json");
    let incident = root.join("fixtures/checkout_incident_explain.json");
    let sarif_tmp = std::env::temp_dir().join("pgplanvet_diff_test.sarif");

    let out = Command::new(bin)
        .args([
            "diff",
            "--sarif-out",
            sarif_tmp.to_str().unwrap(),
            healthy.to_str().unwrap(),
            incident.to_str().unwrap(),
        ])
        .output()
        .expect("run pgplanvet diff");
    assert_eq!(out.status.code(), Some(1));
    let _ = std::fs::remove_file(&sarif_tmp);

    // Same plan vs itself must exit 0 cleanly
    let clean = Command::new(bin)
        .args(["diff", healthy.to_str().unwrap(), healthy.to_str().unwrap()])
        .output()
        .expect("run pgplanvet diff clean");
    assert!(clean.status.success());
}
