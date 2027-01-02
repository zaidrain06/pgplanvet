//! Query Plan Regression Diff Engine (`pgplanvet diff <baseline.json> <candidate.json>`).
//! Compares two captured PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plans to gate
//! index-to-seq-scan access regressions, newly introduced external disk spills, execution/cost blowups,
//! buffer read amplification, and newly introduced PV001-PV010 hazards.

use crate::{analyze_explain_json, AnalysisReport, NormalizedNode, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRegression {
    pub rule_id: String,
    pub severity: Severity,
    pub relation: Option<String>,
    pub title: String,
    pub message: String,
    pub remediation: String,
    pub baseline_metric: f64,
    pub candidate_metric: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanDiffReport {
    pub engine_version: String,
    pub has_regressions: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub baseline_exec_ms: Option<f64>,
    pub candidate_exec_ms: Option<f64>,
    pub baseline_total_cost: f64,
    pub candidate_total_cost: f64,
    pub baseline_spill_mb: f64,
    pub candidate_spill_mb: f64,
    pub regressions: Vec<PlanRegression>,
}

fn collect_relation_access<'a>(
    node: &'a NormalizedNode,
    out: &mut BTreeMap<String, Vec<&'a NormalizedNode>>,
) {
    if let Some(ref rel) = node.relation {
        if node.node_type.contains("Scan") {
            out.entry(rel.clone()).or_default().push(node);
        }
    }
    for child in &node.children {
        collect_relation_access(child, out);
    }
}

fn is_index_backed_scan(node_type: &str) -> bool {
    node_type.contains("Index Scan")
        || node_type.contains("Index Only Scan")
        || node_type.contains("Bitmap Heap Scan")
}

pub fn diff_explain_json(
    baseline_raw: &str,
    candidate_raw: &str,
) -> Result<PlanDiffReport, String> {
    let base = analyze_explain_json(baseline_raw)
        .map_err(|e| format!("Baseline EXPLAIN parse error: {e}"))?;
    let cand = analyze_explain_json(candidate_raw)
        .map_err(|e| format!("Candidate EXPLAIN parse error: {e}"))?;
    Ok(diff_reports(&base, &cand))
}

pub fn diff_reports(base: &AnalysisReport, cand: &AnalysisReport) -> PlanDiffReport {
    let mut regressions = Vec::new();

    // PD001: Access-path regression from Index/Bitmap Scan -> Seq Scan on the same relation
    let mut base_scans = BTreeMap::new();
    let mut cand_scans = BTreeMap::new();
    collect_relation_access(&base.root, &mut base_scans);
    collect_relation_access(&cand.root, &mut cand_scans);

    for (rel, b_nodes) in &base_scans {
        let base_all_indexed =
            !b_nodes.is_empty() && b_nodes.iter().all(|n| is_index_backed_scan(&n.node_type));
        if let Some(c_nodes) = cand_scans.get(rel) {
            for cn in c_nodes {
                let rows_est = cn.actual_rows.unwrap_or(cn.plan_rows) * cn.actual_loops;
                if base_all_indexed && cn.node_type == "Seq Scan" && rows_est >= 500.0 {
                    regressions.push(PlanRegression {
                        rule_id: "PD001".to_string(),
                        severity: Severity::Error,
                        relation: Some(rel.clone()),
                        title: "Index-to-Seq-Scan Access Path Regression".to_string(),
                        message: format!(
                            "Relation '{}' regressed from indexed access ({}) to a full Seq Scan (~{:.0} rows).",
                            rel,
                            b_nodes[0].node_type,
                            rows_est
                        ),
                        remediation: format!(
                            "Verify predicate sargability (implicit casts, functions on indexed columns, or dropped index) on '{}' so the planner retains Index/Bitmap Scan.",
                            rel
                        ),
                        baseline_metric: b_nodes[0].total_cost,
                        candidate_metric: cn.total_cost,
                    });
                }
            }
        }
    }

    // PD002: Newly introduced or >=2x expanded temporary disk spill
    let b_spill = base.summary.temp_spill_mb;
    let c_spill = cand.summary.temp_spill_mb;
    if c_spill > 0.0 && (b_spill == 0.0 || c_spill >= b_spill * 2.0) {
        regressions.push(PlanRegression {
            rule_id: "PD002".to_string(),
            severity: Severity::Error,
            relation: cand.root.relation.clone(),
            title: "Temporary Disk Spill Regression".to_string(),
            message: format!(
                "Temporary disk spill increased from {:.2} MB in baseline to {:.2} MB in candidate ({} temp blocks written).",
                b_spill, c_spill, cand.summary.total_temp_written_blocks
            ),
            remediation: "Raise scoped work_mem or restore order-matching / pre-filtered join indexes to eliminate external disk sort/hash spills.".to_string(),
            baseline_metric: b_spill,
            candidate_metric: c_spill,
        });
    }

    // PD003: Execution time (>=2.0x and +10ms) or Total Cost (>=2.5x and +500 cost) regression
    if let (Some(b_ms), Some(c_ms)) = (
        base.summary.execution_time_ms,
        cand.summary.execution_time_ms,
    ) {
        let ratio = c_ms / b_ms.max(0.05);
        if c_ms >= 10.0 && (c_ms - b_ms) >= 10.0 && ratio >= 2.0 {
            regressions.push(PlanRegression {
                rule_id: "PD003".to_string(),
                severity: if ratio >= 4.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                relation: cand.root.relation.clone(),
                title: "Query Execution Latency Regression".to_string(),
                message: format!(
                    "Execution Time increased {:.1}x from {:.2} ms to {:.2} ms (+{:.2} ms).",
                    ratio,
                    b_ms,
                    c_ms,
                    c_ms - b_ms
                ),
                remediation: "Inspect the operator with the highest exclusive_time_ms delta between baseline and candidate plans.".to_string(),
                baseline_metric: b_ms,
                candidate_metric: c_ms,
            });
        }
    } else {
        let b_cost = base.summary.root_total_cost;
        let c_cost = cand.summary.root_total_cost;
        let ratio = c_cost / b_cost.max(1.0);
        if c_cost >= 500.0 && (c_cost - b_cost) >= 500.0 && ratio >= 2.5 {
            regressions.push(PlanRegression {
                rule_id: "PD003".to_string(),
                severity: Severity::Warning,
                relation: cand.root.relation.clone(),
                title: "Planner Total Cost Blowup".to_string(),
                message: format!(
                    "Root Total Cost increased {:.1}x from {:.1} to {:.1}.",
                    ratio, b_cost, c_cost
                ),
                remediation:
                    "Compare join order and scan selectivity changes driving the planner cost jump."
                        .to_string(),
                baseline_metric: b_cost,
                candidate_metric: c_cost,
            });
        }
    }

    // PD004: Buffer I/O block amplification (>=3.0x and +256 8KB blocks)
    let b_blks = base.summary.total_shared_hit_blocks + base.summary.total_shared_read_blocks;
    let c_blks = cand.summary.total_shared_hit_blocks + cand.summary.total_shared_read_blocks;
    if c_blks >= 256 && c_blks > b_blks.saturating_add(256) {
        let ratio = (c_blks as f64) / (b_blks.max(1) as f64);
        if ratio >= 3.0 {
            regressions.push(PlanRegression {
                rule_id: "PD004".to_string(),
                severity: Severity::Warning,
                relation: cand.root.relation.clone(),
                title: "Buffer Block Access Amplification".to_string(),
                message: format!(
                    "Total 8 KB shared buffer touches grew {:.1}x from {} blocks ({:.2} MB) to {} blocks ({:.2} MB).",
                    ratio,
                    b_blks,
                    (b_blks as f64 * 8.0) / 1024.0,
                    c_blks,
                    (c_blks as f64 * 8.0) / 1024.0
                ),
                remediation: "Add covering INCLUDE columns or narrower range/partition predicates to curb buffer churn.".to_string(),
                baseline_metric: b_blks as f64,
                candidate_metric: c_blks as f64,
            });
        }
    }

    // PD005: Net-new PV001-PV010 execution hazards absent from baseline
    let base_rules: BTreeSet<(&str, Option<&str>)> = base
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.relation.as_deref()))
        .collect();
    for cf in &cand.findings {
        if !base_rules.contains(&(cf.rule_id.as_str(), cf.relation.as_deref()))
            && !(cf.rule_id == "PV002" && regressions.iter().any(|r| r.rule_id == "PD002"))
        {
            regressions.push(PlanRegression {
                rule_id: "PD005".to_string(),
                severity: cf.severity,
                relation: cf.relation.clone(),
                title: format!("Newly Introduced {} Hazard ({})", cf.rule_id, cf.title),
                message: cf.message.clone(),
                remediation: cf.remediation.clone(),
                baseline_metric: 0.0,
                candidate_metric: cf.metric_value,
            });
        }
    }

    let error_count = regressions
        .iter()
        .filter(|r| r.severity == Severity::Error)
        .count();
    let warning_count = regressions
        .iter()
        .filter(|r| r.severity == Severity::Warning)
        .count();

    PlanDiffReport {
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        has_regressions: !regressions.is_empty(),
        error_count,
        warning_count,
        baseline_exec_ms: base.summary.execution_time_ms,
        candidate_exec_ms: cand.summary.execution_time_ms,
        baseline_total_cost: base.summary.root_total_cost,
        candidate_total_cost: cand.summary.root_total_cost,
        baseline_spill_mb: b_spill,
        candidate_spill_mb: c_spill,
        regressions,
    }
}

pub fn diff_to_sarif_json(report: &PlanDiffReport, candidate_uri: &str) -> Value {
    let rules = json!([
        {"id": "PD001", "name": "IndexToSeqScanRegression", "shortDescription": {"text": "Relation regressed from Index/Bitmap Scan in baseline to Seq Scan in candidate"}},
        {"id": "PD002", "name": "TemporaryDiskSpillRegression", "shortDescription": {"text": "Candidate plan introduced or >=2x expanded temporary disk spills"}},
        {"id": "PD003", "name": "ExecutionLatencyOrCostRegression", "shortDescription": {"text": "Candidate execution time (>=2x) or planner cost (>=2.5x) regressed sharply"}},
        {"id": "PD004", "name": "BufferBlockAmplification", "shortDescription": {"text": "Candidate plan touched >=3x more 8KB shared buffer blocks than baseline"}},
        {"id": "PD005", "name": "NewlyIntroducedExecutionHazard", "shortDescription": {"text": "Candidate plan triggered a PV001-PV010 execution hazard absent in baseline"}}
    ]);

    let results: Vec<Value> = report
        .regressions
        .iter()
        .map(|r| {
            json!({
                "ruleId": r.rule_id,
                "level": r.severity.sarif_level(),
                "message": {
                    "text": format!("{} Remediation: {}", r.message, r.remediation)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": candidate_uri }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pgplanvet",
                    "version": report.engine_version,
                    "informationUri": "https://github.com/zaidrain06/pgplanvet",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
