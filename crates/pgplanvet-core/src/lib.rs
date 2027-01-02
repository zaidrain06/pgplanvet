pub mod diff;
pub use diff::{
    diff_explain_json, diff_reports, diff_to_sarif_json, PlanDiffReport, PlanRegression,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "note",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub node_id: usize,
    pub node_path: String,
    pub node_type: String,
    pub relation: Option<String>,
    pub title: String,
    pub message: String,
    pub remediation: String,
    pub metric_value: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedNode {
    pub node_id: usize,
    pub depth: usize,
    pub path: String,
    pub node_type: String,
    pub relation: Option<String>,
    pub index_name: Option<String>,
    pub join_type: Option<String>,
    pub parent_relationship: Option<String>,
    pub plan_rows: f64,
    pub actual_rows: Option<f64>,
    pub actual_loops: f64,
    pub startup_cost: f64,
    pub total_cost: f64,
    pub actual_total_time_ms: Option<f64>,
    pub exclusive_time_ms: f64,
    pub time_share_pct: f64,
    pub cardinality_ratio: Option<f64>,
    pub rows_removed_by_filter: u64,
    pub rows_removed_by_index_recheck: u64,
    pub heap_fetches: u64,
    pub exact_heap_blocks: u64,
    pub lossy_heap_blocks: u64,
    pub sort_method: Option<String>,
    pub sort_space_used_kb: u64,
    pub sort_space_type: Option<String>,
    pub hash_batches: u64,
    pub peak_memory_usage_kb: u64,
    pub shared_hit_blocks: u64,
    pub shared_read_blocks: u64,
    pub shared_dirtied_blocks: u64,
    pub shared_written_blocks: u64,
    pub temp_read_blocks: u64,
    pub temp_written_blocks: u64,
    pub wal_records: u64,
    pub wal_fpi: u64,
    pub wal_bytes: u64,
    pub workers_planned: u64,
    pub workers_launched: u64,
    pub filter: Option<String>,
    pub index_cond: Option<String>,
    pub children: Vec<NormalizedNode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JitSummary {
    pub functions: u64,
    pub generation_ms: f64,
    pub inlining_ms: f64,
    pub optimization_ms: f64,
    pub emission_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanSummary {
    pub node_count: usize,
    pub planning_time_ms: Option<f64>,
    pub execution_time_ms: Option<f64>,
    pub root_total_cost: f64,
    pub total_shared_hit_blocks: u64,
    pub total_shared_read_blocks: u64,
    pub total_temp_read_blocks: u64,
    pub total_temp_written_blocks: u64,
    pub total_wal_bytes: u64,
    pub buffer_cache_hit_ratio_pct: f64,
    pub shared_hit_mb: f64,
    pub shared_read_mb: f64,
    pub temp_spill_mb: f64,
    pub jit: Option<JitSummary>,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub engine_version: String,
    pub summary: PlanSummary,
    pub root: NormalizedNode,
    pub findings: Vec<Finding>,
}

fn num_f64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<f64> {
    obj.get(key).and_then(|v| v.as_f64())
}

fn num_u64(obj: &serde_json::Map<String, Value>, key: &str) -> u64 {
    obj.get(key)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().map(|i| i.max(0) as u64))
                .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
        })
        .unwrap_or(0)
}

fn str_opt(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_plan_node(
    raw: &Value,
    next_id: &mut usize,
    depth: usize,
    parent_path: &str,
) -> Result<NormalizedNode, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "EXPLAIN Plan entry must be a JSON object".to_string())?;
    let node_type = str_opt(obj, "Node Type").ok_or_else(|| {
        "Missing required 'Node Type' field in PostgreSQL EXPLAIN JSON".to_string()
    })?;

    let node_id = *next_id;
    *next_id += 1;

    let relation = str_opt(obj, "Relation Name").or_else(|| str_opt(obj, "Alias"));
    let label = match &relation {
        Some(r) => format!("{node_type}({r})"),
        None => node_type.clone(),
    };
    let path = if parent_path.is_empty() {
        label
    } else {
        format!("{parent_path} -> {label}")
    };

    let actual_loops = num_f64(obj, "Actual Loops").unwrap_or(1.0).max(1.0);
    let plan_rows = num_f64(obj, "Plan Rows").unwrap_or(0.0).max(0.0);
    let actual_rows = num_f64(obj, "Actual Rows").map(|r| r.max(0.0));
    let actual_total_per_loop = num_f64(obj, "Actual Total Time").map(|t| t.max(0.0));
    let actual_total_time_ms = actual_total_per_loop.map(|t| t * actual_loops);

    let mut children = Vec::new();
    if let Some(plans) = obj.get("Plans").and_then(|p| p.as_array()) {
        for child_val in plans {
            children.push(parse_plan_node(child_val, next_id, depth + 1, &path)?);
        }
    }

    let child_time_sum: f64 = children
        .iter()
        .filter(|c| c.parent_relationship.as_deref() != Some("InitPlan"))
        .filter_map(|c| c.actual_total_time_ms)
        .sum();
    let exclusive_time_ms = match actual_total_time_ms {
        Some(total) => (total - child_time_sum).max(0.0),
        None => 0.0,
    };

    let cardinality_ratio = actual_rows.map(|act| {
        let denom = plan_rows.max(1.0);
        act / denom
    });

    Ok(NormalizedNode {
        node_id,
        depth,
        path,
        node_type,
        relation,
        index_name: str_opt(obj, "Index Name"),
        join_type: str_opt(obj, "Join Type"),
        parent_relationship: str_opt(obj, "Parent Relationship"),
        plan_rows,
        actual_rows,
        actual_loops,
        startup_cost: num_f64(obj, "Startup Cost").unwrap_or(0.0),
        total_cost: num_f64(obj, "Total Cost").unwrap_or(0.0),
        actual_total_time_ms,
        exclusive_time_ms,
        time_share_pct: 0.0,
        cardinality_ratio,
        rows_removed_by_filter: num_u64(obj, "Rows Removed by Filter"),
        rows_removed_by_index_recheck: num_u64(obj, "Rows Removed by Index Recheck"),
        heap_fetches: num_u64(obj, "Heap Fetches"),
        exact_heap_blocks: num_u64(obj, "Exact Heap Blocks"),
        lossy_heap_blocks: num_u64(obj, "Lossy Heap Blocks"),
        sort_method: str_opt(obj, "Sort Method"),
        sort_space_used_kb: num_u64(obj, "Sort Space Used"),
        sort_space_type: str_opt(obj, "Sort Space Type"),
        hash_batches: num_u64(obj, "Hash Batches"),
        peak_memory_usage_kb: num_u64(obj, "Peak Memory Usage"),
        shared_hit_blocks: num_u64(obj, "Shared Hit Blocks"),
        shared_read_blocks: num_u64(obj, "Shared Read Blocks"),
        shared_dirtied_blocks: num_u64(obj, "Shared Dirtied Blocks"),
        shared_written_blocks: num_u64(obj, "Shared Written Blocks"),
        temp_read_blocks: num_u64(obj, "Temp Read Blocks"),
        temp_written_blocks: num_u64(obj, "Temp Written Blocks"),
        wal_records: num_u64(obj, "WAL Records"),
        wal_fpi: num_u64(obj, "WAL FPI"),
        wal_bytes: num_u64(obj, "WAL Bytes"),
        workers_planned: num_u64(obj, "Workers Planned"),
        workers_launched: num_u64(obj, "Workers Launched"),
        filter: str_opt(obj, "Filter"),
        index_cond: str_opt(obj, "Index Cond"),
        children,
    })
}

fn assign_time_shares(node: &mut NormalizedNode, root_exec_ms: f64) {
    if root_exec_ms > 0.0 {
        node.time_share_pct = ((node.exclusive_time_ms / root_exec_ms) * 100.0).clamp(0.0, 100.0);
    }
    for child in &mut node.children {
        assign_time_shares(child, root_exec_ms);
    }
}

fn evaluate_rules(node: &NormalizedNode, findings: &mut Vec<Finding>) {
    if let Some(actual) = node.actual_rows {
        let est = node.plan_rows.max(1.0);
        let max_rows = actual.max(est) * node.actual_loops;
        let ratio = actual / est;
        if max_rows >= 500.0 && (ratio >= 10.0 || (actual >= 1.0 && ratio <= 0.1)) {
            let child_already_skewed = node.relation.is_none()
                && node.children.iter().any(|c| {
                    c.actual_rows.is_some_and(|ca| {
                        let ce = c.plan_rows.max(1.0);
                        let cr = ca / ce;
                        cr >= 10.0 || (ca >= 1.0 && cr <= 0.1)
                    })
                });
            if !child_already_skewed {
                let severity = if ratio >= 50.0 || ratio <= 0.02 {
                    Severity::Error
                } else {
                    Severity::Warning
                };
                let target = node.relation.as_deref().unwrap_or(&node.node_type);
                let remediation = match &node.relation {
                    Some(tbl) => format!(
                        "Run ANALYZE {tbl}; if predicates span correlated columns, create multivariate statistics via CREATE STATISTICS ON (col_a, col_b) FROM {tbl}."
                    ),
                    None => "Inspect join/filter selectivity on input relations and add extended statistics (CREATE STATISTICS) or raise default_statistics_target on skewed join columns.".to_string(),
                };
                findings.push(Finding {
                    rule_id: "PV001".to_string(),
                    severity,
                    node_id: node.node_id,
                    node_path: node.path.clone(),
                    node_type: node.node_type.clone(),
                    relation: node.relation.clone(),
                    title: "Severe Planner Cardinality Estimation Skew".to_string(),
                    message: format!(
                        "Planner estimated {:.0} rows per loop on '{}', but execution produced {:.0} rows ({:.1}x ratio across {:.0} loops).",
                        node.plan_rows, target, actual, ratio, node.actual_loops
                    ),
                    remediation,
                    metric_value: ratio,
                });
            }
        }
    }

    let is_disk_sort = node
        .sort_space_type
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("Disk"))
        .unwrap_or(false)
        || node
            .sort_method
            .as_deref()
            .map(|s| s.to_ascii_lowercase().contains("external"))
            .unwrap_or(false);
    let is_hash_spill = node.hash_batches > 1;
    let temp_blocks = node.temp_written_blocks.max(node.temp_read_blocks);
    if is_disk_sort || is_hash_spill {
        let spill_kb = if node.sort_space_used_kb > 0 {
            node.sort_space_used_kb
        } else {
            temp_blocks * 8
        };
        findings.push(Finding {
            rule_id: "PV002".to_string(),
            severity: Severity::Error,
            node_id: node.node_id,
            node_path: node.path.clone(),
            node_type: node.node_type.clone(),
            relation: node.relation.clone(),
            title: "External Disk Spill (work_mem Exhaustion)".to_string(),
            message: if is_disk_sort {
                format!(
                    "Sort spilled {} KB to temporary disk ({}) with {} temp blocks written.",
                    spill_kb,
                    node.sort_method.as_deref().unwrap_or("external merge"),
                    node.temp_written_blocks
                )
            } else {
                format!(
                    "Hash table spilled across {} batches ({} temp blocks written, peak memory {} KB).",
                    node.hash_batches, node.temp_written_blocks, node.peak_memory_usage_kb
                )
            },
            remediation: format!(
                "Raise session or transaction memory above spill footprint (e.g. SET LOCAL work_mem = '{}MB') or add an order-matching B-Tree index.",
                ((spill_kb / 1024) + 16).max(32)
            ),
            metric_value: spill_kb as f64,
        });
    }

    if node.rows_removed_by_filter >= 1_000 {
        let kept = (node.actual_rows.unwrap_or(0.0) * node.actual_loops).max(0.0);
        let removed = node.rows_removed_by_filter as f64 * node.actual_loops;
        let scanned = kept + removed;
        let discard_pct = if scanned > 0.0 {
            (removed / scanned) * 100.0
        } else {
            0.0
        };
        if discard_pct >= 90.0 {
            let tbl = node.relation.as_deref().unwrap_or("target_table");
            findings.push(Finding {
                rule_id: "PV003".to_string(),
                severity: if node.node_type == "Seq Scan" && removed >= 25_000.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                node_id: node.node_id,
                node_path: node.path.clone(),
                node_type: node.node_type.clone(),
                relation: node.relation.clone(),
                title: "High-Selectivity Late Filter Discard".to_string(),
                message: format!(
                    "{} on '{}' discarded {:.1}% of scanned tuples ({} rows removed per loop by Filter: {}).",
                    node.node_type,
                    tbl,
                    discard_pct,
                    node.rows_removed_by_filter,
                    node.filter.as_deref().unwrap_or("<predicate>")
                ),
                remediation: format!(
                    "Push the filter predicate into a composite or partial index on {} (CREATE INDEX CONCURRENTLY ... WHERE ...).",
                    tbl
                ),
                metric_value: discard_pct,
            });
        }
    }

    if node.node_type == "Nested Loop" && node.children.len() >= 2 {
        let inner = &node.children[1];
        if inner.actual_loops >= 100.0 {
            let inner_io = inner.shared_hit_blocks + inner.shared_read_blocks;
            let unindexed_inner = inner.node_type == "Seq Scan" || inner_io >= 2_000;
            if unindexed_inner || inner.actual_loops >= 1_000.0 {
                findings.push(Finding {
                    rule_id: "PV004".to_string(),
                    severity: if inner.node_type == "Seq Scan" {
                        Severity::Error
                    } else {
                        Severity::Warning
                    },
                    node_id: node.node_id,
                    node_path: node.path.clone(),
                    node_type: node.node_type.clone(),
                    relation: inner.relation.clone(),
                    title: "Correlated Nested Loop Fanout Amplification".to_string(),
                    message: format!(
                        "Nested Loop re-executed inner {} {:.0} times ({} buffer blocks touched across inner probes).",
                        inner.node_type, inner.actual_loops, inner_io
                    ),
                    remediation: "Refresh statistics on the outer join input so PostgreSQL switches to Hash Join / Merge Join, or add a covering index / Memoize path on the inner join key.".to_string(),
                    metric_value: inner.actual_loops,
                });
            }
        }
    }

    if node.node_type.contains("Index Only Scan") && node.heap_fetches >= 500 {
        let returned = ((node.actual_rows.unwrap_or(0.0) * node.actual_loops).max(1.0)) as u64;
        let fetch_ratio = (node.heap_fetches as f64 / returned as f64) * 100.0;
        if fetch_ratio >= 20.0 {
            let tbl = node.relation.as_deref().unwrap_or("target_table");
            findings.push(Finding {
                rule_id: "PV005".to_string(),
                severity: if fetch_ratio >= 60.0 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                node_id: node.node_id,
                node_path: node.path.clone(),
                node_type: node.node_type.clone(),
                relation: node.relation.clone(),
                title: "Index Only Scan Heap Fetch Degradation (Stale Visibility Map)".to_string(),
                message: format!(
                    "Index Only Scan on '{}' performed {} heap page fetches ({:.1}% of returned rows) because visibility-map bits were unset.",
                    tbl, node.heap_fetches, fetch_ratio
                ),
                remediation: format!(
                    "Run VACUUM {} and lower autovacuum_vacuum_scale_factor (e.g. 0.01-0.02) on hot write tables to keep all-visible VM bits fresh.",
                    tbl
                ),
                metric_value: fetch_ratio,
            });
        }
    }

    let total_shared = node.shared_hit_blocks + node.shared_read_blocks;
    if node.shared_read_blocks >= 512 && total_shared > 0 && node.children.is_empty() {
        let miss_pct = (node.shared_read_blocks as f64 / total_shared as f64) * 100.0;
        if miss_pct >= 50.0 {
            findings.push(Finding {
                rule_id: "PV006".to_string(),
                severity: Severity::Warning,
                node_id: node.node_id,
                node_path: node.path.clone(),
                node_type: node.node_type.clone(),
                relation: node.relation.clone(),
                title: "High Buffer Cache Miss / Physical Read Ratio".to_string(),
                message: format!(
                    "Leaf {} read {} blocks ({:.1} MB) from OS/storage vs {} shared_buffers hits ({:.1}% miss rate).",
                    node.node_type,
                    node.shared_read_blocks,
                    (node.shared_read_blocks as f64 * 8.0) / 1024.0,
                    node.shared_hit_blocks,
                    miss_pct
                ),
                remediation: "Reduce scanned blocks with a narrower index/partition pruning or size shared_buffers to retain the active working set.".to_string(),
                metric_value: miss_pct,
            });
        }
    }

    if node.lossy_heap_blocks > 0 {
        let total_bm = (node.exact_heap_blocks + node.lossy_heap_blocks).max(1);
        let lossy_pct = (node.lossy_heap_blocks as f64 / total_bm as f64) * 100.0;
        findings.push(Finding {
            rule_id: "PV007".to_string(),
            severity: if node.lossy_heap_blocks >= 256 {
                Severity::Error
            } else {
                Severity::Warning
            },
            node_id: node.node_id,
            node_path: node.path.clone(),
            node_type: node.node_type.clone(),
            relation: node.relation.clone(),
            title: "Lossy TID Bitmap Degradation".to_string(),
            message: format!(
                "Bitmap Heap Scan degraded {} of {} blocks ({:.1}%) to whole-page lossy rechecks (removed {} rows on recheck).",
                node.lossy_heap_blocks, total_bm, lossy_pct, node.rows_removed_by_index_recheck
            ),
            remediation: "Increase work_mem so the TID bitmap stays exact in memory instead of degrading to 8KB page-level rechecks.".to_string(),
            metric_value: node.lossy_heap_blocks as f64,
        });
    }

    if node.parent_relationship.as_deref() == Some("SubPlan") && node.actual_loops >= 25.0 {
        findings.push(Finding {
            rule_id: "PV008".to_string(),
            severity: Severity::Error,
            node_id: node.node_id,
            node_path: node.path.clone(),
            node_type: node.node_type.clone(),
            relation: node.relation.clone(),
            title: "Correlated SubPlan Per-Row Loop".to_string(),
            message: format!(
                "Correlated SubPlan '{}' executed {:.0} times (once per outer candidate tuple).",
                node.node_type, node.actual_loops
            ),
            remediation: "Rewrite the correlated scalar/IN subquery into a single LATERAL / Hash Semi Join or pre-aggregated CTE.".to_string(),
            metric_value: node.actual_loops,
        });
    }

    if node.workers_planned > 0
        && node.actual_rows.is_some()
        && node.workers_launched < node.workers_planned
    {
        let shortfall = node.workers_planned - node.workers_launched;
        findings.push(Finding {
            rule_id: "PV010".to_string(),
            severity: if node.workers_launched == 0 {
                Severity::Error
            } else {
                Severity::Warning
            },
            node_id: node.node_id,
            node_path: node.path.clone(),
            node_type: node.node_type.clone(),
            relation: node.relation.clone(),
            title: "Parallel Worker Pool Starvation".to_string(),
            message: format!(
                "{} planned {} parallel workers, but only {} launched ({} worker shortfall due to pool saturation).",
                node.node_type, node.workers_planned, node.workers_launched, shortfall
            ),
            remediation: "Inspect max_parallel_workers and max_worker_processes saturation under peak concurrency, or lower max_parallel_workers_per_gather on latency-sensitive OLTP queries.".to_string(),
            metric_value: shortfall as f64,
        });
    }

    for child in &node.children {
        evaluate_rules(child, findings);
    }
}

fn max_subtree_temp_blocks(node: &NormalizedNode) -> (u64, u64) {
    let mut r = node.temp_read_blocks;
    let mut w = node.temp_written_blocks;
    for c in &node.children {
        let (cr, cw) = max_subtree_temp_blocks(c);
        r = r.max(cr);
        w = w.max(cw);
    }
    (r, w)
}

pub fn analyze_explain_json(input: &str) -> Result<AnalysisReport, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty EXPLAIN JSON input".to_string());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON: {e}"))?;

    let envelope = if let Some(arr) = parsed.as_array() {
        arr.first()
            .ok_or_else(|| "EXPLAIN JSON array is empty".to_string())?
    } else {
        &parsed
    };

    let env_obj = envelope
        .as_object()
        .ok_or_else(|| "Top-level EXPLAIN entry must be a JSON object".to_string())?;

    let (plan_val, planning_time_ms, execution_time_ms) = if let Some(p) = env_obj.get("Plan") {
        (
            p,
            num_f64(env_obj, "Planning Time"),
            num_f64(env_obj, "Execution Time"),
        )
    } else if env_obj.contains_key("Node Type") {
        (envelope, None, None)
    } else {
        return Err("JSON does not contain a PostgreSQL 'Plan' or 'Node Type' object".to_string());
    };

    let mut next_id = 1usize;
    let mut root = parse_plan_node(plan_val, &mut next_id, 0, "")?;
    let node_count = next_id - 1;

    let exec_ref = execution_time_ms
        .or(root.actual_total_time_ms)
        .unwrap_or(0.0);
    assign_time_shares(&mut root, exec_ref);

    let jit = env_obj.get("JIT").and_then(|j| j.as_object()).map(|j| {
        let timing = j.get("Timing").and_then(|t| t.as_object());
        let generation_ms = timing.and_then(|t| num_f64(t, "Generation")).unwrap_or(0.0);
        let inlining_ms = timing.and_then(|t| num_f64(t, "Inlining")).unwrap_or(0.0);
        let optimization_ms = timing
            .and_then(|t| num_f64(t, "Optimization"))
            .unwrap_or(0.0);
        let emission_ms = timing.and_then(|t| num_f64(t, "Emission")).unwrap_or(0.0);
        let total_ms = timing
            .and_then(|t| num_f64(t, "Total"))
            .unwrap_or(generation_ms + inlining_ms + optimization_ms + emission_ms);
        JitSummary {
            functions: num_u64(j, "Functions"),
            generation_ms,
            inlining_ms,
            optimization_ms,
            emission_ms,
            total_ms,
        }
    });

    let mut findings = Vec::new();
    evaluate_rules(&root, &mut findings);

    if let Some(ref j) = jit {
        if exec_ref >= 10.0 && j.total_ms >= 10.0 {
            let jit_pct = ((j.total_ms / exec_ref) * 100.0).clamp(0.0, 100.0);
            if jit_pct >= 50.0 {
                findings.push(Finding {
                    rule_id: "PV009".to_string(),
                    severity: if jit_pct >= 75.0 && j.total_ms >= 25.0 {
                        Severity::Error
                    } else {
                        Severity::Warning
                    },
                    node_id: root.node_id,
                    node_path: root.path.clone(),
                    node_type: root.node_type.clone(),
                    relation: root.relation.clone(),
                    title: "LLVM JIT Compilation Overhead Dominance".to_string(),
                    message: format!(
                        "LLVM JIT compilation consumed {:.2} ms ({:.1}% of {:.2} ms total execution across {} compiled functions; Optimization={:.1}ms, Emission={:.1}ms).",
                        j.total_ms, jit_pct, exec_ref, j.functions, j.optimization_ms, j.emission_ms
                    ),
                    remediation: "Disable JIT for short-lived OLTP queries (`SET LOCAL jit = off`) or raise `jit_above_cost` / `jit_inline_above_cost` / `jit_optimize_above_cost` so LLVM only compiles long analytical scans.".to_string(),
                    metric_value: jit_pct,
                });
            }
        }
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let (sub_tr, sub_tw) = max_subtree_temp_blocks(&root);
    let total_hit = root.shared_hit_blocks;
    let total_read = root.shared_read_blocks;
    let total_temp_r = root.temp_read_blocks.max(sub_tr);
    let total_temp_w = root.temp_written_blocks.max(sub_tw);
    let total_buf = total_hit + total_read;
    let hit_ratio = if total_buf > 0 {
        (total_hit as f64 / total_buf as f64) * 100.0
    } else {
        100.0
    };

    let error_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    let summary = PlanSummary {
        node_count,
        planning_time_ms,
        execution_time_ms: execution_time_ms.or(root.actual_total_time_ms),
        root_total_cost: root.total_cost,
        total_shared_hit_blocks: total_hit,
        total_shared_read_blocks: total_read,
        total_temp_read_blocks: total_temp_r,
        total_temp_written_blocks: total_temp_w,
        total_wal_bytes: root.wal_bytes,
        buffer_cache_hit_ratio_pct: hit_ratio,
        shared_hit_mb: (total_hit as f64 * 8.0) / 1024.0,
        shared_read_mb: (total_read as f64 * 8.0) / 1024.0,
        temp_spill_mb: (total_temp_w.max(total_temp_r) as f64 * 8.0) / 1024.0,
        jit,
        error_count,
        warning_count,
        info_count,
    };

    Ok(AnalysisReport {
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        summary,
        root,
        findings,
    })
}

pub fn to_sarif_json(report: &AnalysisReport, artifact_uri: &str) -> Value {
    let rules = serde_json::json!([
        {"id": "PV001", "name": "CardinalityEstimationSkew", "shortDescription": {"text": "Severe row-estimation skew between Plan Rows and Actual Rows"}},
        {"id": "PV002", "name": "ExternalDiskSpill", "shortDescription": {"text": "Sort or Hash operator spilled to temporary disk (work_mem exhausted)"}},
        {"id": "PV003", "name": "HighSelectivityFilterDiscard", "shortDescription": {"text": "Scan discarded >=90% of tuples via late Filter evaluation"}},
        {"id": "PV004", "name": "CorrelatedNestedLoopAmplification", "shortDescription": {"text": "Nested Loop re-executed inner scan across high loop fanout"}},
        {"id": "PV005", "name": "IndexOnlyHeapFetchDegradation", "shortDescription": {"text": "Index Only Scan fell back to heavy heap page fetches (stale Visibility Map)"}},
        {"id": "PV006", "name": "BufferCacheReadThrashing", "shortDescription": {"text": "Leaf scan dominated by physical block reads over shared_buffers hits"}},
        {"id": "PV007", "name": "LossyBitmapHeapDegradation", "shortDescription": {"text": "Bitmap Heap Scan degraded to lossy 8KB page rechecks"}},
        {"id": "PV008", "name": "CorrelatedSubPlanLoop", "shortDescription": {"text": "Correlated SubPlan executed repeatedly per outer row"}},
        {"id": "PV009", "name": "JitCompilationOverheadDominance", "shortDescription": {"text": "LLVM JIT compilation consumed >=50% of total query execution time"}},
        {"id": "PV010", "name": "ParallelWorkerPoolStarvation", "shortDescription": {"text": "Gather/Gather Merge launched fewer parallel workers than planned"}}
    ]);

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} Remediation: {}", f.message, f.remediation)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": artifact_uri }
                    },
                    "logicalLocations": [{
                        "name": f.node_type,
                        "fullyQualifiedName": f.node_path,
                        "kind": "query-plan-node"
                    }]
                }]
            })
        })
        .collect();

    serde_json::json!({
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn detects_spill_skew_lossy_bitmap_and_vm_degradation() {
        let sample = r#"[
          {
            "Plan": {
              "Node Type": "Sort",
              "Startup Cost": 1420.5,
              "Total Cost": 1495.2,
              "Plan Rows": 120,
              "Actual Rows": 48000,
              "Actual Loops": 1,
              "Actual Total Time": 312.4,
              "Sort Key": ["created_at DESC"],
              "Sort Method": "external merge",
              "Sort Space Used": 24576,
              "Sort Space Type": "Disk",
              "Shared Hit Blocks": 900,
              "Shared Read Blocks": 2400,
              "Temp Read Blocks": 3072,
              "Temp Written Blocks": 3072,
              "Plans": [
                {
                  "Node Type": "Nested Loop",
                  "Plan Rows": 120,
                  "Actual Rows": 48000,
                  "Actual Loops": 1,
                  "Actual Total Time": 210.0,
                  "Shared Hit Blocks": 900,
                  "Shared Read Blocks": 2400,
                  "Plans": [
                    {
                      "Node Type": "Bitmap Heap Scan",
                      "Relation Name": "orders",
                      "Plan Rows": 500,
                      "Actual Rows": 400,
                      "Actual Loops": 1,
                      "Actual Total Time": 45.0,
                      "Exact Heap Blocks": 120,
                      "Lossy Heap Blocks": 640,
                      "Rows Removed by Index Recheck": 18200,
                      "Shared Hit Blocks": 200,
                      "Shared Read Blocks": 1600
                    },
                    {
                      "Node Type": "Index Only Scan",
                      "Relation Name": "order_items",
                      "Index Name": "order_items_order_id_sku_idx",
                      "Plan Rows": 2,
                      "Actual Rows": 120,
                      "Actual Loops": 400,
                      "Actual Total Time": 0.38,
                      "Heap Fetches": 39500,
                      "Rows Removed by Filter": 1500,
                      "Filter": "(status = 'SETTLED'::text)",
                      "Shared Hit Blocks": 700,
                      "Shared Read Blocks": 800
                    }
                  ]
                }
              ]
            },
            "Planning Time": 1.85,
            "Execution Time": 318.90
          }
        ]"#;

        let report = analyze_explain_json(sample).expect("valid explain");
        assert_eq!(report.summary.node_count, 4);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"PV001"), "missing PV001 skew: {ids:?}");
        assert!(ids.contains(&"PV002"), "missing PV002 disk spill: {ids:?}");
        assert!(
            ids.contains(&"PV003"),
            "missing PV003 filter discard: {ids:?}"
        );
        assert!(
            ids.contains(&"PV005"),
            "missing PV005 heap fetches: {ids:?}"
        );
        assert!(
            ids.contains(&"PV006"),
            "missing PV006 buffer read miss: {ids:?}"
        );
        assert!(
            ids.contains(&"PV007"),
            "missing PV007 lossy bitmap: {ids:?}"
        );

        let sarif = to_sarif_json(&report, "incident_plan.json");
        assert_eq!(sarif["version"], "2.1.0");
        assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    }

    proptest! {
        #[test]
        fn fuzz_randomized_explain_metrics_never_panics(
            plan_rows in 0u64..100_000,
            actual_rows in 0u64..500_000,
            loops in 1u64..500,
            hit in 0u64..10_000,
            read in 0u64..10_000,
            lossy in 0u64..1_000,
            batches in 1u64..16,
            removed in 0u64..100_000,
        ) {
            let payload = serde_json::json!([{
                "Plan": {
                    "Node Type": "Seq Scan",
                    "Relation Name": "events",
                    "Plan Rows": plan_rows,
                    "Actual Rows": actual_rows,
                    "Actual Loops": loops,
                    "Actual Total Time": 12.5,
                    "Total Cost": 420.0,
                    "Shared Hit Blocks": hit,
                    "Shared Read Blocks": read,
                    "Lossy Heap Blocks": lossy,
                    "Hash Batches": batches,
                    "Rows Removed by Filter": removed,
                    "Filter": "(tenant_id = 42)"
                },
                "Planning Time": 0.4,
                "Execution Time": 14.2
            }]).to_string();

            let rep = analyze_explain_json(&payload).expect("must parse");
            prop_assert!(rep.summary.buffer_cache_hit_ratio_pct >= 0.0 && rep.summary.buffer_cache_hit_ratio_pct <= 100.0);
            prop_assert!(rep.root.time_share_pct >= 0.0 && rep.root.time_share_pct <= 100.0);
        }
    }

    #[test]
    fn detects_late_filter_discard_pv003_and_cold_cache_pv006() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Seq Scan",
            "Relation Name": "events",
            "Plan Rows": 1000,
            "Actual Rows": 50,
            "Actual Loops": 1,
            "Actual Total Time": 48.0,
            "Rows Removed by Filter": 35000,
            "Filter": "(tenant_id = 42)",
            "Shared Hit Blocks": 120,
            "Shared Read Blocks": 1800
          },
          "Execution Time": 48.5
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid plan");
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"PV003"), "expected PV003, got {ids:?}");
        assert!(ids.contains(&"PV006"), "expected PV006, got {ids:?}");
    }

    #[test]
    fn detects_hash_batch_spill_pv002_and_correlated_subplan_pv008() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Hash Join",
            "Join Type": "Inner",
            "Plan Rows": 800,
            "Actual Rows": 800,
            "Actual Loops": 1,
            "Actual Total Time": 95.0,
            "Hash Batches": 8,
            "Peak Memory Usage": 4096,
            "Temp Written Blocks": 1024,
            "Plans": [
              {
                "Node Type": "Seq Scan",
                "Relation Name": "invoices",
                "Plan Rows": 800,
                "Actual Rows": 800,
                "Actual Loops": 1,
                "Actual Total Time": 12.0
              },
              {
                "Node Type": "Index Scan",
                "Parent Relationship": "SubPlan",
                "Relation Name": "ledger_entries",
                "Plan Rows": 1,
                "Actual Rows": 1,
                "Actual Loops": 150,
                "Actual Total Time": 0.4
              }
            ]
          },
          "Execution Time": 96.0
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid plan");
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"PV002"),
            "expected PV002 hash spill, got {ids:?}"
        );
        assert!(
            ids.contains(&"PV008"),
            "expected PV008 correlated subplan, got {ids:?}"
        );
    }

    #[test]
    fn detects_nested_loop_fanout_pv004() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Nested Loop",
            "Plan Rows": 250,
            "Actual Rows": 250,
            "Actual Loops": 1,
            "Actual Total Time": 140.0,
            "Plans": [
              {
                "Node Type": "Index Scan",
                "Relation Name": "users",
                "Plan Rows": 250,
                "Actual Rows": 250,
                "Actual Loops": 1,
                "Actual Total Time": 2.0
              },
              {
                "Node Type": "Seq Scan",
                "Relation Name": "sessions",
                "Plan Rows": 10,
                "Actual Rows": 1,
                "Actual Loops": 250,
                "Actual Total Time": 0.5,
                "Shared Hit Blocks": 5000
              }
            ]
          },
          "Execution Time": 141.0
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid plan");
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "PV004" && f.severity == Severity::Error));
    }

    #[test]
    fn detects_jit_compilation_dominance_pv009() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Index Scan",
            "Relation Name": "payments",
            "Plan Rows": 20,
            "Actual Rows": 18,
            "Actual Loops": 1,
            "Actual Total Time": 64.0,
            "Shared Hit Blocks": 32
          },
          "Planning Time": 1.4,
          "JIT": {
            "Functions": 29,
            "Options": { "Inlining": true, "Optimization": true, "Expressions": true, "Deforming": true },
            "Timing": {
              "Generation": 3.2,
              "Inlining": 8.4,
              "Optimization": 31.0,
              "Emission": 14.8,
              "Total": 57.4
            }
          },
          "Execution Time": 65.0
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid jit plan");
        let pv9 = rep
            .findings
            .iter()
            .find(|f| f.rule_id == "PV009")
            .expect("expected PV009");
        assert_eq!(pv9.severity, Severity::Error);
        assert_eq!(rep.summary.jit.as_ref().unwrap().functions, 29);
    }

    #[test]
    fn detects_parallel_worker_starvation_pv010() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Gather",
            "Workers Planned": 4,
            "Workers Launched": 0,
            "Plan Rows": 10000,
            "Actual Rows": 9800,
            "Actual Loops": 1,
            "Actual Total Time": 88.0,
            "Plans": [
              {
                "Node Type": "Seq Scan",
                "Relation Name": "shipments",
                "Plan Rows": 2500,
                "Actual Rows": 9800,
                "Actual Loops": 1,
                "Actual Total Time": 84.0
              }
            ]
          },
          "Execution Time": 89.0
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid parallel plan");
        let pv10 = rep
            .findings
            .iter()
            .find(|f| f.rule_id == "PV010")
            .expect("expected PV010");
        assert_eq!(pv10.severity, Severity::Error);
        assert_eq!(pv10.metric_value, 4.0);
    }

    #[test]
    fn healthy_plan_with_full_parallel_workers_emits_zero_findings() {
        let plan = r#"[{
          "Plan": {
            "Node Type": "Gather",
            "Workers Planned": 2,
            "Workers Launched": 2,
            "Plan Rows": 400,
            "Actual Rows": 410,
            "Actual Loops": 1,
            "Actual Total Time": 4.2,
            "Shared Hit Blocks": 64,
            "Plans": [
              {
                "Node Type": "Index Only Scan",
                "Relation Name": "orders_2026_12",
                "Index Name": "orders_2026_12_covering_idx",
                "Plan Rows": 200,
                "Actual Rows": 205,
                "Actual Loops": 2,
                "Actual Total Time": 1.8,
                "Heap Fetches": 0,
                "Shared Hit Blocks": 64
              }
            ]
          },
          "Execution Time": 4.5
        }]"#;
        let rep = analyze_explain_json(plan).expect("valid clean plan");
        assert!(
            rep.findings.is_empty(),
            "expected 0 findings, got {:?}",
            rep.findings
        );
    }

    #[test]
    fn sarif_2_1_0_schema_lists_all_ten_rules_and_driver_version() {
        let plan = r#"{"Node Type": "Result", "Plan Rows": 1, "Actual Rows": 1, "Actual Loops": 1, "Actual Total Time": 0.05}"#;
        let rep = analyze_explain_json(plan).expect("bare node plan");
        let sarif = to_sarif_json(&rep, "query.explain.json");
        assert_eq!(sarif["version"], "2.1.0");
        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "pgplanvet");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        let rules = driver["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 10);
        assert_eq!(rules[8]["id"], "PV009");
        assert_eq!(rules[9]["id"], "PV010");
    }

    #[test]
    fn rejects_empty_and_non_explain_json_inputs_cleanly() {
        assert!(analyze_explain_json("   ").is_err());
        assert!(analyze_explain_json("[]").is_err());
        assert!(analyze_explain_json(r#"{"hello": "world"}"#).is_err());
    }

    #[test]
    fn diff_detects_index_to_seq_scan_spill_and_latency_regressions() {
        let baseline = r#"[{
          "Plan": {
            "Node Type": "Index Scan",
            "Relation Name": "orders",
            "Index Name": "orders_customer_created_idx",
            "Startup Cost": 0.43,
            "Total Cost": 28.5,
            "Plan Rows": 120,
            "Actual Rows": 115,
            "Actual Loops": 1,
            "Actual Total Time": 1.8,
            "Shared Hit Blocks": 42,
            "Shared Read Blocks": 0
          },
          "Execution Time": 2.1
        }]"#;

        let candidate = r#"[{
          "Plan": {
            "Node Type": "Sort",
            "Startup Cost": 4210.0,
            "Total Cost": 4590.0,
            "Plan Rows": 25000,
            "Actual Rows": 25000,
            "Actual Loops": 1,
            "Actual Total Time": 54.0,
            "Sort Method": "external merge",
            "Sort Space Used": 16384,
            "Sort Space Type": "Disk",
            "Shared Hit Blocks": 400,
            "Shared Read Blocks": 1200,
            "Temp Written Blocks": 2048,
            "Plans": [
              {
                "Node Type": "Seq Scan",
                "Relation Name": "orders",
                "Startup Cost": 0.0,
                "Total Cost": 2890.0,
                "Plan Rows": 25000,
                "Actual Rows": 25000,
                "Actual Loops": 1,
                "Actual Total Time": 24.0,
                "Shared Hit Blocks": 400,
                "Shared Read Blocks": 1200
              }
            ]
          },
          "Execution Time": 55.4
        }]"#;

        let diff = diff_explain_json(baseline, candidate).expect("valid diff");
        assert!(diff.has_regressions);
        let ids: Vec<&str> = diff
            .regressions
            .iter()
            .map(|r| r.rule_id.as_str())
            .collect();
        assert!(
            ids.contains(&"PD001"),
            "expected PD001 Seq Scan regression, got {ids:?}"
        );
        assert!(
            ids.contains(&"PD002"),
            "expected PD002 disk spill regression, got {ids:?}"
        );
        assert!(
            ids.contains(&"PD003"),
            "expected PD003 latency regression, got {ids:?}"
        );
        assert!(
            ids.contains(&"PD004"),
            "expected PD004 buffer amplification, got {ids:?}"
        );

        let sarif = diff_to_sarif_json(&diff, "candidate.explain.json");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            5
        );
    }

    #[test]
    fn diff_passes_cleanly_when_candidate_improves_or_matches_baseline() {
        let baseline = r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"orders","Total Cost":25.0,"Plan Rows":100,"Actual Rows":100,"Actual Loops":1,"Actual Total Time":4.0,"Shared Hit Blocks":30},"Execution Time":4.2}]"#;
        let candidate = r#"[{"Plan":{"Node Type":"Index Only Scan","Relation Name":"orders","Total Cost":12.0,"Plan Rows":100,"Actual Rows":100,"Actual Loops":1,"Actual Total Time":1.1,"Heap Fetches":0,"Shared Hit Blocks":12},"Execution Time":1.2}]"#;
        let diff = diff_explain_json(baseline, candidate).expect("valid diff");
        assert!(
            !diff.has_regressions,
            "unexpected regressions: {:?}",
            diff.regressions
        );
    }
}
