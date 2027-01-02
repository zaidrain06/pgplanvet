# pgplanvet

[![CI](https://github.com/zaidrain06/pgplanvet/actions/workflows/ci.yml/badge.svg)](https://github.com/zaidrain06/pgplanvet/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/zaidrain06/pgplanvet)](https://github.com/zaidrain06/pgplanvet/releases)
[![Live WASM Playground](https://img.shields.io/badge/Live_WASM_Simulator-zaidrain06.github.io%2Fpgplanvet-38bdf8)](https://zaidrain06.github.io/pgplanvet/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Query-Time** PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)` execution auditor, buffer/spill profiler, and `SARIF 2.1.0` CI linter written in pure Rust and compiled to WebAssembly.

**[Launch Interactive Rust->WASM Execution Flame Tree & Buffer Simulator ->](https://zaidrain06.github.io/pgplanvet/)**

Part 4 of the 4-stage PostgreSQL Systems Reliability Suite:
1. **Migration-Time:** [`pglockvet`](https://github.com/zaidrain06/pglockvet) - Catalog-aware DDL lock-queue & `pg_catalog` schema health auditor (`PG001-PG012`, `CAT001-CAT007`).
2. **Storage-Time:** [`pgwalvet`](https://github.com/zaidrain06/pgwalvet) - 8 KB binary heap/index page, SIMD FNV-1a checksum, MVCC/HOT & `pg_wal` CRC-32C LSN chain inspector (`WV001-WV104`).
3. **Wire / Runtime:** [`pgwire-fault`](https://github.com/zaidrain06/pgwire-fault) - Async Tokio L7 `pgwire` v3 protocol chaos & SQLSTATE pool-retry fault-injection proxy.
4. **Query-Time:** **`pgplanvet`** - `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)` execution tree analyzer (`PV001-PV010`).

---

## Detected Execution Hazards (`PV001-PV010`)

| Rule | Severity | Execution Hazard Detected | Concrete Remediation |
| :--- | :--- | :--- | :--- |
| `PV001` | `error` / `warning` | **Cardinality Estimation Skew** (`Actual Rows / Plan Rows >= 10x` or `<= 0.1x` on leaf/unexplained join nodes) | `ANALYZE <table>` or multivariate `CREATE STATISTICS ON (a, b)` |
| `PV002` | `error` | **External Disk Spill** (`Sort Space Type: Disk` / `external merge` or `Hash Batches > 1` exhausting `work_mem`) | Scoped `SET LOCAL work_mem` sized above peak spill footprint or order-matching index |
| `PV003` | `error` / `warning` | **High-Selectivity Late Filter Discard** (`>= 90%` of scanned tuples discarded by post-scan `Filter`) | Composite or partial `CREATE INDEX CONCURRENTLY ... WHERE ...` |
| `PV004` | `error` / `warning` | **Correlated Nested Loop Fanout** (`Nested Loop` probing inner scan across `>= 100` loops with heavy buffer churn) | Refresh outer statistics for `Hash Join` / `Merge Join` or index inner join key |
| `PV005` | `error` / `warning` | **Index Only Scan Heap Fetch Degradation** (`Heap Fetches >= 20%` of returned rows due to stale Visibility Map) | `VACUUM` + lower `autovacuum_vacuum_scale_factor` (`0.01-0.02`) |
| `PV006` | `warning` | **Cold Buffer Cache Miss Thrashing** (`Shared Read Blocks >= 50%` of leaf buffer accesses) | Narrow scanned range via partition pruning / covering index or size `shared_buffers` |
| `PV007` | `error` / `warning` | **Lossy TID Bitmap Degradation** (`Lossy Heap Blocks > 0` forcing 8 KB full-page rechecks) | Increase `work_mem` so the TID bitmap stays exact in memory |
| `PV008` | `error` | **Correlated SubPlan Per-Row Loop** (`Parent Relationship: SubPlan` re-evaluated per outer tuple) | Rewrite into `LATERAL` / `Hash Semi Join` or pre-aggregated join |
| `PV009` | `error` / `warning` | **LLVM JIT Compilation Overhead Dominance** (`JIT.Timing.Total >= 50%` of `Execution Time` on queries `>= 10 ms`) | Scoped `SET LOCAL jit = off` on OLTP paths or raise `jit_above_cost` / `jit_optimize_above_cost` |
| `PV010` | `error` / `warning` | **Parallel Worker Pool Starvation** (`Workers Planned > 0` where `Workers Launched < Workers Planned` in `EXPLAIN ANALYZE`) | Inspect `max_parallel_workers` / `max_worker_processes` saturation or lower `max_parallel_workers_per_gather` |

---

## Plan Regression Diff Engine (`pgplanvet diff` - `PD001-PD005`)

Compare baseline (`main`) and candidate (`PR`) PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plans in CI to fail builds before slow queries reach production:
- **`PD001`**: Index / Bitmap Scan degraded into a full `Seq Scan` on the same table.
- **`PD002`**: Newly introduced or `>= 2x` expanded temporary disk spill (`Sort` / `Hash` `work_mem` overflow).
- **`PD003`**: Query `Execution Time` (`>= 2.0x`) or root `Total Cost` (`>= 2.5x`) blowup.
- **`PD004`**: `>= 3.0x` 8 KB shared buffer block touch amplification.
- **`PD005`**: Net-new `PV001-PV010` execution hazards absent from the baseline plan.

```bash
pgplanvet diff --sarif-out diff.sarif plans/baseline.json plans/pr_candidate.json
```

## Quick Start (CLI & CI SARIF 2.1.0)

```bash
# Build from source
cargo install --path crates/pgplanvet-cli

# Audit a captured PostgreSQL JSON execution plan
psql "$DATABASE_URL" -Atq -c "EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON) SELECT ..." | pgplanvet -

# Emit SARIF 2.1.0 for GitHub Code Scanning (or write SARIF sidecar while printing text summary)
pgplanvet --sarif-out results.sarif --fail-on error fixtures/healthy_partitioned_explain.json
```

### GitHub Action (`SARIF 2.1.0` Query Plan Regression Gate)

```yaml
- name: Audit captured PostgreSQL EXPLAIN JSON plan
  uses: zaidrain06/pgplanvet@v0.3.0
  with:
    plan-file: artifacts/checkout_query.explain.json
    fail-on: error
    sarif-file: pgplanvet.sarif
```

## Architecture

- **`crates/pgplanvet-core`**: Zero-Postgres pure-Rust parser computing true per-operator exclusive execution time (`actual_total_time * actual_loops - sum(non_initplan_children)`), rolled-up 8 KB buffer cache hit/read/temp-spill footprints, `PV001-PV010` rule diagnostics, `SARIF 2.1.0` serialization, and `proptest` property fuzzing.
- **`crates/pgplanvet-cli`**: Native Unix/Windows CLI supporting `text`, `json`, and `sarif` output modes with configurable `--fail-on error|warning|none` exit codes.
- **`crates/pgplanvet-wasm` + `web/`**: Raw `cdylib` `wasm32-unknown-unknown` FFI (`wasm_alloc`, `wasm_free`, `wasm_analyze`) running the exact same Rust engine client-side in the browser with zero JS logic duplication.
