// Benchmark harness: results are printed as a CLI report.
#![allow(clippy::print_stdout)]
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use integration_tests::redis_harness::{LatencySummary, RedisHarness, RedisHarnessConfig};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[value(rename_all = "snake_case")]
pub enum BenchScenario {
    All,
    Baseline,
    Polling,
    Checkpoint,
    Storm,
    Proposer,
    Saturation,
    Clear,
    Mixed,
    SyncPrune,
    ClientKill,
    DeepStockpile,
    PresignatureStockpile,
    ReservationChurn,
    ConflictedTake,
    LargeBatchPrune,
    DiskStall,
}

impl std::fmt::Display for BenchScenario {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_possible_value().unwrap().get_name())
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "redis-bench",
    about = "Redis Latency & Stress Benchmark Harness (Pure Redis Container - No MPC Nodes, NEAR, or Blockchains)"
)]
struct Args {
    /// Benchmark scenario to run.
    #[arg(short, long, value_enum, default_value_t = BenchScenario::All)]
    scenario: BenchScenario,

    /// Number of simulated participants interacting with Redis (e.g. 12 matching devnet)
    #[arg(short, long, alias = "nodes", default_value_t = 12)]
    participants: usize,

    /// Number of items (triples/presignatures) per participant
    #[arg(short, long, default_value_t = 300)]
    items: usize,

    /// Pending requests per checkpoint in the checkpoint contention scenario.
    #[arg(long, default_value_t = 25_000)]
    checkpoint_requests: usize,

    /// Per-node connection pool max size (0 uses the deadpool default).
    #[arg(long, default_value_t = 0)]
    pool_size: usize,

    /// Duration of periodic blocking spikes on Redis in milliseconds (default: 250ms)
    #[arg(long, default_value_t = 250)]
    spike_ms: u64,

    /// Simulated timeout-case deliberation hold in milliseconds.
    #[arg(long, default_value_t = 10_000)]
    deliberation_ms: u64,

    /// Concurrent simulated signing proposals across chains on one node.
    #[arg(long, default_value_t = 16)]
    churn_proposers: usize,

    /// Reservation attempts per simulated proposer.
    #[arg(long, default_value_t = 2)]
    churn_rounds: usize,

    /// Total stockpile size for Scenario 10 Deep Stockpile Seek (default: max(items * 10, 2000))
    #[arg(long)]
    deep_stockpile: Option<usize>,

    /// Number of excluded IDs for Scenario 10 Deep Stockpile Seek (default: 85% of stockpile for near-exhaustion tail)
    #[arg(long)]
    deep_exclusions: Option<usize>,

    /// Number of seeks per worker in Scenario 10 Deep Stockpile Seek (default: 50)
    #[arg(long, default_value_t = 50)]
    deep_seeks: usize,

    /// Number of owned presignatures for the sign-path stockpile scenario.
    #[arg(long, default_value_t = 4_100)]
    presignature_stockpile: usize,

    /// Number of signing proposer attempts per worker for the presignature scenario.
    #[arg(long, default_value_t = 50)]
    presignature_seeks: usize,

    /// External Redis URL. Requires --allow-external-redis; the benchmark can flush data, kill clients, and change configuration.
    #[arg(long, requires = "allow_external_redis")]
    redis_url: Option<String>,

    /// Allow destructive benchmark commands against the external Redis server.
    #[arg(long, requires = "redis_url")]
    allow_external_redis: bool,

    /// Disable flushing Redis between scenarios (by default, FLUSHDB runs between scenarios for isolation).
    #[arg(long)]
    no_flush: bool,

    /// Slowlog threshold in microseconds for recording slow Redis commands (default: 1000us = 1ms)
    #[arg(long, default_value_t = 1000)]
    slowlog_threshold: i64,

    /// Optional output file path for exporting results as JSON
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Optional output file path for exporting results as CSV
    #[arg(long)]
    csv_out: Option<PathBuf>,

    /// Number of repeat runs to perform (default: 1)
    #[arg(long, default_value_t = 1)]
    repeats: usize,

    /// Number of storm/batch rounds for Scenarios 3, 6, 8, and 13 (default: adaptive ceil(100 / participants) for storms, 10 for Scenario 13)
    #[arg(long)]
    rounds: Option<usize>,

    /// Batch size for Scenario 13 Large ARGV & Batch Prune (default: max(items * 10, 5000), crossing the 4096 unpack limit)
    #[arg(long)]
    large_batch_size: Option<usize>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    integration_tests::utils::init_tracing_log();
    let args = Args::parse();

    let should_flush = !args.no_flush;
    let effective_pool_size = if args.pool_size == 0 {
        None
    } else {
        Some(args.pool_size)
    };

    let adaptive_rounds = 100usize.div_ceil(args.participants.max(1));
    let storm_rounds = args.rounds.unwrap_or(adaptive_rounds).max(1);

    println!("\n=========================================================================");
    println!("     MPC REDIS BENCHMARK HARNESS - ISOLATED CONTAINER BASELINE SUITE     ");
    println!("=========================================================================");
    println!("  Simulated Participants: {}", args.participants);
    println!("  Items per Participant:  {}", args.items);
    println!(
        "  Batch Storm Rounds:     {} ({} total samples)",
        storm_rounds,
        storm_rounds * args.participants
    );
    println!(
        "  Target Redis:           {}",
        if args.redis_url.is_some() {
            "External Redis instance"
        } else {
            "Ephemeral Docker Container (redis:7.4.12)"
        }
    );
    println!(
        "  Architecture:           Pure Redis container (Zero nodes / NEAR / chain processes)"
    );
    println!("  Scenario:               {}", args.scenario);
    println!(
        "  Per-node Pool Max:      {}",
        match effective_pool_size {
            Some(sz) => sz.to_string(),
            None => "deadpool default".to_string(),
        }
    );
    println!(
        "  Keyspace Isolation:     {}",
        if should_flush {
            "Isolated by default (FLUSHDB between scenarios)"
        } else {
            "Disabled (accumulating keys across scenarios)"
        }
    );
    println!("=========================================================================\n");

    println!("Initializing Redis benchmark harness...");
    let config = RedisHarnessConfig::builder()
        .num_participants(args.participants)
        .maybe_max_pool_size(effective_pool_size)
        .flush_between(should_flush)
        .allow_external_redis(args.allow_external_redis)
        .slowlog_threshold_us(args.slowlog_threshold)
        .maybe_redis_url(args.redis_url.clone())
        .build();
    let harness = RedisHarness::new(config).await?;
    let pool_status = harness.client.status();
    println!("Connected to Redis");
    println!("Diagnostics pool ready: max_size={}", pool_status.max_size);

    #[derive(serde::Serialize)]
    struct BenchmarkRecord {
        iteration: usize,
        #[serde(flatten)]
        summary: LatencySummary,
    }

    let should_run = |s: BenchScenario| args.scenario == BenchScenario::All || args.scenario == s;
    let mut all_results: Vec<BenchmarkRecord> = Vec::new();

    for iteration in 1..=args.repeats {
        if args.repeats > 1 {
            println!("\n=========================================================================");
            println!(
                "               BENCHMARK ITERATION {iteration}/{}",
                args.repeats
            );
            println!("=========================================================================\n");
        }

        let mut record = |results: Vec<LatencySummary>| {
            for r in results {
                all_results.push(BenchmarkRecord {
                    iteration,
                    summary: r,
                });
            }
        };

        if should_run(BenchScenario::Baseline) {
            println!(
                "\n>>> Running Scenario 1: Concurrent Insert & Take ({} participants, {} items/participant)",
                args.participants, args.items
            );
            let results = harness.bench_concurrent_insert_and_take(args.items).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Polling) {
            println!(
                "\n>>> Running Scenario 2: Stockpile One-Second Polling Contention Comparison"
            );
            let results = harness.bench_polling_contention(args.items / 2).await?;
            println!("\n  Comparison (Without vs. With One-Second Polling Contention):");
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Checkpoint) {
            println!(
                "\n>>> Running checkpoint contention with {} pending requests per node",
                args.checkpoint_requests
            );
            let results = harness
                .bench_checkpoint_contention(args.checkpoint_requests, args.items)
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Storm) {
            let stockpile = (args.items * 2).max(10);
            let prune = stockpile / 2;
            println!(
                "\n>>> Running Scenario 3: `remove_outdated` Pruning Storm ({storm_rounds} rounds, {} items total/round, {} pruned/round)",
                stockpile * args.participants,
                prune * args.participants
            );
            let results = harness
                .bench_remove_outdated_storm(stockpile, prune, storm_rounds)
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Proposer) {
            let initial_stockpile = args.items.max(50);
            let racers = 4;
            let per_racer = 50;
            println!(
                "\n>>> Running Scenario 4: Proposer Race (`peek_mine` + `commit`) - {racers} racers, {per_racer} proposals each"
            );
            let results = harness
                .bench_proposer_race(0, initial_stockpile, racers, per_racer)
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Saturation) {
            let tasks_per_p = 5;
            let items_per_task = (args.items / tasks_per_p).max(10);
            let spike_ms = args.spike_ms;
            println!(
                "\n>>> Running Scenario 5: Cascading Saturation & Head-of-Line Blocking (50ms - 6s Grafana conditions)"
            );
            println!(
                "    Simulating {} concurrent tasks across {} participants, one-second stock-count polling, and periodic {}ms Redis blocking spikes (insert + take)...",
                args.participants * tasks_per_p,
                args.participants,
                spike_ms
            );
            let results = harness
                .bench_cascading_saturation(tasks_per_p, items_per_task, spike_ms, 3)
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Clear) {
            let stockpile = args.items.max(100);
            println!(
                "\n>>> Running Scenario 6: Mass Epoch Resharing `clear()` Storm ({storm_rounds} rounds, {} participants, {} items/participant/round)",
                args.participants, stockpile
            );
            let results = harness.bench_clear_storm(stockpile, storm_rounds).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::Mixed) {
            let items = (args.items / 3).max(50);
            println!(
                "\n>>> Running Scenario 7: Mixed MPC Storage Workload (Triples + Presigs + Signers)"
            );
            println!(
                "    Running concurrent triple gen, presig gen, sign requests, and one-second polling on per-node connection pools..."
            );
            println!(
                "    Signing excludes newly generated local-only presignatures; deliberators hold pre-stocked shares."
            );
            let results = harness.bench_mixed_pipeline(items).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::SyncPrune) {
            let items = args.items.max(100);
            println!(
                "\n>>> Running Scenario 8: State Sync Peer Drop & Pruning (`remove_holder_and_prune` - {storm_rounds} rounds, {items} items/participant/round)"
            );
            let results = harness.bench_sync_prune_storm(items, storm_rounds).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::ClientKill) {
            let items = args.items.max(100);
            println!(
                "\n>>> Running Scenario 9: Connection Drop & Reconnection Shock (`CLIENT KILL`)"
            );
            let results = harness.bench_client_kill(items, 30).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::DeepStockpile) {
            let stockpile = args
                .deep_stockpile
                .unwrap_or_else(|| (args.items * 10).max(100));
            let num_seekers = args.participants.clamp(2, 6);
            let exclusions = args
                .deep_exclusions
                .unwrap_or_else(|| (stockpile * 85) / 100);
            let seeks = args.deep_seeks;
            let coverage = (exclusions as f64 / stockpile as f64) * 100.0;
            println!(
                "\n>>> Running Scenario 10: Large Stockpile Deep-Seek (`peek_mine` with {exclusions} exclusions across {stockpile} items - {coverage:.1}% near-exhaustion tail)"
            );
            let results = harness
                .bench_deep_stockpile_seek(stockpile, num_seekers, exclusions, seeks)
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::PresignatureStockpile) {
            let seekers = args.participants.clamp(1, 4);
            println!(
                "\n>>> Running presignature stockpile seek ({} items, {seekers} signers)",
                args.presignature_stockpile
            );
            let results = harness
                .bench_presignature_stockpile(
                    args.presignature_stockpile,
                    seekers,
                    args.presignature_seeks,
                )
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::ReservationChurn) {
            let stockpile = (args.items * 2).max(args.churn_proposers.saturating_mul(2));
            let num_proposers = args.churn_proposers;
            let rounds = args.churn_rounds;
            let abort_percent = 40;
            let deliberation_ms = args.deliberation_ms;
            println!(
                "\n>>> Running Scenario 11: Proposer Churn & Aborted Reservation Storm ({rounds} rounds, {abort_percent}% timeout/abort rate, {deliberation_ms}ms deliberation hold)"
            );
            let results = harness
                .bench_reservation_churn_abort(
                    stockpile,
                    num_proposers,
                    rounds,
                    abort_percent,
                    deliberation_ms,
                )
                .await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::ConflictedTake) {
            let items = (args.items / 5).max(10);
            let contenders = args.participants.clamp(2, 4);
            println!(
                "\n>>> Running Scenario 12: Conflicted Double-Take Race Storm ({items} items, {contenders} parallel contenders racing per item)"
            );
            let results = harness.bench_conflicted_take(items, contenders).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::LargeBatchPrune) {
            let batch_size = args.large_batch_size.unwrap_or_else(|| {
                if args.items < 100 {
                    4500
                } else {
                    (args.items * 10).max(5000)
                }
            });
            let default_rounds = 20usize.div_ceil(args.participants.min(2));
            let rounds = args.rounds.unwrap_or(default_rounds).max(1);
            let keep_count = (batch_size / 25).max(10);
            let prune_count = batch_size - keep_count;
            println!(
                "\n>>> Running Scenario 13: Large-Batch & ARGV Outdated Pruning ({rounds} rounds, {batch_size} items/round, {prune_count} pruned > 4,096 Lua unpack threshold)"
            );
            let results = harness.bench_large_batch_prune(batch_size, rounds).await?;
            harness.report_results(&results).await?;
            record(results);
        }

        if should_run(BenchScenario::DiskStall) {
            let items = (args.items / 5).max(20);
            println!(
                "\n>>> Running Scenario 14: Real AOF & BGSAVE Disk Persistence Stalls ({items} items/participant)"
            );
            let results = harness.bench_disk_persistence_stall(items).await?;
            harness.report_results(&results).await?;
            record(results);
        }
    }

    if let Some(ref path) = args.json_out {
        let json = serde_json::to_string_pretty(&all_results)?;
        std::fs::write(path, json)?;
        println!(
            "\nExported {} benchmark records to JSON: {}",
            all_results.len(),
            path.display()
        );
    }

    if let Some(ref path) = args.csv_out {
        let mut csv = String::from(
            "iteration,operation,samples,failures,indeterminate,p50_ms,p90_ms,p95_ms,p99_ms,max_ms,attempts_ops_sec,goodput_ops_sec\n",
        );
        for rec in &all_results {
            let r = &rec.summary;
            let fmt_csv = |val: f64, min_samples: usize| -> String {
                if r.count < min_samples {
                    "n/a".to_string()
                } else {
                    format!("{:.2}", val)
                }
            };
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{:.1},{:.1}\n",
                rec.iteration,
                r.op_name,
                r.count,
                r.failures,
                r.indeterminate,
                fmt_csv(r.p50_ms, 1),
                fmt_csv(r.p90_ms, 10),
                fmt_csv(r.p95_ms, 20),
                fmt_csv(r.p99_ms, 20),
                fmt_csv(r.max_ms, 1),
                r.attempts_ops_sec,
                r.goodput_ops_sec
            ));
        }
        std::fs::write(path, csv)?;
        println!(
            "Exported {} benchmark records to CSV: {}",
            all_results.len(),
            path.display()
        );
    }

    println!("\n=========================================================================");
    println!("                       BENCHMARK RUN COMPLETE                            ");
    println!("=========================================================================\n");

    if should_flush {
        println!("Performing post-benchmark flush on Redis...");
        if let Err(e) = harness.client.flush_db().await {
            tracing::warn!("Failed to flush Redis after benchmark run: {e:#}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Args;
    use clap::Parser;

    #[test]
    fn external_redis_requires_explicit_opt_in() {
        assert!(
            Args::try_parse_from(["redis-bench", "--redis-url", "redis://127.0.0.1/"]).is_err()
        );
        assert!(
            Args::try_parse_from([
                "redis-bench",
                "--redis-url",
                "redis://127.0.0.1/",
                "--allow-external-redis",
            ])
            .is_ok()
        );
        assert!(Args::try_parse_from(["redis-bench"]).is_ok());
    }
}
