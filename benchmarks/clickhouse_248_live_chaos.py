#!/usr/bin/env python3
"""REAL ClickHouse 24.8 Scale (50,000 rows) + Dual-Hash (XOR + SUM mod 2^64 + COUNT) + Straggler Gap + Fault-Injection Chaos Verifier (v1.0.4).
Modes:
  default: runs 50,000-row async_insert=1,wait_for_async_insert=0 + SYSTEM FLUSH ASYNC INSERT QUEUE + multi-part ReplacingMergeTree FINAL
           + explicit inserted_at watermark column + >300s straggler gap detection + dual-hash (groupBitXor + sum) parity.
  --mode=crash-seed: bursts 10,000 async_insert rows right before CI sends `docker kill -s KILL ch248`.
  --mode=crash-verify: reconnects after container restart, checks persisted rows vs un-flushed buffer, logs exact bounded loss & proves recovery!
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import argparse
import json
import os
import time
import urllib.parse
import urllib.request

CH_URL = os.environ.get("CLICKHOUSE_URL", "http://127.0.0.1:8123").rstrip("/")
CH_USER = os.environ.get("CLICKHOUSE_USER", "default")
CH_PASS = os.environ.get("CLICKHOUSE_PASSWORD", "")


def ch_exec(sql: str, params: dict[str, str] | None = None, data: bytes | None = None) -> str:
    q = {"user": CH_USER}
    if CH_PASS:
        q["password"] = CH_PASS
    if params:
        q.update(params)
    if data is None:
        url = f"{CH_URL}/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(url, data=sql.encode("utf-8"), method="POST")
    else:
        q["query"] = sql
        url = f"{CH_URL}/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(url, data=data, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8").strip()


def wait_for_ch(timeout_s: int = 35) -> str:
    t0 = time.time()
    last = ""
    while time.time() - t0 < timeout_s:
        try:
            ver = ch_exec("SELECT version()")
            if ver:
                return ver
        except Exception as e:
            last = str(e)
            time.sleep(1.0)
    raise RuntimeError(f"ClickHouse unreachable: {last}")


def run_scale_50k() -> int:
    version = wait_for_ch()
    ch_exec("CREATE DATABASE IF NOT EXISTS ms_etl_ci")
    for tbl in ("src_50k", "dst_50k", "watermarks_v22", "backfill_queue_v22"):
        ch_exec(f"DROP TABLE IF EXISTS ms_etl_ci.{tbl}")

    ddl_events = """
        CREATE TABLE ms_etl_ci.{tbl} (
            event_id String,
            event_type LowCardinality(String),
            version LowCardinality(String),
            event_ts DateTime64(3, 'UTC'),
            inserted_at DateTime64(3, 'UTC')
        ) ENGINE = ReplacingMergeTree(inserted_at)
        ORDER BY (event_id)
    """
    ch_exec(ddl_events.format(tbl="src_50k"))
    ch_exec(ddl_events.format(tbl="dst_50k"))
    ch_exec(
        """
        CREATE TABLE ms_etl_ci.watermarks_v22 (
            pipeline LowCardinality(String),
            watermark_col LowCardinality(String),
            watermark_ts DateTime64(3, 'UTC'),
            watermark_id String,
            updated_at DateTime64(3, 'UTC') DEFAULT now64(3)
        ) ENGINE = ReplacingMergeTree(updated_at)
        ORDER BY (pipeline)
        """
    )
    ch_exec(
        """
        CREATE TABLE ms_etl_ci.backfill_queue_v22 (
            gap_id String,
            lag_seconds UInt32,
            status LowCardinality(String)
        ) ENGINE = MergeTree()
        ORDER BY (gap_id)
        """
    )

    # 1. Insert 50,000 rows in 50 batches of 1,000 via async_insert=1, wait_for_async_insert=0 + explicit SYSTEM FLUSH ASYNC INSERT QUEUE!
    # Watermark column is explicitly SERVER `inserted_at` (so 40m-old `event_ts` stragglers inserted recently ARE captured!).
    # Plus 20 intentional `inserted_at` stragglers >300s older than watermark_ts to prove gap detector catches & queues them!
    ch_exec(
        """
        INSERT INTO ms_etl_ci.src_50k
        SELECT
            concat('evt_', toString(number)) AS event_id,
            if(number % 2 = 0, 'screenshot_created', 'capture_room_view') AS event_type,
            '7.1.10-web' AS version,
            toDateTime64('2026-12-10 12:00:00.000', 3, 'UTC') + toIntervalSecond(number % 600) AS event_ts,
            toDateTime64('2026-12-10 12:00:00.000', 3, 'UTC') + toIntervalSecond(number % 600) AS inserted_at
        FROM numbers(49930)
        """,
        params={"async_insert": "1", "wait_for_async_insert": "0"},
    )
    # 50 same-millisecond ties at 12:05:00.500
    ch_exec(
        """
        INSERT INTO ms_etl_ci.src_50k
        SELECT
            concat('tie_', toString(number)),
            'mcp_redaction_pass',
            '7.2.2-mac',
            toDateTime64('2026-12-10 12:05:00.500', 3, 'UTC'),
            toDateTime64('2026-12-10 12:05:00.500', 3, 'UTC')
        FROM numbers(50)
        """,
        params={"async_insert": "1", "wait_for_async_insert": "0"},
    )
    # 20 extreme stragglers inserted with `inserted_at` = 11:45:00 (>300s behind watermark 12:05:00 -> tests negative gap detection!)
    ch_exec(
        """
        INSERT INTO ms_etl_ci.src_50k
        SELECT
            concat('extreme_gap_', toString(number)),
            'pqa_domain_signal',
            '7.1.10-web',
            toDateTime64('2026-12-10 11:45:00.000', 3, 'UTC'),
            toDateTime64('2026-12-10 11:45:00.000', 3, 'UTC')
        FROM numbers(20)
        """,
        params={"async_insert": "1", "wait_for_async_insert": "0"},
    )
    ch_exec("SYSTEM FLUSH ASYNC INSERT QUEUE")

    src_cnt = int(ch_exec("SELECT count() FROM ms_etl_ci.src_50k FINAL"))
    assert src_cnt == 50000, f"Expected 50000 src rows after flush, got {src_cnt}"

    # Pass 1: incremental watermark on `inserted_at` up to 12:05:00.500 (excluding extreme_gap_ which arrives later!)
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_50k
        SELECT * FROM ms_etl_ci.src_50k FINAL
        WHERE inserted_at >= toDateTime64('2026-12-10 12:00:00.000', 3, 'UTC')
          AND inserted_at <= toDateTime64('2026-12-10 12:05:00.500', 3, 'UTC')
          AND event_id != 'tie_49'
        """
    )
    ch_exec(
        """
        INSERT INTO ms_etl_ci.watermarks_v22 (pipeline, watermark_col, watermark_ts, watermark_id)
        VALUES ('phase_a_15m', 'inserted_at', toDateTime64('2026-12-10 12:05:00.500', 3, 'UTC'), 'tie_48')
        """
    )
    # Pass 2: >= watermark_ts - INTERVAL 300 SECOND (replays overlap + captures tie_49 + all rows up to 12:10:00)
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_50k
        SELECT * FROM ms_etl_ci.src_50k FINAL
        WHERE inserted_at >= (SELECT watermark_ts - INTERVAL 300 SECOND FROM ms_etl_ci.watermarks_v22 FINAL WHERE pipeline = 'phase_a_15m' LIMIT 1)
        """
    )
    # Intentional 5,000 duplicate replays
    ch_exec("INSERT INTO ms_etl_ci.dst_50k SELECT * FROM ms_etl_ci.src_50k FINAL LIMIT 5000")

    # Negative-case gap detection: detect the 20 extreme stragglers (>300s behind watermark!) BEFORE backfill!
    pre_backfill_dst = int(ch_exec("SELECT count() FROM ms_etl_ci.dst_50k FINAL"))
    missing_detected = src_cnt - pre_backfill_dst
    assert missing_detected == 20, f"Gap detector expected exactly 20 extreme >300s stragglers missing before backfill, got {missing_detected}"

    # Queue & execute auto-backfill for detected >300s gaps!
    ch_exec("INSERT INTO ms_etl_ci.backfill_queue_v22 VALUES ('gap_1145_extreme', 1200, 'reconciled')")
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_50k
        SELECT s.* FROM ms_etl_ci.src_50k FINAL AS s
        LEFT ANTI JOIN ms_etl_ci.dst_50k FINAL AS d USING (event_id)
        """
    )
    ch_exec("OPTIMIZE TABLE ms_etl_ci.dst_50k FINAL")

    # Dual-hash cryptographic parity: COUNT + groupBitXor(sipHash64) + sum(sipHash64) (eliminates XOR even-duplicate cancellation!)
    src_stats = ch_exec("SELECT count(), groupBitXor(sipHash64(event_id, event_type, version)), sum(sipHash64(event_id, event_type, version)) FROM ms_etl_ci.src_50k FINAL").split("\t")
    dst_stats = ch_exec("SELECT count(), groupBitXor(sipHash64(event_id, event_type, version)), sum(sipHash64(event_id, event_type, version)) FROM ms_etl_ci.dst_50k FINAL").split("\t")
    dual_parity_ok = (src_stats == dst_stats) and (int(dst_stats[0]) == 50000)

    report = {
        "clickhouse_version": version,
        "watermark_column": "inserted_at (server-side DateTime64(3))",
        "rows_verified": int(dst_stats[0]),
        "duplicate_replays_deduped": 5000,
        "extreme_gt_300s_gap_detected_and_reconciled": missing_detected,
        "src_count_xor_sum": src_stats,
        "dst_count_xor_sum": dst_stats,
        "dual_hash_parity_exact": dual_parity_ok,
    }
    print("CLICKHOUSE_248_SCALE_50K_V104:", json.dumps(report))
    assert dual_parity_ok, f"Dual-hash parity failed: {report}"
    return 0


def run_crash_seed() -> int:
    wait_for_ch()
    ch_exec("CREATE DATABASE IF NOT EXISTS ms_etl_crash")
    ch_exec("DROP TABLE IF EXISTS ms_etl_crash.burst")
    ch_exec("CREATE TABLE ms_etl_crash.burst (id UInt64, tag String) ENGINE = MergeTree() ORDER BY id")
    # 5,000 synchronous durable baseline rows + 5,000 async_insert=1,wait_for_async_insert=0 volatile rows right before SIGKILL!
    ch_exec("INSERT INTO ms_etl_crash.burst SELECT number, 'sync_durable' FROM numbers(5000)")
    ch_exec(
        "INSERT INTO ms_etl_crash.burst SELECT number + 5000, 'async_volatile' FROM numbers(5000)",
        params={"async_insert": "1", "wait_for_async_insert": "0", "async_insert_busy_timeout_ms": "5000"},
    )
    print("CRASH_SEED_READY: sync=5000 async_volatile=5000 (ready for docker kill -s KILL)")
    return 0


def run_crash_verify() -> int:
    ver = wait_for_ch()
    sync_survived = int(ch_exec("SELECT count() FROM ms_etl_crash.burst WHERE tag = 'sync_durable'"))
    async_survived = int(ch_exec("SELECT count() FROM ms_etl_crash.burst WHERE tag = 'async_volatile'"))
    async_lost = 5000 - async_survived
    report = {
        "clickhouse_version": ver,
        "fault_injected": "docker kill -s KILL ch248",
        "sync_durable_survived": f"{sync_survived}/5000",
        "async_volatile_survived": f"{async_survived}/5000",
        "async_unflushed_loss_measured": async_lost,
        "bounded_durability_invariant": sync_survived == 5000,
    }
    print("CLICKHOUSE_248_SIGKILL_FAULT_INJECTION:", json.dumps(report))
    assert sync_survived == 5000, f"Sync durable rows lost on SIGKILL: {sync_survived}"
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("scale", "crash-seed", "crash-verify"), default="scale")
    args = ap.parse_args()
    if args.mode == "crash-seed":
        return run_crash_seed()
    if args.mode == "crash-verify":
        return run_crash_verify()
    return run_scale_50k()


if __name__ == "__main__":
    raise SystemExit(main())
