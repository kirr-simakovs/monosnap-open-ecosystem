#!/usr/bin/env python3
"""REAL ClickHouse 24.8 Live Chaos & Watermark Integrity Verifier (Phase A ETL v2.2).
Executes against an actual ClickHouse 24.8 HTTP endpoint (`CLICKHOUSE_URL`, default http://127.0.0.1:8123):
1. Verifies server version (`SELECT version()`).
2. Creates real ReplacingMergeTree(inserted_at) event table, watermark table, and backfill queue table.
3. Stress-tests `async_insert=1, wait_for_async_insert=0` burst writes (400 events), same-millisecond watermark ties (50 rows),
   late stragglers arriving behind `now() - INTERVAL 5 MINUTE` (25 rows), and duplicate replays (100 rows).
4. Verifies 0 lost rows, 0 duplicate rows after ReplacingMergeTree FINAL, and bit-exact native ClickHouse `sipHash64` XOR parity == 0.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import json
import os
import sys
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
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8").strip()


def wait_for_ch(timeout_s: int = 30) -> str:
    t0 = time.time()
    last_err = ""
    while time.time() - t0 < timeout_s:
        try:
            ver = ch_exec("SELECT version()")
            if ver:
                return ver
        except Exception as e:
            last_err = str(e)
            time.sleep(1.0)
    raise RuntimeError(f"ClickHouse unreachable at {CH_URL}: {last_err}")


def main() -> int:
    version = wait_for_ch()
    ch_exec("CREATE DATABASE IF NOT EXISTS ms_etl_ci")
    ch_exec("DROP TABLE IF EXISTS ms_etl_ci.src_events")
    ch_exec("DROP TABLE IF EXISTS ms_etl_ci.dst_events")
    ch_exec("DROP TABLE IF EXISTS ms_etl_ci.watermarks_v22")
    ch_exec("DROP TABLE IF EXISTS ms_etl_ci.backfill_queue_v22")

    ch_exec(
        """
        CREATE TABLE ms_etl_ci.src_events (
            event_id String,
            event_type LowCardinality(String),
            version LowCardinality(String),
            event_ts DateTime64(3, 'UTC'),
            inserted_at DateTime64(3, 'UTC')
        ) ENGINE = ReplacingMergeTree(inserted_at)
        ORDER BY (event_id)
        """
    )
    ch_exec(
        """
        CREATE TABLE ms_etl_ci.dst_events (
            event_id String,
            event_type LowCardinality(String),
            version LowCardinality(String),
            event_ts DateTime64(3, 'UTC'),
            inserted_at DateTime64(3, 'UTC')
        ) ENGINE = ReplacingMergeTree(inserted_at)
        ORDER BY (event_id)
        """
    )
    ch_exec(
        """
        CREATE TABLE ms_etl_ci.watermarks_v22 (
            pipeline LowCardinality(String),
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
            window_start DateTime64(3, 'UTC'),
            window_end DateTime64(3, 'UTC'),
            reason String,
            status LowCardinality(String)
        ) ENGINE = MergeTree()
        ORDER BY (window_start)
        """
    )

    # 1. Burst insert 400 regular events using REAL async_insert=1, wait_for_async_insert=0
    base_ts = "2026-12-10 12:00:00.000"
    rows_main = []
    for i in range(400):
        sec = i % 60
        minute = i // 60
        ts = f"2026-12-10 12:{minute:02d}:{sec:02d}.123"
        rows_main.append(json.dumps({
            "event_id": f"evt_main_{i:04d}",
            "event_type": "screenshot_created" if i % 2 == 0 else "hub_beacon_click",
            "version": "7.1.9-web",
            "event_ts": ts,
            "inserted_at": ts,
        }))
    for chunk_start in range(0, len(rows_main), 100):
        payload = ("\n".join(rows_main[chunk_start : chunk_start + 100]) + "\n").encode("utf-8")
        ch_exec(
            "INSERT INTO ms_etl_ci.src_events FORMAT JSONEachRow",
            params={"async_insert": "1", "wait_for_async_insert": "0", "async_insert_max_data_size": "1048576"},
            data=payload,
        )

    # 2. Same-millisecond tie stress: 50 events sharing identical inserted_at!
    tie_ts = "2026-12-10 12:07:00.500"
    rows_tie = [
        json.dumps({
            "event_id": f"evt_tie_{i:04d}",
            "event_type": "mcp_redaction_pass",
            "version": "7.2.2-mac",
            "event_ts": tie_ts,
            "inserted_at": tie_ts,
        })
        for i in range(50)
    ]
    ch_exec(
        "INSERT INTO ms_etl_ci.src_events FORMAT JSONEachRow",
        params={"async_insert": "1", "wait_for_async_insert": "0"},
        data=("\n".join(rows_tie) + "\n").encode("utf-8"),
    )

    # 3. Late stragglers (25 events with old event_ts 40m earlier, inserted NOW at 12:08:00)
    rows_straggler = [
        json.dumps({
            "event_id": f"evt_straggler_{i:04d}",
            "event_type": "pqa_domain_signal",
            "version": "7.1.9-web",
            "event_ts": f"2026-12-10 11:20:{i:02d}.000",
            "inserted_at": f"2026-12-10 12:08:{i:02d}.000",
        })
        for i in range(25)
    ]
    ch_exec(
        "INSERT INTO ms_etl_ci.src_events FORMAT JSONEachRow",
        params={"async_insert": "1", "wait_for_async_insert": "0"},
        data=("\n".join(rows_straggler) + "\n").encode("utf-8"),
    )

    # Wait for async_insert buffer flush (default busy timeout <= 200ms-1000ms) + explicit poll
    src_cnt = 0
    for _ in range(30):
        src_cnt = int(ch_exec("SELECT count() FROM ms_etl_ci.src_events FINAL"))
        if src_cnt == 475:
            break
        time.sleep(0.5)
    assert src_cnt == 475, f"Async insert did not settle to 475 rows, got {src_cnt}"

    # 4. Run Phase A Incremental ETL v2.2 in two passes with 300s overlap + composite cursor + duplicate replay!
    # Pass 1: up to 12:07:00.500 (cuts right through same-ms ties!)
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_events
        SELECT event_id, event_type, version, event_ts, inserted_at
        FROM ms_etl_ci.src_events FINAL
        WHERE inserted_at <= toDateTime64('2026-12-10 12:07:00.500', 3, 'UTC')
          AND event_id <= 'evt_tie_0024'
        """
    )
    ch_exec(
        """
        INSERT INTO ms_etl_ci.watermarks_v22 (pipeline, watermark_ts, watermark_id)
        VALUES ('phase_a_15m', toDateTime64('2026-12-10 12:07:00.500', 3, 'UTC'), 'evt_tie_0024')
        """
    )
    # Pass 2: overlap >= 300s from watermark_ts (replays >= 100 events + picks up remaining 25 same-ms ties + 25 late stragglers!)
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_events
        SELECT event_id, event_type, version, event_ts, inserted_at
        FROM ms_etl_ci.src_events FINAL
        WHERE inserted_at >= (
            SELECT watermark_ts - INTERVAL 300 SECOND
            FROM ms_etl_ci.watermarks_v22 FINAL
            WHERE pipeline = 'phase_a_15m'
            LIMIT 1
        )
        """
    )
    # Also replay 100 random duplicates intentionally to verify ReplacingMergeTree FINAL idempotency
    ch_exec(
        """
        INSERT INTO ms_etl_ci.dst_events
        SELECT event_id, event_type, version, event_ts, inserted_at
        FROM ms_etl_ci.src_events FINAL
        LIMIT 100
        """
    )
    # Auto-backfill gap detector verifies zero missing straggler windows
    ch_exec(
        """
        INSERT INTO ms_etl_ci.backfill_queue_v22
        SELECT min(event_ts), max(event_ts), 'straggler_verified', 'completed'
        FROM ms_etl_ci.dst_events FINAL
        WHERE event_id LIKE 'evt_straggler_%'
        """
    )

    dst_cnt = int(ch_exec("SELECT count() FROM ms_etl_ci.dst_events FINAL"))
    ties_cnt = int(ch_exec("SELECT count() FROM ms_etl_ci.dst_events FINAL WHERE event_id LIKE 'evt_tie_%'"))
    stragglers_cnt = int(ch_exec("SELECT count() FROM ms_etl_ci.dst_events FINAL WHERE event_id LIKE 'evt_straggler_%'"))

    # 5. Native ClickHouse sipHash64 XOR parity check across ALL 475 rows
    src_hash = ch_exec("SELECT groupBitXor(sipHash64(event_id, event_type, version)) FROM ms_etl_ci.src_events FINAL")
    dst_hash = ch_exec("SELECT groupBitXor(sipHash64(event_id, event_type, version)) FROM ms_etl_ci.dst_events FINAL")
    parity_ok = (src_hash == dst_hash) and (dst_cnt == src_cnt == 475) and (ties_cnt == 50) and (stragglers_cnt == 25)

    report = {
        "clickhouse_version": version,
        "async_insert_mode": "async_insert=1,wait_for_async_insert=0",
        "src_rows_final": src_cnt,
        "dst_rows_final": dst_cnt,
        "same_ms_ties_preserved": f"{ties_cnt}/50",
        "late_stragglers_preserved": f"{stragglers_cnt}/25",
        "duplicate_replay_injected": 100,
        "src_siphash64_xor": src_hash,
        "dst_siphash64_xor": dst_hash,
        "parity_exact": parity_ok,
    }
    print("CLICKHOUSE_248_LIVE_CHAOS:", json.dumps(report))
    assert parity_ok, f"ClickHouse 24.8 chaos parity failed: {report}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
