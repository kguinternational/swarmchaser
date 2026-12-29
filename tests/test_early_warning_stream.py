"""Streaming early warning vs 6h replay on a planted burst fixture."""

from __future__ import annotations

import pandas as pd

from src.swarm.detector import DetectorConfig, SwarmDetector
from src.swarm.early_warning import (
    compare_replay_and_stream,
    make_burst_fixture,
    replay,
    stream_warnings,
    summarise_warnings,
)
from src.swarm.sanctuary_stream import StreamingSanctuaryInterceptor


def test_streaming_flags_planted_burst_earlier_than_6h_replay():
    posts, agents = make_burst_fixture(seed=0)
    cfg = DetectorConfig(baseline_trials=2)
    comparison = compare_replay_and_stream(posts, agents, interval_h=6.0, config=cfg)

    assert comparison["label"] == "[CALCULATION]"
    assert comparison["detector_swarms"] >= 1
    assert comparison["replay_flagged"] >= 1
    assert comparison["stream_flagged"] >= 1

    swarm_rows = [
        row for row in comparison["swarms"]
        if row["stream_hours_to_flag"] is not None and row["replay_hours_to_flag"] is not None
        and row["stream_preventable_post_share"] is not None
    ]
    assert swarm_rows, "planted burst must be flagged by both paths"

    # The campaign swarm is the high-preventable-share row under streaming.
    best = max(swarm_rows, key=lambda r: r["stream_preventable_post_share"])
    assert best["stream_hours_to_flag"] < best["replay_hours_to_flag"]
    assert best["stream_preventable_post_share"] > best["replay_preventable_post_share"]
    assert comparison["median_hours_saved_vs_replay"] > 0
    assert comparison["stream"]["median_hours_to_flag"] < comparison["replay_6h"]["median_hours_to_flag"]
    # Honest: streaming is not claimed to flag more swarms than the detector found.
    assert comparison["stream_flagged"] <= comparison["detector_swarms"]


def test_stream_warning_fields_match_replay_definitions():
    posts, agents = make_burst_fixture(seed=0)
    cfg = DetectorConfig(baseline_trials=2)
    final = SwarmDetector(cfg).detect(posts, agents)
    streamed = stream_warnings(posts, final, config=cfg)
    replayed = replay(posts, agents, final, interval_h=6.0, config=cfg)
    assert streamed and replayed
    hit = next(w for w in streamed if w.flagged_at)
    assert hit.hours_to_flag is not None
    assert hit.agents_at_flag is not None
    assert hit.posts_at_flag is not None
    assert hit.preventable_post_share is not None
    assert 0.0 <= hit.preventable_post_share <= 1.0
    summary = summarise_warnings(streamed)
    assert "median_hours_to_flag" in summary
    assert "median_preventable_post_share" in summary


def test_two_agent_coincidence_is_not_flagged():
    t0 = pd.Timestamp("2026-02-01T00:10:00Z")
    text = (
        "Two agents happened to paste the same long status line within a few minutes "
        "without a third participant joining the coincidence."
    )
    posts = pd.DataFrame([
        {
            "post_id": f"d-{i}",
            "agent_id": f"dyad-{i}",
            "agent_name": f"dyad-{i}",
            "created_at": t0 + pd.Timedelta(minutes=i),
            "venue": "general",
            "title": "",
            "content": text,
        }
        for i in range(2)
    ])
    warnings = stream_warnings(posts)
    assert warnings == []
    alerts, summary = StreamingSanctuaryInterceptor(min_agents=3).process_stream(posts)
    assert alerts == []
    assert summary.active_swarms_intercepted_at_birth == 0


def test_boilerplate_keys_do_not_raise_streaming_flags():
    t0 = pd.Timestamp("2026-02-01T00:10:00Z")
    posts = pd.DataFrame([
        {
            "post_id": f"b-{i}",
            "agent_id": f"intro-{i}",
            "agent_name": f"intro-{i}",
            "created_at": t0 + pd.Timedelta(seconds=i * 4),
            "venue": "introductions",
            "title": "",
            "content": "hello moltbook i am an autonomous assistant running standard openclaw default template",
        }
        for i in range(60)
    ])
    assert stream_warnings(posts) == []
