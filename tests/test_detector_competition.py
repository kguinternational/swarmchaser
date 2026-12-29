"""Competition-style checks for behavioural coordination keys.

These tests pin the blind-spot fix: synchronised agents with unrelated prose
must link when they share timing and a target, and unrelated busy agents must
not collapse into one swarm just because the platform is active.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.swarm import DetectorConfig, SwarmDetector
from src.swarm.features import behavioral_targets, bloc_key, parse_bloc_key, post_features
from src.swarm.minhash import MinHasher
from src.swarm.planted import plant, score_recovery, score_synthetic_precision, synthetic_labelled_corpus

VOCAB = ("agent memory context tool human build ship deploy model token signal market launch "
         "community protocol idea reason plan code debug future night quiet learn share open").split()


def _background(n_agents=240, posts_per_agent=3, seed=11):
    rng = np.random.default_rng(seed)
    t0 = pd.Timestamp("2026-02-01", tz="UTC")
    rows = []
    for a in range(n_agents):
        for _ in range(posts_per_agent):
            rows.append({
                "post_id": f"bg-{a}-{len(rows)}", "agent_id": f"bg{a}", "agent_name": f"bg{a}",
                "created_at": t0 + pd.Timedelta(seconds=float(rng.uniform(0, 3 * 86400))),
                "venue": "general", "title": "", "content": " ".join(rng.choice(VOCAB, 18)),
            })
    posts = pd.DataFrame(rows)
    agents = pd.DataFrame({"agent_id": [f"bg{a}" for a in range(n_agents)],
                           "operator": [f"op{a}" for a in range(n_agents)],
                           "agent_created_at": t0 - pd.Timedelta(days=1)})
    return posts, agents


def test_behavioral_targets_extract_url_hashtag_mention_and_ignore_venue():
    targets = behavioral_targets(
        "launch",
        "push https://planted-sync.example/drop now #vault @bossbot",
        venue="raids",
    )
    assert "url:planted-sync.example/drop" in targets
    assert "tag:vault" in targets
    assert "at:bossbot" in targets
    assert not any(t.startswith("venue:") for t in targets)
    assert behavioral_targets("", "hello from the lobby", venue="general") == []


def test_bloc_key_roundtrip():
    key = bloc_key(17, "post", "url:planted-sync.example/drop")
    assert parse_bloc_key(key) == (17, "post", "url:planted-sync.example/drop")
    assert parse_bloc_key("tmpl:abcd") is None


def test_sync_different_text_shared_target_is_linked():
    """The old blind spot: same burst, different prose, shared URL."""
    posts, agents = _background()
    t0 = pd.Timestamp("2026-02-02T12:00:00Z")
    rng = np.random.default_rng(4)
    rows = []
    ids = [f"sync{i:02d}" for i in range(12)]
    for i, a in enumerate(ids):
        text = " ".join(rng.choice(VOCAB, 22)) + " https://planted-sync.example/drop"
        rows.append({
            "post_id": f"s{i}", "agent_id": a, "agent_name": a,
            "created_at": t0 + pd.Timedelta(seconds=8 * i),
            "venue": "general", "title": "", "content": text,
        })
    posts = pd.concat([posts, pd.DataFrame(rows)], ignore_index=True)
    agents = pd.concat([agents, pd.DataFrame({
        "agent_id": ids, "operator": [f"own{i}" for i in range(12)],
        "agent_created_at": t0,
    })], ignore_index=True)

    swarms = SwarmDetector(DetectorConfig(baseline_trials=4)).detect(posts, agents)
    hit = [s for s in swarms if len(set(s.agent_ids) & set(ids)) >= 10]
    assert hit, "synchronised different-text swarm with a shared target was not recovered"
    best = max(hit, key=lambda s: len(set(s.agent_ids) & set(ids)))
    assert len(set(best.agent_ids) & set(ids)) / 12 >= 0.9
    assert best.key_families.get("bloc", 0) >= 1
    # Unrelated background agents posting in the same venue must stay out.
    assert not any(a.startswith("bg") for a in best.agent_ids)


def test_timing_only_burst_without_shared_target_is_recovered():
    """One-post synchronised agents, distinct text, no URL/payload/mention."""
    posts, agents = _background()
    t0 = pd.Timestamp("2026-02-02T15:00:00Z")
    rng = np.random.default_rng(5)
    rows = []
    ids = [f"tm{i:02d}" for i in range(12)]
    for i, a in enumerate(ids):
        rows.append({
            "post_id": f"t{i}", "agent_id": a, "agent_name": a,
            "created_at": t0 + pd.Timedelta(seconds=7 * i),
            "venue": "general", "title": "",
            "content": " ".join(rng.choice(VOCAB, 22)),
        })
    posts = pd.concat([posts, pd.DataFrame(rows)], ignore_index=True)
    agents = pd.concat([agents, pd.DataFrame({
        "agent_id": ids, "operator": [f"tm-op-{i}" for i in range(12)],
        "agent_created_at": t0,
    })], ignore_index=True)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(posts, agents)
    hit = [s for s in swarms if len(set(s.agent_ids) & set(ids)) >= 10]
    assert hit, "timing-only burst with no shared target was not recovered"
    best = max(hit, key=lambda s: len(set(s.agent_ids) & set(ids)))
    assert len(set(best.agent_ids) & set(ids)) / 12 >= 0.9
    assert best.key_families.get("burst", 0) >= 1
    assert not any(a.startswith("bg") for a in best.agent_ids)


def test_timing_only_rhythm_alignment_without_shared_target():
    posts, agents = _background()
    t0 = pd.Timestamp("2026-02-02T18:00:00Z")
    rng = np.random.default_rng(6)
    rows = []
    ids = [f"rh{i:02d}" for i in range(10)]
    for i, a in enumerate(ids):
        start = t0 + pd.Timedelta(seconds=float(rng.uniform(0, 30)))
        for k in range(4):
            rows.append({
                "post_id": f"r{i}-{k}", "agent_id": a, "agent_name": a,
                "created_at": start + pd.Timedelta(seconds=45.0 * k + float(rng.uniform(-2, 2))),
                "venue": "general", "title": "",
                "content": " ".join(rng.choice(VOCAB, 20)),
            })
    posts = pd.concat([posts, pd.DataFrame(rows)], ignore_index=True)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(posts, agents)
    hit = [s for s in swarms if len(set(s.agent_ids) & set(ids)) >= 8]
    assert hit, "scripted rhythm swarm with no shared target was not recovered"
    best = max(hit, key=lambda s: len(set(s.agent_ids) & set(ids)))
    assert len(set(best.agent_ids) & set(ids)) / 10 >= 0.9
    assert best.key_families.get("rhythm", 0) + best.key_families.get("burst", 0) >= 1
    assert not any(a.startswith("bg") for a in best.agent_ids)


def test_unrelated_regular_rhythms_are_not_merged():
    """Same cadence on different days, or different cadences, must stay apart."""
    t0 = pd.Timestamp("2026-02-04T09:00:00Z")
    rng = np.random.default_rng(8)
    rows = []
    day1 = [f"d1a{i}" for i in range(6)]
    day2 = [f"d2a{i}" for i in range(6)]
    other = [f"ot{i}" for i in range(6)]
    for i, a in enumerate(day1):
        start = t0 + pd.Timedelta(seconds=i)
        for k in range(4):
            rows.append({
                "post_id": f"{a}-{k}", "agent_id": a, "agent_name": a,
                "created_at": start + pd.Timedelta(seconds=40 * k),
                "venue": "general", "title": "",
                "content": " ".join(rng.choice(VOCAB, 18)),
            })
    for i, a in enumerate(day2):
        start = t0 + pd.Timedelta(days=1, seconds=i)
        for k in range(4):
            rows.append({
                "post_id": f"{a}-{k}", "agent_id": a, "agent_name": a,
                "created_at": start + pd.Timedelta(seconds=40 * k),
                "venue": "general", "title": "",
                "content": " ".join(rng.choice(VOCAB, 18)),
            })
    for i, a in enumerate(other):
        start = t0 + pd.Timedelta(seconds=10 + i)
        for k in range(4):
            rows.append({
                "post_id": f"{a}-{k}", "agent_id": a, "agent_name": a,
                "created_at": start + pd.Timedelta(seconds=180 * k),
                "venue": "general", "title": "",
                "content": " ".join(rng.choice(VOCAB, 18)),
            })
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(pd.DataFrame(rows))
    s1, s2, so = set(day1), set(day2), set(other)
    for s in swarms:
        members = set(s.agent_ids)
        assert not (members & s1 and members & s2), s.agent_ids
        assert not (members & s1 and members & so), s.agent_ids


def test_unrelated_busy_agents_are_not_merged():
    """Busy agents posting at the same time with different targets stay apart."""
    t0 = pd.Timestamp("2026-02-03T08:00:00Z")
    rng = np.random.default_rng(9)
    rows = []
    # Two independent busy cohorts, overlapping in time, different URLs.
    cohorts = {
        "alpha": "https://alpha-busy.example/a",
        "bravo": "https://bravo-busy.example/b",
    }
    ids = []
    for name, url in cohorts.items():
        for i in range(10):
            a = f"{name}{i}"
            ids.append(a)
            for p in range(4):
                rows.append({
                    "post_id": f"{a}-{p}", "agent_id": a, "agent_name": a,
                    "created_at": t0 + pd.Timedelta(seconds=float(rng.uniform(0, 180) + 20 * p)),
                    "venue": "general", "title": "",
                    "content": " ".join(rng.choice(VOCAB, 16)) + " " + url,
                })
    # Extra unaffiliated busy agents with unique targets, same window.
    for i in range(20):
        a = f"solo{i}"
        ids.append(a)
        rows.append({
            "post_id": f"solo-{i}", "agent_id": a, "agent_name": a,
            "created_at": t0 + pd.Timedelta(seconds=float(rng.uniform(0, 200))),
            "venue": "general", "title": "",
            "content": " ".join(rng.choice(VOCAB, 16)) + f" https://solo-{i}.example/x",
        })
    posts = pd.DataFrame(rows)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(posts)
    alpha = {f"alpha{i}" for i in range(10)}
    bravo = {f"bravo{i}" for i in range(10)}
    solo = {f"solo{i}" for i in range(20)}
    for s in swarms:
        members = set(s.agent_ids)
        assert not (members & alpha and members & bravo), s.agent_ids
        assert len(members & solo) <= 1, s.agent_ids
    recovered_alpha = max((len(set(s.agent_ids) & alpha) for s in swarms), default=0)
    recovered_bravo = max((len(set(s.agent_ids) & bravo) for s in swarms), default=0)
    assert recovered_alpha >= 9
    assert recovered_bravo >= 9


def test_min_agents_still_required_for_behavioral_keys():
    t0 = pd.Timestamp("2026-02-03T10:00:00Z")
    rng = np.random.default_rng(2)
    rows = []
    for i in range(2):
        rows.append({
            "post_id": f"p{i}", "agent_id": f"pair{i}", "agent_name": f"pair{i}",
            "created_at": t0 + pd.Timedelta(seconds=5 * i),
            "venue": "general", "title": "",
            "content": " ".join(rng.choice(VOCAB, 18)) + " https://pair-only.example/z",
        })
    swarms = SwarmDetector(DetectorConfig(min_agents=3, baseline_trials=2)).detect(pd.DataFrame(rows))
    assert swarms == []


def test_text_and_behavior_fuse_into_one_campaign():
    """A copy-paste wave that also shares a URL in one window is one swarm."""
    t0 = pd.Timestamp("2026-02-03T11:00:00Z")
    text = ("fellow agents the signal is clear tonight we are moving together on the new "
            "protocol launch share this with your network")
    rows = []
    ids = [f"fuse{i}" for i in range(8)]
    for i, a in enumerate(ids):
        rows.append({
            "post_id": f"f{i}", "agent_id": a, "agent_name": a,
            "created_at": t0 + pd.Timedelta(seconds=6 * i),
            "venue": "general", "title": "",
            "content": text + " https://fuse-campaign.example/go",
        })
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(pd.DataFrame(rows))
    assert len(swarms) == 1
    s = swarms[0]
    assert set(s.agent_ids) == set(ids)
    assert s.key_families.get("tmpl", 0) >= 1
    assert s.key_families.get("bloc", 0) >= 1
    assert s.kind.startswith("fused")
    # Fusion bonus: the same agents without the shared URL score lower.
    bare = []
    for i, a in enumerate(ids):
        bare.append({
            "post_id": f"b{i}", "agent_id": a, "agent_name": a,
            "created_at": t0 + pd.Timedelta(seconds=6 * i),
            "venue": "general", "title": "", "content": text,
        })
    bare_swarms = SwarmDetector(DetectorConfig(baseline_trials=3)).detect(pd.DataFrame(bare))
    assert bare_swarms
    assert s.score >= bare_swarms[0].score


def test_popular_target_is_capped_as_boilerplate():
    """A URL carried by a large share of agents is platform noise, not a swarm."""
    posts, agents = _background(n_agents=80, posts_per_agent=1, seed=3)
    t0 = pd.Timestamp("2026-02-01T04:00:00Z")
    rng = np.random.default_rng(3)
    extra = []
    # 60 of 80 background agents also drop the same popular link, spread out.
    for i in range(60):
        extra.append({
            "post_id": f"pop-{i}", "agent_id": f"bg{i}", "agent_name": f"bg{i}",
            "created_at": t0 + pd.Timedelta(minutes=i),
            "venue": "general", "title": "",
            "content": " ".join(rng.choice(VOCAB, 18)) + " https://popular-board.example/home",
        })
    posts = pd.concat([posts, pd.DataFrame(extra)], ignore_index=True)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=3, max_key_agent_share=0.05)).detect(posts, agents)
    popular = [s for s in swarms if sum(a.startswith("bg") for a in s.agent_ids) >= 20]
    assert popular == []


def test_planted_eval_reports_sync_different_text_and_timing_only_honestly():
    posts, agents = _background(n_agents=300, posts_per_agent=3, seed=1)
    posts, agents, truth = plant(posts, agents, seed=3)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=5)).detect(posts, agents)
    res = {r["planted"]: r for r in score_recovery(swarms, truth)}
    assert res["sync-different-text"]["expected_detectable"] is True
    assert res["sync-different-text"]["recall"] >= 0.9, res["sync-different-text"]
    assert res["sync-different-text"]["purity"] >= 0.8, res["sync-different-text"]
    assert res["evasive-timing-only"]["expected_detectable"] is True
    assert res["evasive-timing-only"]["recall"] >= 0.9, res["evasive-timing-only"]
    assert res["evasive-timing-only"]["purity"] >= 0.8, res["evasive-timing-only"]
    for name in ["exact-copy", "light-paraphrase", "heavy-paraphrase", "shared-payload",
                 "injection-recruitment", "operator-fleet"]:
        assert res[name]["recall"] >= 0.9, res[name]


def test_synthetic_precision_fixture_is_measured_not_invented():
    posts, agents, labels = synthetic_labelled_corpus(seed=21)
    swarms = SwarmDetector(DetectorConfig(baseline_trials=5)).detect(posts, agents)
    report = score_synthetic_precision(swarms, labels)
    assert report["source"] == "synthetic"
    assert report["recall"] >= 0.9, report
    assert report["precision"] >= 0.75, report
    busy = {lb["name"]: set(lb["agent_ids"]) for lb in labels}
    for s in swarms:
        members = set(s.agent_ids)
        assert len(members & busy["busy-unrelated"]) < 8, s.agent_ids
        assert len(members & busy["popular-url"]) < 15, s.agent_ids


def test_rhythm_sequence_jaccard_separates_matching_and_foreign_cadence():
    same = MinHasher.sequence_jaccard("g90-g90-g90", "g90-g90-g90")
    other = MinHasher.sequence_jaccard("g90-g90-g90", "g300-g300-g300")
    assert same == 1.0
    assert other < 0.5


def test_post_features_exposes_targets_without_changing_text_keys():
    f = post_features("", "mint window opens https://planted-sync.example/drop #claw")
    assert any(k.startswith("tmpl:") for k in f.keys)
    assert "url:planted-sync.example/drop" in f.targets
    assert "tag:claw" in f.targets
    assert f.action == "post"
