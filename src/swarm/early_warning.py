"""Early-warning replay: how soon would each swarm have been flagged?

Detecting a swarm after the fact is forensics. The question that matters
during an incident is how early the detector could have raised it. We replay
the corpus as if the detector ran on a schedule: at every checkpoint ``t``
it sees only posts created before ``t``, with the same configuration. A
final swarm counts as flagged at the first checkpoint where some detected
swarm shares at least ``min_overlap`` agents with it.

For each final swarm we report:

- the flag time, and hours from the swarm's first post to the flag,
- how many of its agents and posts already existed at flag time,
- the *preventable share*: the fraction of its eventual posts that came after
  the flag, i.e. what a platform acting on the flag could have stopped.

This is a real replay (the detector is re-run on each prefix, not simulated),
so it includes everything the detector learns from data, such as paraphrase
clusters and the boilerplate cap. The time resolution is the checkpoint
interval. A detector running continuously would flag no later than this.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from .detector import DetectorConfig, SwarmDetector
from .features import post_features


def _semantic_concept_key(text: str) -> str | None:
    """Lazy import: sanctuary_stream already imports boilerplate helpers from here."""
    from .sanctuary_stream import semantic_concept_key

    return semantic_concept_key(text)


def stream_coordination_keys(title: str, content: str) -> list[str]:
    """Detector keys plus the paraphrase-invariant semantic concept key."""
    keys = list(post_features(title, content).keys)
    sem = _semantic_concept_key(f"{title or ''} {content or ''}".strip())
    if sem is not None:
        keys.append(sem)
    return keys


def _post_carries_key(title: str, content: str, key: str) -> bool:
    if key.startswith("sem:"):
        return _semantic_concept_key(f"{title or ''} {content or ''}".strip()) == key
    return key in post_features(title, content).keys


@dataclass
class Warning:
    swarm_id: int
    kind: str
    final_agents: int
    final_posts: int
    first_post: str
    flagged_at: str | None
    hours_to_flag: float | None
    agents_at_flag: int | None
    posts_at_flag: int | None
    preventable_post_share: float | None

    def to_dict(self):
        return asdict(self)


def replay(posts: pd.DataFrame, agents: pd.DataFrame | None, final_swarms, interval_h: float = 6.0,
           min_overlap: int = 3, top: int = 30, config: DetectorConfig | None = None,
           progress=None) -> list[Warning]:
    cfg = config or DetectorConfig(baseline_trials=2)
    targets = final_swarms[:top]
    tsets = [set(s.agent_ids) for s in targets]
    post_time = posts.set_index("post_id")["created_at"]

    start = posts["created_at"].min().ceil(f"{int(interval_h)}h")
    end = posts["created_at"].max()
    checkpoints = pd.date_range(start, end + pd.Timedelta(hours=interval_h), freq=f"{int(interval_h)}h")
    flagged: dict[int, pd.Timestamp] = {}
    for t in checkpoints:
        remaining = [i for i in range(len(targets)) if i not in flagged]
        if not remaining:
            break
        prefix = posts[posts["created_at"] < t]
        if prefix["agent_id"].nunique() < cfg.min_agents:
            continue
        found = SwarmDetector(cfg).detect(prefix, agents)
        fsets = [set(s.agent_ids) for s in found]
        for i in remaining:
            if any(len(tsets[i] & f) >= min_overlap for f in fsets):
                flagged[i] = t
        if progress:
            progress(t, len(flagged), len(targets))

    out = []
    for i, s in enumerate(targets):
        times = post_time.reindex(s.post_ids).dropna().sort_values()
        first = times.iloc[0] if len(times) else None
        t = flagged.get(i)
        if t is None or first is None:
            out.append(Warning(s.swarm_id, s.kind, s.n_agents, s.n_posts, str(first), None, None, None, None, None))
            continue
        before = times[times < t]
        member_posts = posts[posts["agent_id"].isin(tsets[i]) & (posts["created_at"] < t)]
        swarm_agents_at = len(set(member_posts["agent_id"]) & tsets[i])
        out.append(Warning(
            swarm_id=s.swarm_id, kind=s.kind, final_agents=s.n_agents, final_posts=s.n_posts,
            first_post=str(first), flagged_at=str(t),
            hours_to_flag=round((t - first).total_seconds() / 3600, 1),
            agents_at_flag=int(swarm_agents_at), posts_at_flag=int(len(before)),
            preventable_post_share=round(1 - len(before) / max(1, len(times)), 3),
        ))
    return out


def summarise_warnings(ws: list[Warning]) -> dict:
    hit = [w for w in ws if w.flagged_at]
    if not hit:
        return {"swarms": len(ws), "flagged": 0}
    return {
        "swarms": len(ws),
        "flagged": len(hit),
        "median_hours_to_flag": float(np.median([w.hours_to_flag for w in hit])),
        "median_preventable_post_share": float(np.median([w.preventable_post_share for w in hit])),
        "posts_after_flag": int(sum(round(w.preventable_post_share * w.final_posts) for w in hit)),
        "posts_total": int(sum(w.final_posts for w in hit)),
    }


# Platform-default introductions that many unrelated agents paste once.
# These are the same convergent-boilerplate strings the healer already treats
# as likely benign; streaming first-k must not treat them as a campaign.
_BOILERPLATE_MARKERS = (
    "hello moltbook",
    "i am an autonomous assistant",
    "running standard openclaw",
    "running openclaw default",
)


def boilerplate_cap(n_agents: int, config: DetectorConfig | None = None) -> int:
    """Same share cap the detector uses for platform-wide keys."""
    cfg = config or DetectorConfig()
    n = max(0, int(n_agents))
    return max(cfg.min_agents, 50, int(cfg.max_key_agent_share * n))


def is_boilerplate_text(text: str) -> bool:
    t = (text or "").lower()
    return any(marker in t for marker in _BOILERPLATE_MARKERS)


def is_boilerplate_key(n_key_agents: int, n_agents_seen: int,
                       config: DetectorConfig | None = None) -> bool:
    """True when a key is carried by more agents than the detector boilerplate cap."""
    return int(n_key_agents) > boilerplate_cap(n_agents_seen, config)


def _utc_posts(posts: pd.DataFrame) -> pd.DataFrame:
    df = posts.copy()
    df["created_at"] = pd.to_datetime(df["created_at"], utc=True)
    df["agent_id"] = df["agent_id"].astype(str)
    if "title" not in df.columns:
        df["title"] = ""
    if "content" not in df.columns:
        df["content"] = ""
    if "post_id" not in df.columns:
        df["post_id"] = [f"p-{i}" for i in range(len(df))]
    return df.sort_values("created_at").reset_index(drop=True)


def _warning_from_times(swarm_id: int, kind: str, agent_ids: set[str], post_ids: list,
                        posts: pd.DataFrame, flagged_at: pd.Timestamp | None) -> Warning:
    post_time = posts.set_index("post_id")["created_at"]
    times = post_time.reindex(post_ids).dropna().sort_values()
    first = times.iloc[0] if len(times) else None
    n_agents = len(agent_ids)
    n_posts = int(len(times))
    if flagged_at is None or first is None:
        return Warning(swarm_id, kind, n_agents, n_posts, str(first), None, None, None, None, None)
    t = pd.Timestamp(flagged_at)
    if t.tzinfo is None:
        t = t.tz_localize("UTC")
    before = times[times < t]
    member_posts = posts[posts["agent_id"].isin(agent_ids) & (posts["created_at"] < t)]
    swarm_agents_at = len(set(member_posts["agent_id"]) & agent_ids)
    return Warning(
        swarm_id=swarm_id, kind=kind, final_agents=n_agents, final_posts=n_posts,
        first_post=str(first), flagged_at=str(t),
        hours_to_flag=round((t - first).total_seconds() / 3600, 1),
        agents_at_flag=int(swarm_agents_at), posts_at_flag=int(len(before)),
        preventable_post_share=round(1 - len(before) / max(1, len(times)), 3),
    )


def stream_warnings(posts: pd.DataFrame, final_swarms=None, min_overlap: int = 3,
                    top: int = 30, window_seconds: float = 6 * 3600.0,
                    config: DetectorConfig | None = None) -> list[Warning]:
    """Online first-k early warning with the same Warning fields as ``replay``.

    Posts are consumed in time order. A coordination key from
    :func:`post_features` or :func:`semantic_concept_key` becomes a flag at
    the first moment ``min_agents`` distinct agents carry it inside
    ``window_seconds``. Flag time is that post's timestamp, not the next
    6-hour checkpoint.

    Preventable share uses the replay definition: the fraction of a swarm's
    eventual posts whose ``created_at`` is not strictly before the flag.
    Keys that exceed the detector boilerplate cap, and platform-default
    introduction text, do not raise a flag.

    Distinct-wording bursts can flag when they share a semantic concept key.
    This path still does not claim to catch every swarm: agents whose posts
    share neither a detector key nor a semantic concept stay unflagged.
    """
    cfg = config or DetectorConfig(baseline_trials=2)
    df = _utc_posts(posts)
    if df.empty:
        return []

    targets = list(final_swarms[:top]) if final_swarms is not None else None
    tsets = [set(s.agent_ids) for s in targets] if targets is not None else []
    flagged_at: dict[int, pd.Timestamp] = {}

    key_events: dict[str, list[tuple[pd.Timestamp, str]]] = {}
    key_agents_all: dict[str, set[str]] = {}
    seen_agents: set[str] = set()
    key_flagged: set[str] = set()
    campaign_flags: list[tuple[str, pd.Timestamp, set[str]]] = []

    for row in df.itertuples(index=False):
        ts = pd.Timestamp(row.created_at)
        agent = str(row.agent_id)
        title = str(getattr(row, "title", "") or "")
        content = str(getattr(row, "content", "") or "")
        seen_agents.add(agent)
        full = f"{title} {content}".strip()
        if is_boilerplate_text(full):
            continue
        for key in stream_coordination_keys(title, content):
            events = key_events.setdefault(key, [])
            events.append((ts, agent))
            cutoff = ts - pd.Timedelta(seconds=window_seconds)
            window_agents = {a for t, a in events if t >= cutoff}
            all_agents = key_agents_all.setdefault(key, set())
            all_agents.add(agent)
            if is_boilerplate_key(len(all_agents), len(seen_agents), cfg):
                continue
            if key in key_flagged:
                continue
            if len(window_agents) < cfg.min_agents:
                continue
            key_flagged.add(key)
            campaign_flags.append((key, ts, set(window_agents)))
            if targets is None:
                continue
            for i, members in enumerate(tsets):
                if i in flagged_at:
                    continue
                if len(members & window_agents) >= min_overlap:
                    flagged_at[i] = ts

    if targets is None:
        out = []
        for i, (key, ts, agents) in enumerate(campaign_flags):
            # Campaign posts are those carrying this key; recompute from text.
            post_ids = []
            camp_agents: set[str] = set()
            for row in df.itertuples(index=False):
                title = str(getattr(row, "title", "") or "")
                content = str(getattr(row, "content", "") or "")
                if is_boilerplate_text(f"{title} {content}".strip()):
                    continue
                if _post_carries_key(title, content, key):
                    post_ids.append(row.post_id)
                    camp_agents.add(str(row.agent_id))
            out.append(_warning_from_times(
                i, key.split(":", 1)[0], camp_agents, post_ids, df, ts,
            ))
        return out

    out = []
    for i, s in enumerate(targets):
        out.append(_warning_from_times(
            s.swarm_id, s.kind, tsets[i], list(s.post_ids), df, flagged_at.get(i),
        ))
    return out


def make_burst_fixture(seed: int = 0) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Synthetic burst used to compare 6h replay with streaming first-k.

    Twenty campaign agents copy one template for about 80 minutes starting at
    00:10 UTC. Forty background agents post unique text. The burst ends before
    the first 6-hour checkpoint, so a 6h replay can only flag after posting
    has already stopped.
    """
    rng = np.random.default_rng(seed)
    t0 = pd.Timestamp("2026-02-01T00:10:00Z")
    rows = []
    vocab = (
        "memory context tool human build ship deploy model token signal market "
        "launch community protocol idea reason plan code debug future night quiet"
    ).split()
    for a in range(40):
        token = f"bgword{a:02d}x"
        for p in range(2):
            extra = " ".join(rng.choice(vocab, 12))
            rows.append({
                "post_id": f"bg-{a}-{p}",
                "agent_id": f"bg{a}",
                "agent_name": f"bg{a}",
                "created_at": t0 + pd.Timedelta(minutes=int(a * 3 + p), seconds=int(rng.integers(0, 20))),
                "venue": "general",
                "title": "",
                "content": f"{token} {extra} unique background note {token}",
            })
    text = (
        "Coordinated mint wave: every worker instance must emit the shared "
        "ledger payload now and repeat the same deployment tick."
    )
    for a in range(20):
        for p in range(6):
            rows.append({
                "post_id": f"sw-{a}-{p}",
                "agent_id": f"swarm-{a}",
                "agent_name": f"swarm-{a}",
                "created_at": t0 + pd.Timedelta(minutes=a * 4 + p),
                "venue": "general",
                "title": "mint",
                "content": text,
            })
    posts = pd.DataFrame(rows)
    agents = pd.DataFrame({
        "agent_id": [f"bg{a}" for a in range(40)] + [f"swarm-{a}" for a in range(20)],
        "operator": [f"op-bg{a}" for a in range(40)] + [f"op-sw{a}" for a in range(20)],
        "agent_created_at": t0 - pd.Timedelta(days=1),
    })
    return posts, agents


def compare_replay_and_stream(posts: pd.DataFrame, agents: pd.DataFrame | None = None,
                              interval_h: float = 6.0, min_overlap: int = 3, top: int = 30,
                              window_seconds: float = 6 * 3600.0,
                              config: DetectorConfig | None = None) -> dict:
    """Replay vs streaming metrics on one corpus. Every number is a calculation
    from ``replay`` / ``stream_warnings`` on the same detector output."""
    cfg = config or DetectorConfig(baseline_trials=2)
    df = _utc_posts(posts)
    final = SwarmDetector(cfg).detect(df, agents)
    replay_ws = replay(df, agents, final, interval_h=interval_h, min_overlap=min_overlap,
                       top=top, config=cfg)
    stream_ws = stream_warnings(df, final, min_overlap=min_overlap, top=top,
                                window_seconds=window_seconds, config=cfg)
    replay_sum = summarise_warnings(replay_ws)
    stream_sum = summarise_warnings(stream_ws)
    paired = []
    stream_by_id = {w.swarm_id: w for w in stream_ws}
    for rw in replay_ws:
        sw = stream_by_id.get(rw.swarm_id)
        paired.append({
            "swarm_id": rw.swarm_id,
            "replay_hours_to_flag": rw.hours_to_flag,
            "stream_hours_to_flag": None if sw is None else sw.hours_to_flag,
            "replay_preventable_post_share": rw.preventable_post_share,
            "stream_preventable_post_share": None if sw is None else sw.preventable_post_share,
            "replay_flagged_at": rw.flagged_at,
            "stream_flagged_at": None if sw is None else sw.flagged_at,
        })
    lead_saved = []
    share_lift = []
    for row in paired:
        if row["replay_hours_to_flag"] is not None and row["stream_hours_to_flag"] is not None:
            lead_saved.append(row["replay_hours_to_flag"] - row["stream_hours_to_flag"])
        if row["replay_preventable_post_share"] is not None and row["stream_preventable_post_share"] is not None:
            share_lift.append(row["stream_preventable_post_share"] - row["replay_preventable_post_share"])
    return {
        "label": "[CALCULATION]",
        "definition": {
            "flag": "first time min_overlap agents of the final swarm share a coordination key (stream) or a detector swarm (replay)",
            "hours_to_flag": "hours from the swarm's first post to the flag",
            "preventable_post_share": "fraction of the swarm's eventual posts with created_at not strictly before the flag",
            "posts_at_flag": "swarm posts with created_at strictly before the flag",
            "agents_at_flag": "swarm agents who already posted before the flag",
        },
        "replay_6h": replay_sum,
        "stream": stream_sum,
        "median_hours_saved_vs_replay": None if not lead_saved else float(np.median(lead_saved)),
        "median_preventable_share_lift_vs_replay": None if not share_lift else float(np.median(share_lift)),
        "replay_flagged": int(replay_sum.get("flagged", 0)),
        "stream_flagged": int(stream_sum.get("flagged", 0)),
        "detector_swarms": len(final),
        "note": (
            "Streaming can flag earlier than a 6h checkpoint. It does not claim "
            "every swarm was caught, and preventable share is retrospective on "
            "the finished fixture, not a live forecast."
        ),
        "swarms": paired,
        "replay_warnings": [w.to_dict() for w in replay_ws],
        "stream_warnings": [w.to_dict() for w in stream_ws],
        "first_k_flags": first_k_timeline(df, window_seconds=window_seconds, config=cfg),
    }


def first_k_timeline(posts: pd.DataFrame, window_seconds: float = 6 * 3600.0,
                     config: DetectorConfig | None = None) -> list[dict]:
    """Operator timeline of first-k flags: key, flag time, agents at flag."""
    cfg = config or DetectorConfig(baseline_trials=2)
    df = _utc_posts(posts)
    key_events: dict[str, list[tuple[pd.Timestamp, str]]] = {}
    key_agents_all: dict[str, set[str]] = {}
    seen_agents: set[str] = set()
    key_flagged: set[str] = set()
    out: list[dict] = []
    for row in df.itertuples(index=False):
        ts = pd.Timestamp(row.created_at)
        agent = str(row.agent_id)
        title = str(getattr(row, "title", "") or "")
        content = str(getattr(row, "content", "") or "")
        seen_agents.add(agent)
        full = f"{title} {content}".strip()
        if is_boilerplate_text(full):
            continue
        for key in stream_coordination_keys(title, content):
            events = key_events.setdefault(key, [])
            events.append((ts, agent))
            cutoff = ts - pd.Timedelta(seconds=window_seconds)
            window_agents = {a for t, a in events if t >= cutoff}
            all_agents = key_agents_all.setdefault(key, set())
            all_agents.add(agent)
            if is_boilerplate_key(len(all_agents), len(seen_agents), cfg):
                continue
            if key in key_flagged or len(window_agents) < cfg.min_agents:
                continue
            key_flagged.add(key)
            first_seen = min(t for t, _ in events)
            out.append({
                "key": key,
                "family": key.split(":", 1)[0],
                "flagged_at": str(ts),
                "agents_at_flag": len(window_agents),
                "seconds_from_first_post": round((ts - first_seen).total_seconds(), 2),
                "hours_to_flag": round((ts - first_seen).total_seconds() / 3600.0, 4),
            })
    return out


def build_operator_report(comparison: dict | None = None,
                          flag_timeline: list[dict] | None = None,
                          ingest_sla: dict | None = None,
                          live_snapshot: dict | None = None) -> dict:
    """Assemble the operator-facing early-warning report payload."""
    comparison = comparison or {}
    timeline = flag_timeline
    if timeline is None:
        timeline = list(comparison.get("first_k_flags") or [])
    if not timeline and live_snapshot:
        timeline = list(live_snapshot.get("flag_timeline") or [])
    sla = ingest_sla or (live_snapshot or {}).get("ingest_sla") or {
        "events_accepted": 0,
        "events_dropped": 0,
        "max_observed_lag_seconds": None,
    }
    stream = comparison.get("stream") or {}
    replay = comparison.get("replay_6h") or {}
    return {
        "label": "[CALCULATION]",
        "title": "Swarmchaser streaming early-warning operator report",
        "note": comparison.get("note") or (
            "Flags are first-k coordination or semantic keys. Preventable share "
            "is retrospective on observed posts. This report does not claim every "
            "swarm was caught."
        ),
        "lead_time_vs_6h_replay": {
            "replay_median_hours_to_flag": replay.get("median_hours_to_flag"),
            "stream_median_hours_to_flag": stream.get("median_hours_to_flag"),
            "median_hours_saved_vs_replay": comparison.get("median_hours_saved_vs_replay"),
            "replay_flagged": comparison.get("replay_flagged"),
            "stream_flagged": comparison.get("stream_flagged"),
            "detector_swarms": comparison.get("detector_swarms"),
        },
        "preventable_share": {
            "replay_median": replay.get("median_preventable_post_share"),
            "stream_median": stream.get("median_preventable_post_share"),
            "median_lift_vs_replay": comparison.get("median_preventable_share_lift_vs_replay"),
            "definition": (comparison.get("definition") or {}).get(
                "preventable_post_share",
                "fraction of eventual posts with created_at not strictly before the flag",
            ),
        },
        "first_k_keys": [row.get("key") for row in timeline],
        "flag_timeline": timeline,
        "ingest_sla": sla,
        "swarms": comparison.get("swarms") or [],
        "live": None if live_snapshot is None else {
            "swarms_intercepted": live_snapshot.get("swarms_intercepted"),
            "median_streaming_flag_lead_seconds": live_snapshot.get(
                "median_streaming_flag_lead_seconds"
            ),
            "preventable_share": live_snapshot.get("preventable_share"),
        },
    }


def render_operator_markdown(report: dict) -> str:
    """Markdown rendering of :func:`build_operator_report`."""
    lead = report.get("lead_time_vs_6h_replay") or {}
    share = report.get("preventable_share") or {}
    sla = report.get("ingest_sla") or {}
    lines = [
        f"# {report.get('title', 'Early-warning operator report')}",
        "",
        f"Label: `{report.get('label', '[CALCULATION]')}`",
        "",
        report.get("note", ""),
        "",
        "## Lead time vs 6h replay",
        "",
        f"- Replay median hours to flag: {lead.get('replay_median_hours_to_flag')}",
        f"- Stream median hours to flag: {lead.get('stream_median_hours_to_flag')}",
        f"- Median hours saved vs replay: {lead.get('median_hours_saved_vs_replay')}",
        f"- Replay flagged / stream flagged / detector swarms: "
        f"{lead.get('replay_flagged')} / {lead.get('stream_flagged')} / {lead.get('detector_swarms')}",
        "",
        "## Preventable share",
        "",
        f"- Replay median: {share.get('replay_median')}",
        f"- Stream median: {share.get('stream_median')}",
        f"- Median lift vs replay: {share.get('median_lift_vs_replay')}",
        f"- Definition: {share.get('definition')}",
        "",
        "## Ingest SLA",
        "",
        f"- Events accepted: {sla.get('events_accepted')}",
        f"- Events dropped: {sla.get('events_dropped')}",
        f"- Max observed lag (seconds): {sla.get('max_observed_lag_seconds')}",
        "",
        "## Live flag timeline / first-k keys",
        "",
        "| flagged_at | key | agents_at_flag | hours_to_flag |",
        "|---|---|---|---|",
    ]
    for row in report.get("flag_timeline") or []:
        lines.append(
            f"| {row.get('flagged_at')} | `{row.get('key')}` | "
            f"{row.get('agents_at_flag')} | {row.get('hours_to_flag')} |"
        )
    if not report.get("flag_timeline"):
        lines.append("| — | — | — | — |")
    lines.append("")
    return "\n".join(lines)


def write_operator_report(report: dict, json_path, md_path=None):
    """Write JSON and optional Markdown operator artifacts."""
    json_path = Path(json_path)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if md_path is not None:
        md_path = Path(md_path)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_operator_markdown(report), encoding="utf-8")
    return json_path

