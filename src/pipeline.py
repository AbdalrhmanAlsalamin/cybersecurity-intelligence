"""End-to-end run: collect -> correlate/deduplicate -> enrich -> report -> save -> validate."""
from __future__ import annotations

import json
import logging
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Any

from src.common.http import HttpClient
from src.common.timeutil import UTC, iso, local_now, parse_dt, previous_month, utcnow
from src.config.settings import Settings
from src.data_sources.base import CollectContext, CollectResult
from src.data_sources.registry import build_collectors
from src.notifications.compose import brief
from src.processing.correlate import Correlator
from src.processing.store import Database
from src.processing.validate import validate_all
from src.reporting.builders import (ReportExistsError, build_daily, build_day_pages, build_index, build_monthly,
                                    monthly_paths)

log = logging.getLogger("cvi.pipeline")


class StageTracker:
    """Writes the current stage to .run/stage so a failure email can name it."""

    def __init__(self, run_dir: Path):
        self.path = run_dir / "stage"
        run_dir.mkdir(parents=True, exist_ok=True)

    def __call__(self, stage: str) -> None:
        log.info("=== stage: %s ===", stage)
        self.path.write_text(stage, encoding="utf-8")


def compute_window(settings: Settings, db: Database, mode: str, start: date | None, end: date | None,
                   now: datetime) -> tuple[datetime, datetime]:
    if mode == "backfill":
        if not start or not end:
            raise ValueError("backfill requires --start and --end (YYYY-MM-DD)")
        if end < start:
            raise ValueError("--end is before --start")
        w0 = datetime.combine(start, time.min, UTC)
        w1 = min(datetime.combine(end, time(23, 59, 59), UTC), now)
        return w0, w1
    last = parse_dt(db.state.get("last_window_end"))
    if last:
        w0 = last - timedelta(hours=int(settings.get("daily.overlap_hours", 2)))
    else:
        w0 = now - timedelta(hours=int(settings.get("daily.bootstrap_lookback_hours", 26)))
    w0 = max(w0, now - timedelta(days=int(settings.get("daily.max_window_days", 30))))
    return w0, now


def _months_in(w0: datetime, w1: datetime) -> list[tuple[int, int]]:
    out, y, m = [], w0.year, w0.month
    while (y, m) <= (w1.year, w1.month):
        out.append((y, m))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def _month_finished(y: int, m: int, now: datetime) -> bool:
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    return now >= datetime(ny, nm, 1, tzinfo=UTC)


def run(settings: Settings, mode: str, start: date | None = None, end: date | None = None,
        force_monthly: bool = False, http: HttpClient | None = None, only: set[str] | None = None,
        month: tuple[int, int] | None = None) -> dict[str, Any]:
    stage = StageTracker(settings.run_dir)
    now = utcnow()
    local_day = local_now(settings.timezone).date()
    http = http or HttpClient()

    stage("load-database")
    db = Database(settings.data_dir).load()
    purged = db.purge_before(str(settings.get("tracking_start", "2026-11-01"))[:10])
    if purged:
        log.info("Removed %d CVEs published before tracking_start (not displayed or stored)", purged)
    summary: dict[str, Any] = {"mode": mode, "local_date": local_day.isoformat(), "started_at": iso(now),
                               "errors": [], "source_stats": {}, "daily": None, "monthly": None, "index": None}
    corr = Correlator(db, settings, now)
    nvd_ok = True

    if mode in ("daily", "backfill"):
        w0, w1 = compute_window(settings, db, mode, start, end, now)
        summary["window"] = [iso(w0), iso(w1)]
        log.info("Mode %s, window %s → %s", mode, iso(w0), iso(w1))
        collectors = build_collectors(settings.sources, only)
        ctx = CollectContext(settings=settings, http=http, window_start=w0, window_end=w1, mode=mode,
                             tracked_ids=set(db.records))

        stage("collect")
        results: dict[str, CollectResult] = {}
        nvd = next((c for c in collectors if c.type_name == "nvd"), None)
        for c in [x for x in collectors if x.phase == "collect"]:
            try:
                res = c.collect(ctx)
            except Exception as exc:  # unavailable/broken source never stops the run
                log.exception("Source %s failed", c.key)
                res = CollectResult(errors=[f"{c.org_name}: {type(exc).__name__}: {exc}"])
            results[c.key] = res
            summary["source_stats"][c.key] = dict(res.stats, errors=len(res.errors))
            summary["errors"] += res.errors
            if c is nvd and res.errors:
                nvd_ok = False
            log.info("Source %-18s %s", c.key, res.stats or "")
            for e in res.errors:
                log.warning("Source %s issue: %s", c.key, e)
        if mode == "backfill" and nvd is not None and not nvd_ok:
            raise RuntimeError("NVD (primary source) failed during backfill; aborting so no incomplete archive is committed")

        stage("correlate")
        for key, res in results.items():
            if res.official:
                corr.apply_official(res.official)
        for key, res in results.items():
            corr.apply_evidence(res.evidence)
        lookup = (lambda ids: nvd.lookup(ctx, ids)) if nvd else None
        import os
        max_lookups = int(settings.get("correlation.max_nvd_lookups_per_run_with_key", 1000) if os.environ.get("NVD_API_KEY")
                          else settings.get("correlation.max_nvd_lookups_per_run", 150))
        corr.resolve_pending(lookup, max_lookups)
        corr.expire_unverified()
        corr.prune_aliases()

        stage("enrich")
        cutoff = now - timedelta(days=int(settings.get("enrichment.epss_refresh_days", 120)))
        ctx.tracked_ids = {r["id"] for r in db.active()
                           if r["id"] in corr.new_ids or r.get("kev") or r.get("attention")
                           or (parse_dt(r.get("published")) or now) >= cutoff}
        for c in [x for x in collectors if x.phase == "enrich"]:
            try:
                res = c.collect(ctx)
            except Exception as exc:
                log.exception("Enrichment %s failed", c.key)
                res = CollectResult(errors=[f"{c.org_name}: {type(exc).__name__}: {exc}"])
            summary["source_stats"][c.key] = dict(res.stats, errors=len(res.errors))
            summary["errors"] += res.errors
            corr.apply_evidence(res.evidence)
        corr.prune_aliases()
        summary["correlation"] = corr.stats

    stage("report")
    rows: dict[str, dict] = {}
    if mode == "daily":
        d = build_daily(settings, db, corr, local_day, (parse_dt(summary["window"][0]), parse_dt(summary["window"][1])), summary["errors"])
        alert_ids = [c for c in list(corr.new_ids) + list(corr.changes)
                     if db.get(c) and (db.get(c).get("kev") or (db.get(c).get("exploitation") or {}).get("status")
                                       or (db.get(c).get("zero_day") or {}).get("flag"))
                     and (c in corr.new_ids or any(x["type"] in ("kev", "exploitation", "zero_day") for x in corr.changes.get(c, [])))]
        attention_ids = [c for c in list(corr.new_ids) + list(corr.changes)
                         if db.get(c) and db.get(c).get("attention")
                         and (c in corr.new_ids or any(x["type"] == "attention" for x in corr.changes.get(c, [])))]
        d["alert_ids"] = list(dict.fromkeys(alert_ids))
        d["attention_ids"] = list(dict.fromkeys(attention_ids))
        for c in set(d["alert_ids"]) | set(d["attention_ids"]) | set(d["crit_high"]) | set(d["important_updates"]):
            rows[c] = brief(db.get(c))
        d["rows"] = rows
        summary["daily"] = d
        # keep the current month's archive continuously updated (interim)
        build_monthly(settings, db, now.year, now.month, final=False)
        # finalise the previous month once it is over (on the 1st, or the next successful run)
        py, pm = previous_month(now.date())
        tracking_month = str(settings.get("tracking_start", "2026-11-01"))[:7]
        if f"{py}-{pm:02d}" >= tracking_month and db.state.get("last_finalized_month", "") < f"{py}-{pm:02d}":
            summary["monthly"] = _finalize(settings, db, py, pm, force_monthly)
    elif mode == "backfill":
        last = None
        for (y, m) in _months_in(parse_dt(summary["window"][0]), parse_dt(summary["window"][1])):
            final = _month_finished(y, m, now)
            try:
                last = build_monthly(settings, db, y, m, final=final, force=force_monthly)
            except ReportExistsError as exc:
                log.warning("%s", exc)
                summary["errors"].append(str(exc))
                continue
            if final:
                db.state["last_finalized_month"] = max(db.state.get("last_finalized_month", ""), f"{y}-{m:02d}")
        if last:
            last["rows"] = {c: brief(db.get(c)) for c in set(last["notable"]) | set(last["attention"]) if db.get(c)}
            summary["monthly"] = last
    elif mode == "monthly":
        y, m = month or previous_month(now.date())
        summary["monthly"] = _finalize(settings, db, y, m, force_monthly)
    summary["day_pages"] = len(build_day_pages(settings, db))   # all days: later updates to a CVE refresh its row
    summary["index"] = build_index(settings, db)

    stage("save-database")
    if mode in ("daily", "backfill"):
        if nvd_ok and mode == "daily":
            db.state["last_window_end"] = summary["window"][1]
        if mode == "daily":
            db.state["last_daily_local_date"] = local_day.isoformat()
        db.state["last_run"] = {"mode": mode, "finished_at": iso(utcnow()), "window": summary.get("window"),
                                "new": len(corr.new_ids), "updated": len(corr.changes), "errors": len(summary["errors"])}
        if mode == "backfill" and not db.state.get("last_window_end") and nvd_ok:
            db.state["last_window_end"] = summary["window"][1]
    db.save()

    stage("validate")
    problems = validate_all(settings.root, settings.data_dir, settings.reports_dir)
    if problems:
        for p in problems[:50]:
            log.error("VALIDATION: %s", p)
        raise RuntimeError(f"Validation failed with {len(problems)} problem(s): {problems[0]}")
    summary["validation"] = "passed"
    summary["finished_at"] = iso(utcnow())
    summary["totals"] = {"database": len(db.records), "unverified": sum(1 for u in db.unverified.values() if u.get("status") != "expired")}
    (settings.run_dir / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    stage("done")
    return summary


def _finalize(settings, db, y: int, m: int, force: bool) -> dict[str, Any] | None:
    paths = monthly_paths(settings, y, m)
    try:
        res = build_monthly(settings, db, y, m, final=True, force=force)
    except ReportExistsError as exc:
        log.warning("%s", exc)
        db.state["last_finalized_month"] = max(db.state.get("last_finalized_month", ""), f"{y}-{m:02d}")
        return None
    db.state["last_finalized_month"] = max(db.state.get("last_finalized_month", ""), f"{y}-{m:02d}")
    res["rows"] = {c: brief(db.get(c)) for c in set(res["notable"]) | set(res["attention"]) if db.get(c)}
    log.info("Finalised monthly archive %s", paths["md"])
    return res
