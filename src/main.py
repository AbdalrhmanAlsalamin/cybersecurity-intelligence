"""Command-line entry point.

    python -m src.main run --mode daily
    python -m src.main run --mode backfill --start 2026-11-01 --end 2026-11-30
    python -m src.main run --mode monthly [--month 2026-11] [--force]
    python -m src.main validate
    python -m src.main notify --kind auto|failure
    python -m src.main schedule-check --cron "0 6 * * *"
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import timedelta
from zoneinfo import ZoneInfo

from src.common.logsetup import setup_logging
from src.common.timeutil import parse_date_arg, utcnow
from src.config.settings import load_settings


def _gh_output(**kv) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{k}={v}" for k, v in kv.items()]
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


# Scheduled crons (UTC) and the Asia/Amman UTC offset each one is meant for.
# Jordan has used permanent UTC+3 since 2022, so 06:00 UTC == 09:00 Amman.
# The 05:00 UTC cron exists only so the schedule keeps working if Jordan ever
# reintroduces a UTC+4 summer time; the guard lets exactly one of them run.
SCHEDULES = {"0 6 * * *": 3, "0 5 * * *": 4}


def cmd_schedule_check(args, settings) -> int:
    tz = ZoneInfo(settings.timezone)
    now = utcnow()
    offset_h = int(now.astimezone(tz).utcoffset() / timedelta(hours=1))
    local = now.astimezone(tz)
    if args.event != "schedule":
        _gh_output(should_run="true", reason="manual")
        return 0
    expected = SCHEDULES.get(args.cron.strip())
    if expected is None:
        _gh_output(should_run="false", reason=f"unknown cron {args.cron}")
        return 0
    if offset_h != expected:
        _gh_output(should_run="false", reason=f"cron for UTC+{expected} but Amman is UTC+{offset_h}")
        return 0
    state_path = settings.data_dir / "state.json"
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("last_daily_local_date") == local.date().isoformat():
            _gh_output(should_run="false", reason="daily run already completed today")
            return 0
    _gh_output(should_run="true", reason=f"Amman local time {local:%Y-%m-%d %H:%M}")
    return 0


def cmd_run(args, settings) -> int:
    from src.pipeline import run

    only = set(args.sources.split(",")) if args.sources else None
    month = None
    if args.month:
        y, m = args.month.split("-")
        month = (int(y), int(m))
    summary = run(settings, args.mode,
                  start=parse_date_arg(args.start) if args.start else None,
                  end=parse_date_arg(args.end) if args.end else None,
                  force_monthly=args.force, only=only, month=month)
    d = summary.get("daily") or {}
    m = summary.get("monthly") or {}
    _gh_output(new_cves=len(d.get("new", [])), monthly_report=m.get("md", ""), errors=len(summary["errors"]))
    return 0


def cmd_validate(args, settings) -> int:
    from src.processing.validate import validate_all

    problems = validate_all(settings.root, settings.data_dir, settings.reports_dir)
    for p in problems:
        print("PROBLEM:", p)
    print("Validation passed" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_notify(args, settings) -> int:
    import logging

    from src.notifications.compose import compose_daily, compose_failure, compose_monthly
    from src.notifications.emailer import SmtpConfig, send_email

    log = logging.getLogger("cvi.notify")
    cfg = SmtpConfig.from_env()
    if cfg is None:
        log.warning("Email not configured (SMTP_HOST / EMAIL_FROM / EMAIL_TO missing); no email sent.")
        return 0 if not args.strict else 1
    prefix = settings.get("email.subject_prefix", "[CVE Intel]")
    max_rows = int(settings.get("email.max_rows_in_email", 40))
    repo = settings.repo_url
    run_url = None
    if os.environ.get("GITHUB_RUN_ID") and repo:
        run_url = f"{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    if args.kind == "failure":
        stage_file = settings.run_dir / "stage"
        stage = args.stage or (stage_file.read_text(encoding="utf-8").strip() if stage_file.exists() else "unknown")
        send_email(cfg, *compose_failure(stage, run_url, args.details, prefix))
        return 0
    if args.kind == "test":
        send_email(cfg, f"{prefix} Test email", "SMTP configuration works.\n", None)
        return 0
    summary = json.loads((settings.run_dir / "summary.json").read_text(encoding="utf-8"))
    sha = os.environ.get("CVI_COMMIT_SHA")
    if not sha:
        try:
            sha = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            sha = None
    sent = 0
    if summary.get("daily"):
        send_email(cfg, *compose_daily(summary, repo, sha, prefix, max_rows))
        sent += 1
    if summary.get("monthly"):
        send_email(cfg, *compose_monthly(summary, repo, sha, prefix, max_rows))
        sent += 1
    if not sent:
        log.info("Nothing to notify for mode %s", summary.get("mode"))
    return 0


def main(argv=None) -> int:
    settings = load_settings()
    setup_logging(settings.secret_values())
    p = argparse.ArgumentParser(prog="cvi")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--mode", choices=["daily", "backfill", "monthly"], default="daily")
    r.add_argument("--start")
    r.add_argument("--end")
    r.add_argument("--month", help="YYYY-MM for --mode monthly (default: previous month)")
    r.add_argument("--force", action="store_true", help="regenerate a FINAL monthly report (old copy kept in history/)")
    r.add_argument("--sources", help="comma-separated source keys to run (default: all enabled)")
    sub.add_parser("validate")
    n = sub.add_parser("notify")
    n.add_argument("--kind", choices=["auto", "failure", "test"], default="auto")
    n.add_argument("--stage")
    n.add_argument("--details")
    n.add_argument("--strict", action="store_true", help="exit non-zero when email is not configured")
    s = sub.add_parser("schedule-check")
    s.add_argument("--cron", default="")
    s.add_argument("--event", default="schedule")
    args = p.parse_args(argv)
    handlers = {"run": cmd_run, "validate": cmd_validate, "notify": cmd_notify, "schedule-check": cmd_schedule_check}
    return handlers[args.cmd](args, settings)


if __name__ == "__main__":
    sys.exit(main())
