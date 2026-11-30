"""Date/time helpers. All stored timestamps are UTC ISO-8601 strings."""
from __future__ import annotations

import calendar
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

UTC = timezone.utc


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_dt(value) -> datetime | None:
    """Parse the many timestamp formats used by feeds. Returns aware UTC or None."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC)
    s = str(value).strip()
    try:
        s2 = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s2)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        pass
    from email.utils import parsedate_to_datetime

    try:
        dt = parsedate_to_datetime(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d %b %Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def parse_date_arg(s: str) -> date:
    """Strict YYYY-MM-DD validation for CLI / workflow inputs."""
    try:
        return datetime.strptime(s.strip(), "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValueError(f"Invalid date {s!r}; expected YYYY-MM-DD") from exc


def local_now(tz: str) -> datetime:
    return datetime.now(ZoneInfo(tz))


def month_key(dt: datetime | str | None) -> str | None:
    d = parse_dt(dt) if not isinstance(dt, datetime) else dt
    return d.strftime("%Y-%m") if d else None


def month_bounds(year: int, month: int) -> tuple[datetime, datetime]:
    """[start, end] of a calendar month in UTC (end = last second)."""
    last = calendar.monthrange(year, month)[1]
    return (datetime(year, month, 1, tzinfo=UTC), datetime(year, month, last, 23, 59, 59, tzinfo=UTC))


def previous_month(d: date) -> tuple[int, int]:
    first = d.replace(day=1)
    prev = first - timedelta(days=1)
    return prev.year, prev.month


def month_folder(year: int, month: int) -> str:
    return f"{month:02d}-{calendar.month_name[month]}"


def split_windows(start: datetime, end: datetime, max_days: int):
    """Yield (s, e) sub-windows no longer than max_days (NVD allows 120)."""
    cur = start
    step = timedelta(days=max_days)
    while cur < end:
        nxt = min(cur + step, end)
        yield cur, nxt
        cur = nxt
