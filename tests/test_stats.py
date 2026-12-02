import re
from datetime import UTC, datetime, timedelta

from minisiem.countries import COUNTRY_NAMES
from minisiem.models import Event
from minisiem.stats import _country, render_markdown
from minisiem.storage import SQLiteStorage


def test_country_table_covers_iso_3166():
    assert len(COUNTRY_NAMES) >= 249
    assert all(re.fullmatch(r"[A-Z]{2}", code) for code in COUNTRY_NAMES)
    assert all(name and name.strip() == name for name in COUNTRY_NAMES.values())


def test_country_labels():
    # Codes that used to come out bare because the old table only knew ~20 countries.
    assert _country("BE") == "Belgium (BE)"
    assert _country("SE") == "Sweden (SE)"
    assert _country("AU") == "Australia (AU)"
    assert _country("AD") == "Andorra (AD)"
    # Existing labels are unchanged.
    assert _country("TR") == "Türkiye (TR)"
    assert _country("RU") == "Russia (RU)"
    assert _country("KR") == "South Korea (KR)"
    assert _country("US") == "United States (US)"
    # Unknown codes stay as they are; missing ones are "Unknown".
    assert _country("ZZ") == "ZZ"
    assert _country("??") == "Unknown"
    assert _country(None) == "Unknown"


def _ssh_failed(ts, ip, invalid_user=False):
    return Event(
        ts=ts,
        source="auth",
        type="ssh_failed",
        src_ip=ip,
        user="admin",
        fields={"method": "password", "invalid_user": invalid_user},
    )


def _invalid_user(ts, ip):
    return Event(ts=ts, source="auth", type="ssh_invalid_user", src_ip=ip, user="admin")


def test_top_ips_ordered_by_attempts_not_duplicate_lines(tmp_path):
    """With password auth an invalid user logs two lines for one attempt. The table shows
    attempts, so it must also be sorted by attempts."""
    db = SQLiteStorage(tmp_path / "siem.db")
    ts = datetime.now(UTC) - timedelta(hours=1)
    events = []
    # 203.0.113.1: 4 attempts by invalid users = 8 lines
    for _ in range(4):
        events += [_invalid_user(ts, "203.0.113.1"), _ssh_failed(ts, "203.0.113.1", True)]
    # 203.0.113.2: 6 attempts on an existing account = 6 lines
    events += [_ssh_failed(ts, "203.0.113.2") for _ in range(6)]
    db.add_events(events)
    db.commit()

    rows = db.top_ips(0)
    assert [(r["ip"], r["ssh"]) for r in rows] == [("203.0.113.2", 6), ("203.0.113.1", 4)]
    md = render_markdown(db, days=30)
    db.close()
    assert md.index("| 1 | `203.0.113.x` | Unknown | 6 |") < md.index("| 4 | 0 |")
