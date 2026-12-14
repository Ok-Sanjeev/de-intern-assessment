import json
import logging
import re
import sqlite3
import time
from typing import Any

import requests

API_BASE_URL = "http://127.0.0.1:8000/api/v1/assets"
DB_PATH = "assets.db"

DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_RETRIES = 5
DEFAULT_BACKOFF_SECONDS = 0.5
MAX_BACKOFF_SECONDS = 10.0

logger = logging.getLogger(__name__)

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(^|_)(api_key|apikey|secret|token|password|passwd|pwd|credential|credentials|"
    r"private_key|access_key|auth|email|phone|ssn)(_|$)",
    re.IGNORECASE,
)
_EMAIL_VALUE_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_SECRET_VALUE_PATTERN = re.compile(r"\b(sk-live-[A-Za-z0-9_-]+|tok_secret_[A-Za-z0-9_-]+)\b")


def init_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Initialize the SQLite database schema and seed default asset owners."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS asset_owners (
            owner_id TEXT PRIMARY KEY,
            owner_name TEXT NOT NULL,
            department TEXT NOT NULL
        )
        """
    )
    cur.executemany(
        "INSERT OR IGNORE INTO asset_owners (owner_id, owner_name, department) VALUES (?, ?, ?)",
        [
            ("own-1", "Alice Sharma", "Security"),
            ("own-2", "Bob Verma", "Data Platform"),
            ("own-3", "Charlie Rao", "AI Engineering"),
        ],
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS cloud_assets (
            asset_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            owner_id TEXT,
            provider TEXT,
            risk_score INTEGER,
            region TEXT,
            raw_metadata TEXT,
            FOREIGN KEY (owner_id) REFERENCES asset_owners(owner_id)
        )
        """
    )
    conn.commit()
    return conn


def _parse_retry_after(header_value: str | None, fallback_delay: float) -> float:
    """Parse numeric Retry-After header seconds, falling back to backoff delay."""
    if not header_value:
        return fallback_delay
    try:
        delay = float(header_value.strip())
        return max(0.0, min(delay, MAX_BACKOFF_SECONDS))
    except ValueError:
        return fallback_delay


def _fetch_page_with_retries(
    session: requests.Session,
    base_url: str,
    page: int,
    max_retries: int,
    timeout: float,
) -> dict[str, Any]:
    """Fetch a single API page with bounded retries for 429, 5xx, and network errors."""
    last_error: Exception | None = None

    for attempt in range(max_retries + 1):
        backoff = min(DEFAULT_BACKOFF_SECONDS * (2**attempt), MAX_BACKOFF_SECONDS)
        try:
            resp = session.get(base_url, params={"page": page}, timeout=timeout)

            if resp.status_code == 429:
                delay = _parse_retry_after(resp.headers.get("Retry-After"), backoff)
                last_error = requests.HTTPError(f"429 Too Many Requests for page {page}", response=resp)
                if attempt < max_retries:
                    logger.warning("Rate limited on page %s (attempt %s/%s); retrying in %.2fs", page, attempt + 1, max_retries, delay)
                    time.sleep(delay)
                    continue
                raise last_error

            if 500 <= resp.status_code < 600:
                last_error = requests.HTTPError(f"{resp.status_code} Server Error for page {page}", response=resp)
                if attempt < max_retries:
                    logger.warning("Server error %s on page %s (attempt %s/%s); retrying in %.2fs", resp.status_code, page, attempt + 1, max_retries, backoff)
                    time.sleep(backoff)
                    continue
                raise last_error

            resp.raise_for_status()
            payload = resp.json()
            if not isinstance(payload, dict):
                raise ValueError(f"Expected JSON object for page {page}, got {type(payload).__name__}")
            return payload

        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError, ValueError) as exc:
            last_error = exc
            if attempt < max_retries:
                logger.warning("Transient error on page %s (%s); retrying in %.2fs", page, type(exc).__name__, backoff)
                time.sleep(backoff)
                continue
            raise
        except requests.exceptions.RequestException as exc:
            # Non-retryable 4xx client errors (other than 429 handled above) fail immediately.
            raise exc

    if last_error is not None:
        raise last_error
    raise RuntimeError(f"Failed to fetch page {page}")


def fetch_all_assets(
    base_url: str = API_BASE_URL,
    max_retries: int = DEFAULT_MAX_RETRIES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> list[dict[str, Any]]:
    """Dynamically paginate through all asset pages using API pagination metadata."""
    all_records: list[dict[str, Any]] = []
    visited_pages: set[int] = set()
    next_page: int | None = 1

    with requests.Session() as session:
        while next_page is not None:
            if next_page in visited_pages:
                raise RuntimeError(f"Pagination loop detected: page {next_page} already visited")
            visited_pages.add(next_page)

            payload = _fetch_page_with_retries(
                session=session,
                base_url=base_url,
                page=next_page,
                max_retries=max_retries,
                timeout=timeout,
            )

            page_data = payload.get("data")
            if not isinstance(page_data, list):
                raise ValueError(f"Invalid 'data' field on page {next_page}: expected list")
            all_records.extend(page_data)

            candidate_next = payload.get("next_page")
            if candidate_next is None:
                next_page = None
            else:
                next_page = int(candidate_next)

    return all_records


def _is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key indicates PII or credentials."""
    return bool(_SENSITIVE_KEY_PATTERN.search(key))


def _sanitize_string(value: str) -> str:
    """Sanitize JSON-serialized strings or redact inline PII/secret tokens in plain strings."""
    stripped = value.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            sanitized_nested = _sanitize_value(parsed)
            return json.dumps(sanitized_nested, sort_keys=True)
        except json.JSONDecodeError:
            pass

    cleaned = _EMAIL_VALUE_PATTERN.sub("[REDACTED_EMAIL]", value)
    cleaned = _SECRET_VALUE_PATTERN.sub("[REDACTED_SECRET]", cleaned)
    return cleaned


def _sanitize_value(value: Any) -> Any:
    """Recursively remove sensitive keys and sanitize nested structures and JSON strings."""
    if isinstance(value, dict):
        cleaned_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                continue
            cleaned_dict[key_str] = _sanitize_value(v)
        return cleaned_dict

    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]

    if isinstance(value, str):
        return _sanitize_string(value)

    return value


def _parse_risk_score(value: Any) -> int | None:
    """Safely convert numeric or numeric-string risk scores to int, returning None if invalid/empty."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            return int(stripped)
        except ValueError:
            return None
    return None


def clean_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize fields and recursively scrub PII and credentials from raw asset metadata."""
    raw_meta = raw.get("metadata")
    if isinstance(raw_meta, str):
        try:
            raw_meta = json.loads(raw_meta)
        except json.JSONDecodeError:
            raw_meta = {}
    if not isinstance(raw_meta, dict):
        raw_meta = {}

    sanitized_meta = _sanitize_value(raw_meta)
    region = sanitized_meta.get("region") if isinstance(sanitized_meta, dict) else None
    tenant_id = str(raw.get("tenant_id") or "").strip().lower()

    return {
        "asset_id": str(raw["asset_id"]).strip(),
        "name": str(raw["name"]).strip(),
        "tenant_id": tenant_id,
        "owner_id": raw.get("owner_id"),
        "provider": raw.get("provider"),
        "risk_score": _parse_risk_score(raw.get("risk_score")),
        "region": region,
        "raw_metadata": json.dumps(sanitized_meta, sort_keys=True),
    }


def save_assets(conn: sqlite3.Connection, records: list[dict[str, Any]]) -> None:
    """Upsert cleaned cloud asset records idempotently using parameterized SQL."""
    if not records:
        return

    sql = """
        INSERT INTO cloud_assets (
            asset_id, name, tenant_id, owner_id, provider, risk_score, region, raw_metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(asset_id) DO UPDATE SET
            name = excluded.name,
            tenant_id = excluded.tenant_id,
            owner_id = excluded.owner_id,
            provider = excluded.provider,
            risk_score = excluded.risk_score,
            region = excluded.region,
            raw_metadata = excluded.raw_metadata
    """
    rows = [
        (
            r["asset_id"],
            r["name"],
            r["tenant_id"],
            r["owner_id"],
            r["provider"],
            r["risk_score"],
            r["region"],
            r["raw_metadata"],
        )
        for r in records
    ]

    try:
        with conn:
            conn.executemany(sql, rows)
    except sqlite3.Error:
        conn.rollback()
        raise


def get_tenant_risk_summary(conn: sqlite3.Connection) -> list[tuple]:
    """Return asset counts and average risk scores grouped by tenant and department."""
    cur = conn.cursor()
    cur.execute(
        """
        SELECT
            a.tenant_id,
            o.department,
            COUNT(a.asset_id),
            ROUND(AVG(a.risk_score), 2)
        FROM cloud_assets a
        JOIN asset_owners o ON a.owner_id = o.owner_id
        GROUP BY a.tenant_id, o.department
        ORDER BY a.tenant_id, o.department
        """
    )
    return cur.fetchall()


def run_pipeline(db_path: str = DB_PATH, base_url: str = API_BASE_URL) -> None:
    """Fetch, clean, and idempotently persist cloud asset records."""
    conn = init_db(db_path)
    try:
        raw_assets = fetch_all_assets(base_url)
        cleaned_assets = [clean_record(r) for r in raw_assets]
        save_assets(conn, cleaned_assets)
    finally:
        conn.close()


if __name__ == "__main__":
    run_pipeline()
    print("Pipeline finished.")
