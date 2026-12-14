# Sennovate Data Engineer Intern Practical Assessment

A resilient, security-hardened ETL pipeline in Python that ingests cloud asset inventory records from a paginated, rate-limited REST API, recursively scrubs PII and credentials, and persists normalized records idempotently into SQLite.

## Architecture & Execution Flow

1. **Extract (`fetch_all_assets`)**: Dynamically paginates `GET /api/v1/assets?page=<n>` using `next_page` metadata from each response, handling HTTP `429` (`Retry-After`), transient `5xx` errors, timeouts, and connection errors with bounded retries.
2. **Transform (`clean_record`)**: Normalizes `tenant_id` (trim + lowercase), parses `risk_score` safely to `int | None`, handles `None`/missing `metadata`, and recursively strips sensitive keys and nested JSON-serialized secrets before serializing `raw_metadata`.
3. **Load (`init_db`, `save_assets`)**: Initializes `asset_owners` and `cloud_assets` (`asset_id TEXT PRIMARY KEY`) and performs parameterized `INSERT ... ON CONFLICT(asset_id) DO UPDATE` upserts.
4. **Analyze (`get_tenant_risk_summary`)**: Joins `cloud_assets.owner_id` with `asset_owners.owner_id` to compute asset counts and average risk scores grouped by `tenant_id` and `department`.

## Setup

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

## Running the Mock API & Pipeline

Start the mock API server in Terminal 1:

```bash
python mock_api.py
```

Run the ETL pipeline in Terminal 2 (run twice to verify idempotency):

```bash
python pipeline.py
python pipeline.py
```

## Running Tests

```bash
python -m pytest -v
```

## Key Implementation Details

### Pagination & Retry Handling (`fetch_all_assets`)
- **Dynamic Pagination**: Follows `next_page` from each JSON response until `next_page` is `None`, avoiding hardcoded page counts. A `visited_pages` set prevents infinite pagination loops.
- **Rate Limits & Transient Failures**: Uses a `requests.Session` with a `5.0s` request timeout and up to `5` retries. On HTTP `429`, it respects the numeric `Retry-After` header (capped at `10.0s`). On HTTP `5xx`, timeouts, or connection errors, it retries with exponential backoff (`0.5s * 2^attempt`).
- **Response Validation**: Calls `resp.raise_for_status()` and validates JSON structure before extracting `data`.

### Data Cleaning & Security (`clean_record`)
- **Field Normalization**: Strips and lowercases `tenant_id`; converts numeric strings like `"42"` to `int` and maps `None`, empty strings, booleans, or non-numeric strings to `None`.
- **Null-Safe Metadata**: Safely handles `metadata=None` and missing `region` fields without raising `TypeError` or `KeyError`.
- **Recursive PII & Secret Scrubbing**: Recursively traverses dictionaries and lists to remove sensitive keys (`api_key`, `secret_token`, `password`, `contact_email`, `token`, `credential`, etc.) and redacts inline emails or secret patterns in plain strings.
- **Nested JSON-Serialized Strings**: Detects JSON-formatted string values such as `metadata.raw_config`, parses them, recursively removes nested secrets (e.g., `secret_token`), and re-serializes only safe fields (e.g., `{"model": "gpt-4"}`).

### Database Idempotency (`init_db`, `save_assets`)
- `cloud_assets.asset_id` is defined as `PRIMARY KEY`.
- `init_db()` uses `CREATE TABLE IF NOT EXISTS` and `INSERT OR IGNORE` for `asset_owners` so repeated runs preserve existing owner records.
- `save_assets()` uses parameterized `executemany` with `INSERT ... ON CONFLICT(asset_id) DO UPDATE SET ...` inside a transaction, preventing SQL injection and ensuring duplicate `ast-101` records update `risk_score` to `92` while keeping exactly 4 unique rows.

## Bugs Discovered & Fixed

| Area | Bug Found | Fix Implemented |
| --- | --- | --- |
| `fetch_all_assets()` | Hardcoded `range(1, 3)` missed page 3; no `429`/`500` retries, timeouts, or status checks | Dynamic `next_page` loop with `visited_pages` guard, `Retry-After` + exponential backoff retries, timeouts, and `raise_for_status()` |
| `clean_record()` | Crashed on `metadata=None` (`ast-102`); left `tenant_id` mixed-case and `risk_score` as string; leaked `api_key`, `contact_email`, and `secret_token` inside `raw_config` | Null-safe metadata handling, `tenant_id` normalization, safe `risk_score` parsing, and recursive + nested-JSON secret/PII scrubbing |
| `init_db()` | `cloud_assets.asset_id` had no `PRIMARY KEY` / `UNIQUE` constraint | Added `PRIMARY KEY` on `asset_id` |
| `save_assets()` | Unparameterized f-string SQL (SQL injection + `None` syntax error) and plain `INSERT` causing duplicates | Parameterized `INSERT ... ON CONFLICT(asset_id) DO UPDATE` inside a transaction |
| `get_tenant_risk_summary()` | Joined `a.asset_id = o.owner_id` instead of `a.owner_id = o.owner_id`, returning 0 rows | Corrected `JOIN` to `a.owner_id = o.owner_id` |
