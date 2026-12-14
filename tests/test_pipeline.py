import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from pipeline import (
    clean_record,
    fetch_all_assets,
    get_tenant_risk_summary,
    init_db,
    save_assets,
)


@pytest.fixture
def db_conn(tmp_path):
    """Provide a temporary SQLite database connection initialized via init_db."""
    conn = init_db(str(tmp_path / "test_assets.db"))
    yield conn
    conn.close()


def _mock_response(status_code: int, json_data=None, headers=None):
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_data
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status_code}", response=resp)
    else:
        resp.raise_for_status.return_value = None
    return resp


def test_db_initializes_owners_and_is_idempotent(tmp_path):
    db_file = str(tmp_path / "test.db")
    conn1 = init_db(db_file)
    assert conn1.execute("SELECT COUNT(*) FROM asset_owners").fetchone()[0] == 3
    conn1.execute(
        "INSERT INTO asset_owners (owner_id, owner_name, department) VALUES (?, ?, ?)",
        ("own-99", "Custom Owner", "Platform"),
    )
    conn1.commit()
    conn1.close()

    conn2 = init_db(db_file)
    assert conn2.execute("SELECT COUNT(*) FROM asset_owners").fetchone()[0] == 4
    pk_col = [
        row
        for row in conn2.execute("PRAGMA table_info(cloud_assets)").fetchall()
        if row[1] == "asset_id"
    ][0]
    assert pk_col[5] == 1  # pk flag is 1
    conn2.close()


def test_pii_and_credential_scrubbing():
    raw = {
        "asset_id": "ast-101",
        "name": "prod-ml-bucket",
        "tenant_id": "Tenant_A",
        "owner_id": "own-1",
        "provider": "AWS",
        "risk_score": 85,
        "metadata": {
            "region": "us-east-1",
            "api_key": "sk-live-998877665544",
            "contact_email": "alice.admin@acme.com",
            "db_password": "super-secret-password",
            "nested_list": [
                {"user_token": "tok_abc", "env": "prod"},
                "Notify bob.ops@beta.io on failure",
            ],
        },
    }
    cleaned = clean_record(raw)
    meta_str = cleaned["raw_metadata"]

    assert "sk-live-998877665544" not in meta_str
    assert "alice.admin@acme.com" not in meta_str
    assert "super-secret-password" not in meta_str
    assert "tok_abc" not in meta_str
    assert "bob.ops@beta.io" not in meta_str

    meta = json.loads(meta_str)
    assert meta["region"] == "us-east-1"
    assert meta["nested_list"][0] == {"env": "prod"}
    assert "[REDACTED_EMAIL]" in meta["nested_list"][1]


def test_nested_json_secret_detection():
    raw = {
        "asset_id": "ast-103",
        "name": "shadow-llm-endpoint",
        "tenant_id": "Tenant_B",
        "owner_id": "own-3",
        "provider": "Azure",
        "risk_score": None,
        "metadata": {
            "region": "eastus",
            "raw_config": '{"model": "gpt-4", "secret_token": "tok_secret_xyz123"}',
        },
    }
    cleaned = clean_record(raw)
    assert "tok_secret_xyz123" not in cleaned["raw_metadata"]
    assert "secret_token" not in cleaned["raw_metadata"]

    meta = json.loads(cleaned["raw_metadata"])
    assert meta["region"] == "eastus"
    nested_cfg = json.loads(meta["raw_config"])
    assert nested_cfg == {"model": "gpt-4"}


def test_tenant_id_normalization():
    base = {
        "asset_id": "ast-200",
        "name": "norm-test",
        "owner_id": "own-1",
        "provider": "AWS",
        "risk_score": 10,
        "metadata": {"region": "us-west-2"},
    }
    assert clean_record({**base, "tenant_id": "  Tenant_A  "})["tenant_id"] == "tenant_a"
    assert clean_record({**base, "tenant_id": "TENANT_B"})["tenant_id"] == "tenant_b"


def test_risk_score_parsing_variants():
    base = {
        "asset_id": "ast-201",
        "name": "score-test",
        "tenant_id": "tenant_a",
        "owner_id": "own-1",
        "provider": "AWS",
        "metadata": {"region": "us-east-1"},
    }
    assert clean_record({**base, "risk_score": "42"})["risk_score"] == 42
    assert clean_record({**base, "risk_score": " 99 "})["risk_score"] == 99
    assert clean_record({**base, "risk_score": None})["risk_score"] is None
    assert clean_record({**base, "risk_score": ""})["risk_score"] is None
    assert clean_record({**base, "risk_score": "invalid"})["risk_score"] is None
    assert clean_record({**base, "risk_score": True})["risk_score"] is None


def test_missing_or_null_metadata():
    rec_null = clean_record(
        {
            "asset_id": "ast-102",
            "name": "dev-vector-db",
            "tenant_id": "tenant_a",
            "owner_id": "own-2",
            "provider": "GCP",
            "risk_score": "42",
            "metadata": None,
        }
    )
    assert rec_null["region"] is None
    assert rec_null["raw_metadata"] == "{}"

    rec_missing = clean_record(
        {
            "asset_id": "ast-105",
            "name": "minimal-asset",
            "tenant_id": "tenant_a",
            "owner_id": "own-1",
            "provider": "AWS",
            "risk_score": 50,
        }
    )
    assert rec_missing["region"] is None
    assert rec_missing["raw_metadata"] == "{}"


def test_database_idempotency_and_duplicate_updates(db_conn):
    batch_1 = [
        clean_record(
            {
                "asset_id": "ast-101",
                "name": "prod-ml-bucket",
                "tenant_id": "Tenant_A",
                "owner_id": "own-1",
                "provider": "AWS",
                "risk_score": 85,
                "metadata": {"region": "us-east-1", "note": "O'Reilly test"},
            }
        ),
        clean_record(
            {
                "asset_id": "ast-102",
                "name": "dev-vector-db",
                "tenant_id": "tenant_a",
                "owner_id": "own-2",
                "provider": "GCP",
                "risk_score": "42",
                "metadata": None,
            }
        ),
    ]
    batch_2 = [
        clean_record(
            {
                "asset_id": "ast-101",
                "name": "prod-ml-bucket",
                "tenant_id": "tenant_a",
                "owner_id": "own-1",
                "provider": "AWS",
                "risk_score": 92,
                "metadata": {"region": "us-east-1"},
            }
        ),
    ]

    save_assets(db_conn, batch_1)
    save_assets(db_conn, batch_2)
    save_assets(db_conn, batch_1[:1] + batch_2)  # Repeated run

    count = db_conn.execute("SELECT COUNT(*) FROM cloud_assets").fetchone()[0]
    assert count == 2

    score_101 = db_conn.execute(
        "SELECT risk_score FROM cloud_assets WHERE asset_id = ?", ("ast-101",)
    ).fetchone()[0]
    assert score_101 == 92


def test_tenant_risk_summary_join_and_null_handling(db_conn):
    records = [
        clean_record(
            {
                "asset_id": "ast-101",
                "name": "prod-ml-bucket",
                "tenant_id": "tenant_a",
                "owner_id": "own-1",
                "provider": "AWS",
                "risk_score": 92,
                "metadata": {"region": "us-east-1"},
            }
        ),
        clean_record(
            {
                "asset_id": "ast-102",
                "name": "dev-vector-db",
                "tenant_id": "tenant_a",
                "owner_id": "own-2",
                "provider": "GCP",
                "risk_score": "42",
                "metadata": None,
            }
        ),
        clean_record(
            {
                "asset_id": "ast-103",
                "name": "shadow-llm-endpoint",
                "tenant_id": "Tenant_B",
                "owner_id": "own-3",
                "provider": "Azure",
                "risk_score": None,
                "metadata": {"region": "eastus"},
            }
        ),
        clean_record(
            {
                "asset_id": "ast-104",
                "name": "analytics-warehouse",
                "tenant_id": "tenant_b",
                "owner_id": "own-2",
                "provider": "GCP",
                "risk_score": 60,
                "metadata": {"region": "asia-south1"},
            }
        ),
    ]
    save_assets(db_conn, records)

    summary = get_tenant_risk_summary(db_conn)
    assert summary == [
        ("tenant_a", "Data Platform", 1, 42.0),
        ("tenant_a", "Security", 1, 92.0),
        ("tenant_b", "AI Engineering", 1, None),
        ("tenant_b", "Data Platform", 1, 60.0),
    ]


def test_fetch_all_assets_pagination_and_retries():
    responses = [
        _mock_response(200, {"page": 1, "total_pages": 3, "next_page": 2, "data": [{"asset_id": "ast-101"}]}),
        _mock_response(429, {"error": "rate_limited"}, headers={"Retry-After": "1"}),
        _mock_response(200, {"page": 2, "total_pages": 3, "next_page": 3, "data": [{"asset_id": "ast-102"}]}),
        _mock_response(500, {"error": "temporary_server_error"}),
        _mock_response(200, {"page": 3, "total_pages": 3, "next_page": None, "data": [{"asset_id": "ast-104"}]}),
    ]

    with patch("pipeline.requests.Session.get", side_effect=responses) as mock_get, patch(
        "pipeline.time.sleep"
    ) as mock_sleep:
        records = fetch_all_assets("http://mock.local/api/v1/assets", max_retries=3, timeout=2.0)

    assert [r["asset_id"] for r in records] == ["ast-101", "ast-102", "ast-104"]
    assert mock_get.call_count == 5
    mock_sleep.assert_any_call(1.0)  # Respected Retry-After: 1


def test_fetch_all_assets_detects_pagination_loop():
    responses = [
        _mock_response(200, {"page": 1, "next_page": 2, "data": [{"asset_id": "ast-101"}]}),
        _mock_response(200, {"page": 2, "next_page": 1, "data": [{"asset_id": "ast-102"}]}),
    ]
    with patch("pipeline.requests.Session.get", side_effect=responses):
        with pytest.raises(RuntimeError, match="Pagination loop detected"):
            fetch_all_assets("http://mock.local/api/v1/assets")


def test_fetch_all_assets_exhausts_retries_on_persistent_500():
    responses = [_mock_response(500, {"error": "down"}) for _ in range(3)]
    with patch("pipeline.requests.Session.get", side_effect=responses), patch("pipeline.time.sleep"):
        with pytest.raises(requests.HTTPError):
            fetch_all_assets("http://mock.local/api/v1/assets", max_retries=2)
