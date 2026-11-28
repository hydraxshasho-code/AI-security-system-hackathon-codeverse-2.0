import pytest

from app.config import Settings, is_secret_configured_safely
from app.main import assert_legacy_python_isolation
from app.security.admin_auth import clear_rate_limits_for_tests


def test_unauthenticated_sensitive_routes_denied(client):
    protected_gets = [
        "/api/v1/audit/records",
        "/api/v1/agents/AGT-OPS-001/credentials",
        "/api/v1/agents/AGT-OPS-001/permissions",
        "/api/v1/agents/AGT-OPS-001/delegations",
        "/api/v1/agents/AGT-OPS-001/activity",
        "/api/v1/datashadow/events",
    ]
    for path in protected_gets:
        res = client.get(path)
        assert res.status_code == 401, f"Expected 401 for unauthenticated GET {path}"

    sim = client.post("/api/v1/gateway/simulate", json={"scenario_id": "authorized-request"})
    assert sim.status_code == 401

    ds_eval = client.post(
        "/api/v1/datashadow/evaluate",
        json={"agent_id": "AGT-HR-001", "resource": "EMPLOYEE_DB", "action": "read"},
    )
    assert ds_eval.status_code == 401

    ds_exp = client.post(
        "/api/v1/datashadow/export-check",
        json={
            "agent_id": "AGT-FIN-001",
            "resource": "FINANCIAL_DB",
            "destination": "sec-compliance-bucket",
        },
    )
    assert ds_exp.status_code == 401


def test_security_headers_and_audit_query_bounds(client, admin_headers):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "no-referrer"
    assert "default-src 'none'" in (res.headers.get("content-security-policy") or "")

    bad_limit = client.get("/api/v1/audit/records?limit=-5", headers=admin_headers)
    assert bad_limit.status_code == 422

    too_big_limit = client.get("/api/v1/audit/records?limit=5000", headers=admin_headers)
    assert too_big_limit.status_code == 422

    ok_audit = client.get("/api/v1/audit/records?limit=5", headers=admin_headers)
    assert ok_audit.status_code == 200
    assert "no-store" in (ok_audit.headers.get("cache-control") or "")


def test_admin_session_logout_revokes_token_and_rate_limits_bruteforce(client):
    clear_rate_limits_for_tests()
    login = client.post(
        "/api/v1/auth/admin/session",
        json={"admin_key": "test_admin_secret_key_2026"},
    )
    assert login.status_code == 200
    token = login.json()["token"]
    bearer = {"Authorization": f"Bearer {token}"}

    # Valid token accesses protected route
    ok = client.get("/api/v1/audit/records?limit=1", headers=bearer)
    assert ok.status_code == 200

    # Logout revokes the token immediately
    logout = client.post("/api/v1/auth/admin/logout", headers=bearer)
    assert logout.status_code == 200
    assert logout.json()["revoked"] is True

    after_logout = client.get("/api/v1/audit/records?limit=1", headers=bearer)
    assert after_logout.status_code == 401

    # Brute-force attempts hit 429 rate limit
    clear_rate_limits_for_tests()
    statuses = []
    for _ in range(12):
        r = client.post(
            "/api/v1/auth/admin/session",
            json={"admin_key": "wrong_key_attempt_value"},
        )
        statuses.append(r.status_code)
    assert 429 in statuses
    clear_rate_limits_for_tests()


def test_decoy_resources_hidden_from_unauthenticated_callers(client, admin_headers):
    created = client.post(
        "/api/v1/resources",
        headers=admin_headers,
        json={
            "code": "DECOY_TEST_VAULT_SEC",
            "name": "Decoy Secret Vault",
            "classification": "CONFIDENTIAL",
            "is_decoy": True,
        },
    )
    assert created.status_code == 201

    public_list = client.get("/api/v1/resources").json()
    assert not any(r["code"] == "DECOY_TEST_VAULT_SEC" for r in public_list)

    public_get = client.get("/api/v1/resources/DECOY_TEST_VAULT_SEC")
    assert public_get.status_code == 404

    public_ds = client.get("/api/v1/datashadow/resources").json()
    assert not any(r["code"] == "DECOY_TEST_VAULT_SEC" for r in public_ds["resources"])

    admin_list = client.get("/api/v1/resources", headers=admin_headers).json()
    assert any(r["code"] == "DECOY_TEST_VAULT_SEC" for r in admin_list)


def test_legacy_isolation_refuses_weak_or_placeholder_secrets():
    assert not is_secret_configured_safely("")
    assert not is_secret_configured_safely("short")
    assert not is_secret_configured_safely("tf_admin_dev_change_me_before_prod")
    assert not is_secret_configured_safely("REPLACE_WITH_32_PLUS_CHAR_RANDOM_ADMIN_KEY")
    assert is_secret_configured_safely("a_strong_unique_runtime_secret_value_2026")

    weak_settings = Settings(
        trustfabric_env="development",
        trustfabric_legacy_python_opt_in=True,
        trustfabric_admin_key="tf_admin_dev_change_me_before_prod",
        trustfabric_session_secret="tf_session_secret_dev_change_me_before_prod",
    )
    with pytest.raises(RuntimeError):
        assert_legacy_python_isolation(weak_settings)
