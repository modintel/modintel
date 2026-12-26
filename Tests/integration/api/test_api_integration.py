import asyncio

import httpx
import pytest

WAF_BASE = "http://localhost:8080"
REVIEW_API_BASE = "http://localhost:8082"
INFERENCE_BASE = "http://localhost:8083"
AUTH_BASE = "http://localhost:8084"
HEALTH_AGG_BASE = "http://localhost:8090"

ADMIN_EMAIL = "admin@modintel.local"
ADMIN_PASSWORD = "ChangeMe123!"


@pytest.fixture
def client():
    with httpx.Client(timeout=10.0, follow_redirects=True) as client:
        yield client


def login(client):
    response = client.post(
        AUTH_BASE + "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert response.status_code == 200, response.text
    access_token = response.cookies.get("access_token")
    assert access_token, "login response missing access_token cookie"
    return response, access_token


def test_waf_proxy_is_running(client):
    """Test that the main WAF proxy is accessible"""
    response = client.get(WAF_BASE, timeout=5.0)
    assert response.status_code < 500


def test_health_aggregator(client):
    """Test health aggregator aggregate endpoint"""
    response = client.get(HEALTH_AGG_BASE + "/aggregate/health")
    assert response.status_code == 200
    data = response.json()
    assert "services" in data


def test_review_api_health(client):
    """Test review-api health"""
    response = client.get(REVIEW_API_BASE + "/health")
    assert response.status_code == 200


def test_inference_engine_health(client):
    """Test inference engine health"""
    response = client.get(INFERENCE_BASE + "/health")
    assert response.status_code == 200


def test_auth_service_health(client):
    """Test auth service health"""
    response = client.get(AUTH_BASE + "/health")
    assert response.status_code == 200


def test_predict_endpoint_integration(client):
    """Test full inference pipeline"""
    payload = {
        "method": "POST",
        "uri": "/login.php?id=1' OR '1'='1",
        "body": "username=admin&password=123",
        "anomaly_score": 65,
        "inbound_threshold": 30,
    }

    response = client.post(INFERENCE_BASE + "/predict", json=payload)
    assert response.status_code in (200, 500)

    if response.status_code == 200:
        data = response.json()
        assert "attack_probability" in data
        assert "recommended_priority" in data


def test_get_rules_integration(client):
    """Test authenticated rules endpoint from review-api"""
    _, access_token = login(client)
    response = client.get(
        REVIEW_API_BASE + "/api/rules",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert response.status_code == 200
    assert response.json().get("data") is not None


@pytest.mark.asyncio
async def test_concurrent_requests():
    """Test that system can handle concurrent requests"""
    async with httpx.AsyncClient(timeout=10.0) as client:
        tasks = [client.get(HEALTH_AGG_BASE + "/aggregate/health") for _ in range(5)]

        responses = await asyncio.gather(*tasks, return_exceptions=True)

        success_count = sum(
            1
            for r in responses
            if not isinstance(r, Exception) and r.status_code == 200
        )
        assert success_count >= 3, (
            f"Only {success_count}/5 concurrent requests succeeded"
        )


def test_login_flow_integration(client):
    """Test login sets auth cookies and returns the admin user"""
    response, access_token = login(client)
    assert response.cookies.get("refresh_token")
    data = response.json()
    assert data.get("success") is True
    user = data.get("data", {}).get("user", {})
    assert user.get("email") == ADMIN_EMAIL

    me = client.get(
        AUTH_BASE + "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me.status_code == 200
    assert me.json().get("data", {}).get("email") == ADMIN_EMAIL


def test_login_with_invalid_credentials(client):
    """Test login with wrong credentials"""
    payload = {
        "email": "wrong@modintel.local",
        "password": "wrongpassword123456",
    }

    response = client.post(AUTH_BASE + "/api/v1/auth/login", json=payload)
    assert response.status_code == 401


def test_protected_route_without_token(client):
    """Test accessing protected routes without authentication"""
    rules = client.get(REVIEW_API_BASE + "/api/rules")
    assert rules.status_code == 401

    me = client.get(AUTH_BASE + "/api/v1/auth/me")
    assert me.status_code == 401
