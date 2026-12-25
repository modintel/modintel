import time

import jwt
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import main

SECRET = "unit-test-secret-that-is-long-enough-for-hs256"
EVERYONE = {"admin", "analyst", "viewer"}
DATASET = {"admin", "analyst"}
ADMIN = {"admin"}

EXPECTED = {
    ("GET", "/api/training/status"): EVERYONE,
    ("GET", "/api/training/history"): EVERYONE,
    ("GET", "/api/training/model-types"): EVERYONE,
    ("GET", "/api/training/jobs/{job_id}"): EVERYONE,
    ("GET", "/api/training/datasets/{dataset_name}/balance/status"): EVERYONE,
    ("GET", "/api/training/datasets/cut-cursor"): EVERYONE,
    ("GET", "/api/training/miss/status"): EVERYONE,
    ("POST", "/api/training/datasets/cut"): DATASET,
    ("POST", "/api/training/datasets/{dataset_name}/balance"): DATASET,
    ("POST", "/api/training/datasets/export"): DATASET,
    ("POST", "/api/training/start"): ADMIN,
    ("POST", "/api/training/{version}/activate"): ADMIN,
    ("DELETE", "/api/training/history/{version}"): ADMIN,
    ("POST", "/api/training/miss/start"): ADMIN,
    ("POST", "/api/training/miss/{version}/activate"): ADMIN,
}


def make_token(role="admin", secret=SECRET, drop=(), **extra):
    claims = {
        "user_id": "u1",
        "email": "user@example.test",
        "role": role,
        "exp": int(time.time()) + 300,
        **extra,
    }
    for name in drop:
        claims.pop(name)
    return jwt.encode(claims, secret, algorithm="HS256")


def concrete(path):
    for name in ("{version}", "{job_id}", "{dataset_name}"):
        path = path.replace(name, "v999")
    return path


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", SECRET)

    def no_database():
        raise AssertionError("request reached the database")

    monkeypatch.setattr(main, "get_db", no_database)
    return TestClient(main.app)


def test_every_route_has_the_expected_roles():
    found = {}
    for route in main.app.routes:
        if not isinstance(route, APIRoute) or route.path == "/health":
            continue
        roles = [
            dep.call.allowed_roles
            for dep in route.dependant.dependencies
            if hasattr(dep.call, "allowed_roles")
        ]
        assert len(roles) == 1, f"{route.path} is not protected"
        for method in route.methods:
            found[(method, route.path)] = set(roles[0])
    assert found == EXPECTED


@pytest.mark.parametrize("method,path", sorted(EXPECTED))
def test_request_without_login_is_rejected(client, method, path):
    assert client.request(method, concrete(path)).status_code == 401


@pytest.mark.parametrize(
    "method,path,role",
    [
        (method, path, role)
        for (method, path), allowed in sorted(EXPECTED.items())
        for role in sorted((EVERYONE | {"", "unknown"}) - allowed)
    ],
)
def test_wrong_role_is_rejected(client, method, path, role):
    headers = {"Authorization": f"Bearer {make_token(role)}"}
    assert client.request(method, concrete(path), headers=headers).status_code == 403


@pytest.mark.parametrize("role", sorted(EVERYONE))
def test_signed_in_user_can_view(client, role):
    headers = {"Authorization": f"Bearer {make_token(role)}"}
    response = client.get("/api/training/model-types", headers=headers)
    assert response.status_code == 200


def test_login_cookie_is_accepted(client):
    client.cookies.set("access_token", make_token("viewer"))
    assert client.get("/api/training/model-types").status_code == 200


def test_admin_passes_the_check(client):
    headers = {"Authorization": f"Bearer {make_token('admin')}"}
    response = client.post("/api/training/not-a-version/activate", headers=headers)
    assert response.status_code == 400


@pytest.mark.parametrize(
    "token",
    [
        "not-a-token",
        make_token(secret="another-secret-that-is-long-enough-for-hs256"),
        make_token(exp=int(time.time()) - 60),
        make_token(drop=("exp",)),
        make_token(drop=("user_id",)),
        make_token(type="intermediate", purpose="2fa_login"),
        make_token(type="refresh"),
        jwt.encode(
            {"user_id": "u1", "role": "admin", "exp": int(time.time()) + 300},
            None,
            algorithm="none",
        ),
    ],
    ids=[
        "garbage",
        "wrong-secret",
        "expired",
        "no-expiry",
        "no-user",
        "2fa-not-finished",
        "refresh",
        "unsigned",
    ],
)
def test_bad_token_is_rejected(client, token):
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/training/model-types", headers=headers)
    assert response.status_code == 401


def test_missing_secret_blocks_requests(client, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "")
    headers = {"Authorization": f"Bearer {make_token()}"}
    response = client.get("/api/training/model-types", headers=headers)
    assert response.status_code == 503


def test_health_stays_open(client):
    assert client.get("/health").status_code == 200


def test_other_origins_are_not_allowed(client):
    response = client.get("/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in response.headers
