from fastapi.testclient import TestClient

PASSWORD = "correct-horse-battery-staple"


def _register_and_login(client: TestClient, email: str) -> dict[str, str]:
    registered = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": PASSWORD},
    )
    assert registered.status_code == 201, registered.text
    login = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": PASSWORD},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_current_membership_exposes_only_authenticated_tenant_role(
    client: TestClient,
) -> None:
    owner_headers = _register_and_login(client, "frontend-owner@example.com")
    tenant = client.post(
        "/api/v1/tenants",
        headers=owner_headers,
        json={"name": "Frontend roles"},
    )
    assert tenant.status_code == 201, tenant.text
    tenant_id = tenant.json()["id"]

    owner_role = client.get(
        f"/api/v1/tenants/{tenant_id}/memberships/me",
        headers=owner_headers,
    )
    assert owner_role.status_code == 200, owner_role.text
    assert owner_role.json()["role"] == "OWNER"
    assert owner_role.json()["email"] == "frontend-owner@example.com"

    viewer_headers = _register_and_login(client, "frontend-viewer@example.com")
    add_viewer = client.post(
        f"/api/v1/tenants/{tenant_id}/memberships",
        headers=owner_headers,
        json={"email": "frontend-viewer@example.com", "role": "VIEWER"},
    )
    assert add_viewer.status_code == 201, add_viewer.text
    viewer_role = client.get(
        f"/api/v1/tenants/{tenant_id}/memberships/me",
        headers=viewer_headers,
    )
    assert viewer_role.status_code == 200, viewer_role.text
    assert viewer_role.json()["role"] == "VIEWER"

    nonmember_headers = _register_and_login(client, "outsider@example.com")
    denied = client.get(
        f"/api/v1/tenants/{tenant_id}/memberships/me",
        headers=nonmember_headers,
    )
    assert denied.status_code == 404
