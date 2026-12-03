from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import Membership, Role, Tenant, User

PASSWORD = "correct-horse-battery-staple"
REPOSITORY = {
    "provider": "github",
    "external_repository_id": "123456",
    "full_name": "acme/service",
    "clone_url": "https://github.com/acme/service.git",
    "default_branch": "main",
    "visibility": "private",
}


def register(client: TestClient, email: str) -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json()


def authenticate(client: TestClient, email: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def create_tenant(client: TestClient, headers: dict[str, str], name: str = "Acme") -> str:
    response = client.post("/api/v1/tenants", json={"name": name}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_registration_hashes_password_and_login_issues_expiring_token(
    client: TestClient,
    database_engine,
) -> None:
    user = register(client, "Owner@Example.com")
    assert "password" not in user

    with Session(database_engine) as db:
        stored_user = db.scalar(select(User).where(User.id == UUID(user["id"])))
        assert stored_user is not None
        assert stored_user.email == "owner@example.com"
        assert stored_user.password_hash != PASSWORD
        assert stored_user.password_hash.startswith("$argon2id$")

    token_response = client.post(
        "/api/v1/auth/token",
        json={"email": "owner@example.com", "password": PASSWORD},
    )
    assert token_response.status_code == 200
    token = token_response.json()
    assert token["token_type"] == "bearer"
    assert token["expires_in"] == 900
    assert client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token['access_token']}"},
    ).status_code == 200


@pytest.mark.parametrize(
    ("email", "password"),
    [
        ("not-registered@example.com", PASSWORD),
        ("registered@example.com", "incorrect-password"),
    ],
)
def test_authentication_failures_are_generic(
    client: TestClient,
    email: str,
    password: str,
) -> None:
    if email == "registered@example.com":
        register(client, email)
    response = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": password},
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


def test_duplicate_user_registration_is_rejected(client: TestClient) -> None:
    register(client, "duplicate@example.com")
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "DUPLICATE@example.com", "password": PASSWORD},
    )
    assert response.status_code == 409
    assert "password" not in response.text.lower()


def test_invalid_and_expired_access_tokens_are_rejected(client: TestClient) -> None:
    invalid = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer not-a-jwt"},
    )
    assert invalid.status_code == 401

    from app.services import auth

    expired_token = jwt.encode(
        {
            "iss": "sentinel-tests",
            "sub": str(uuid4()),
            "iat": datetime.now(timezone.utc) - timedelta(hours=2),
            "exp": datetime.now(timezone.utc) - timedelta(hours=1),
            "jti": str(uuid4()),
            "token_use": "access",
        },
        auth.get_token_secret(),
        algorithm="HS256",
    )
    expired = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired.status_code == 401


def test_owner_admin_and_read_only_roles(client: TestClient) -> None:
    register(client, "owner@example.com")
    owner_headers = authenticate(client, "owner@example.com")
    tenant_id = create_tenant(client, owner_headers)

    created = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=owner_headers,
        json=REPOSITORY,
    )
    assert created.status_code == 201, created.text

    for role, expected_write_status in [
        ("ADMIN", 201),
        ("SECURITY_ANALYST", 403),
        ("DEVELOPER", 403),
        ("VIEWER", 403),
    ]:
        email = f"{role.lower()}@example.com"
        register(client, email)
        added = client.post(
            f"/api/v1/tenants/{tenant_id}/memberships",
            headers=owner_headers,
            json={"email": email, "role": role},
        )
        assert added.status_code == 201, added.text
        headers = authenticate(client, email)
        repo_list = client.get(
            f"/api/v1/tenants/{tenant_id}/repositories",
            headers=headers,
        )
        assert repo_list.status_code == 200
        write_response = client.post(
            f"/api/v1/tenants/{tenant_id}/repositories",
            headers=headers,
            json={**REPOSITORY, "external_repository_id": f"{role}-repo"},
        )
        assert write_response.status_code == expected_write_status

    admin_headers = authenticate(client, "admin@example.com")
    denied = client.post(
        f"/api/v1/tenants/{tenant_id}/memberships",
        headers=admin_headers,
        json={"email": "viewer@example.com", "role": "ADMIN"},
    )
    assert denied.status_code == 403
    assert client.get(
        f"/api/v1/tenants/{tenant_id}/audit-events",
        headers=authenticate(client, "security_analyst@example.com"),
    ).status_code == 200
    assert client.get(
        f"/api/v1/tenants/{tenant_id}/audit-events",
        headers=authenticate(client, "viewer@example.com"),
    ).status_code == 403


def test_cross_tenant_access_and_body_tenant_id_are_denied(client: TestClient) -> None:
    register(client, "tenant-a@example.com")
    headers_a = authenticate(client, "tenant-a@example.com")
    tenant_a = create_tenant(client, headers_a, "Tenant A")

    register(client, "tenant-b@example.com")
    headers_b = authenticate(client, "tenant-b@example.com")
    tenant_b = create_tenant(client, headers_b, "Tenant B")
    foreign_response = client.post(
        f"/api/v1/tenants/{tenant_b}/repositories",
        headers=headers_b,
        json=REPOSITORY,
    )
    assert foreign_response.status_code == 201
    foreign_repo = foreign_response.json()
    own_tenant_idor = client.get(
        f"/api/v1/tenants/{tenant_a}/repositories/{foreign_repo['id']}",
        headers=headers_a,
    )
    assert own_tenant_idor.status_code == 404

    for method, path, kwargs in [
        ("get", f"/api/v1/tenants/{tenant_b}/repositories", {}),
        (
            "get",
            f"/api/v1/tenants/{tenant_b}/repositories/{foreign_repo['id']}",
            {},
        ),
        (
            "patch",
            f"/api/v1/tenants/{tenant_b}/repositories/{foreign_repo['id']}",
            {"json": {"full_name": "attacker/renamed"}},
        ),
        (
            "delete",
            f"/api/v1/tenants/{tenant_b}/repositories/{foreign_repo['id']}",
            {},
        ),
    ]:
        response = getattr(client, method)(path, headers=headers_a, **kwargs)
        assert response.status_code == 404

    forged_tenant = client.post(
        f"/api/v1/tenants/{tenant_a}/repositories",
        headers=headers_a,
        json={**REPOSITORY, "tenant_id": tenant_b},
    )
    assert forged_tenant.status_code == 422


def test_repository_crud_duplicates_soft_removal_and_audit(client: TestClient) -> None:
    register(client, "repo-owner@example.com")
    headers = authenticate(client, "repo-owner@example.com")
    tenant_id = create_tenant(client, headers)

    created = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json=REPOSITORY,
    )
    assert created.status_code == 201, created.text
    repository_id = created.json()["id"]

    duplicate = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json=REPOSITORY,
    )
    assert duplicate.status_code == 409
    assert "sqlalchemy" not in duplicate.text.lower()

    updated = client.patch(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}",
        headers=headers,
        json={"default_branch": "trunk", "visibility": "public"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["default_branch"] == "trunk"
    assert updated.json()["visibility"] == "public"

    removed = client.delete(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}",
        headers=headers,
    )
    assert removed.status_code == 204
    assert client.get(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}",
        headers=headers,
    ).status_code == 404
    assert client.get(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
    ).json() == []

    audit = client.get(
        f"/api/v1/tenants/{tenant_id}/audit-events",
        headers=headers,
    )
    assert audit.status_code == 200
    actions = [item["action"] for item in audit.json()]
    assert "tenant.created" in actions
    assert "repository.created" in actions
    assert "repository.updated" in actions
    assert "repository.removed" in actions


def test_database_constraints_reject_duplicate_memberships_and_invalid_roles(
    database_engine,
) -> None:
    with Session(database_engine) as db:
        user = User(email="constraints@example.com", password_hash="argon2-hash")
        tenant = Tenant(name="Constraints")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=Role.OWNER))
        db.commit()

        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=Role.ADMIN))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        with pytest.raises(IntegrityError):
            db.execute(text("UPDATE memberships SET role = 'SUPERUSER'"))
            db.commit()
        db.rollback()


def test_membership_role_changes_preserve_an_owner_and_are_tenant_scoped(
    client: TestClient,
) -> None:
    register(client, "first-owner@example.com")
    first_owner_headers = authenticate(client, "first-owner@example.com")
    tenant_id = create_tenant(client, first_owner_headers)
    first_owner_membership = client.get(
        f"/api/v1/tenants/{tenant_id}/memberships",
        headers=first_owner_headers,
    ).json()[0]

    register(client, "second-owner@example.com")
    second_owner_headers = authenticate(client, "second-owner@example.com")
    second_owner = client.post(
        f"/api/v1/tenants/{tenant_id}/memberships",
        headers=first_owner_headers,
        json={"email": "second-owner@example.com", "role": "OWNER"},
    )
    assert second_owner.status_code == 201
    second_owner_membership_id = second_owner.json()["id"]

    demoted = client.patch(
        f"/api/v1/tenants/{tenant_id}/memberships/{first_owner_membership['id']}",
        headers=first_owner_headers,
        json={"role": "ADMIN"},
    )
    assert demoted.status_code == 200
    assert demoted.json()["role"] == "ADMIN"

    last_owner_demote = client.patch(
        f"/api/v1/tenants/{tenant_id}/memberships/{second_owner_membership_id}",
        headers=second_owner_headers,
        json={"role": "VIEWER"},
    )
    assert last_owner_demote.status_code == 409
    last_owner_remove = client.delete(
        f"/api/v1/tenants/{tenant_id}/memberships/{second_owner_membership_id}",
        headers=second_owner_headers,
    )
    assert last_owner_remove.status_code == 409

    admin_cannot_change_owner = client.patch(
        f"/api/v1/tenants/{tenant_id}/memberships/{second_owner_membership_id}",
        headers=first_owner_headers,
        json={"role": "ADMIN"},
    )
    assert admin_cannot_change_owner.status_code == 403
    other_tenant_id = create_tenant(client, second_owner_headers, "Other tenant")
    wrong_tenant_membership = client.delete(
        f"/api/v1/tenants/{other_tenant_id}/memberships/{second_owner_membership_id}",
        headers=second_owner_headers,
    )
    assert wrong_tenant_membership.status_code == 404
