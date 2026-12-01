from datetime import datetime, timedelta, timezone

import pytest
import jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from werkzeug.security import check_password_hash

from app import create_app
from extensions import db
from models import Expense, User

TEST_JWT_SECRET = "test-only-secret-key-with-at-least-32-bytes"


@pytest.fixture
def app():
    application = create_app()
    application.config.update(
        TESTING=True,
        JWT_SECRET=TEST_JWT_SECRET,
        JWT_LIFETIME_SECONDS=3600,
    )
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def test_homepage_loads(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"Student Expense Tracker" in response.data


def test_health_check(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {
        "application": "Student Expense Tracker",
        "status": "healthy",
    }


def test_create_admin_cli_creates_admin_with_hashed_password(app):
    password = "correct horse battery staple"
    result = app.test_cli_runner().invoke(
        args=["create-admin", "Admin_User"],
        input=f"{password}\n{password}\n",
    )

    assert result.exit_code == 0, result.output
    assert "Admin user 'admin_user' created." in result.output
    assert password not in result.output

    admin = db.session.scalar(
        db.select(User).where(User.username == "admin_user")
    )
    assert admin is not None
    assert admin.role == "admin"
    assert check_password_hash(admin.password_hash, password)


def test_create_admin_cli_does_not_promote_existing_user(app):
    password = "correct horse battery staple"
    student = User(
        username="existing_student",
        password_hash="existing-hash",
    )
    db.session.add(student)
    db.session.commit()

    result = app.test_cli_runner().invoke(
        args=["create-admin", "existing_student"],
    )

    assert result.exit_code != 0
    assert "existing users are not promoted" in result.output
    assert student.role == "student"


def test_user_can_be_saved():
    engine = create_engine("sqlite:///:memory:")
    db.metadata.create_all(engine)

    try:
        with Session(engine) as session:
            user = User(username="student", password_hash="test-hash")
            session.add(user)
            session.commit()

            saved_user = session.get(User, user.id)
            assert saved_user == user
            assert saved_user.created_at is not None
    finally:
        db.metadata.drop_all(engine)
        engine.dispose()


def test_registration_creates_user_and_returns_public_fields(client):
    password = "correct horse battery staple"
    response = client.post(
        "/register",
        json={"username": " Student_1 ", "password": password},
    )

    assert response.status_code == 201
    payload = response.get_json()
    assert payload["username"] == "student_1"
    assert set(payload) == {"id", "username", "created_at"}
    assert payload["created_at"].endswith("Z")
    assert password not in response.get_data(as_text=True)

    user = db.session.get(User, payload["id"])
    assert user is not None
    assert check_password_hash(user.password_hash, password)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({}, "password is required"),
        (
            {"username": "student", "password": "long enough password", "extra": 1},
            "unexpected field: extra",
        ),
        (
            {"username": 123, "password": "long enough password"},
            "username must be a string",
        ),
        (
            {"username": "tw", "password": "long enough password"},
            "username must be 3-30 characters and contain only lowercase letters, numbers, and underscores",
        ),
        (
            {"username": "student", "password": "            "},
            "password must contain a non-whitespace character",
        ),
        (
            {"username": "student", "password": "short"},
            "password must be between 12 and 128 characters",
        ),
    ],
)
def test_registration_rejects_invalid_input(client, payload, message):
    response = client.post("/register", json=payload)

    assert response.status_code == 400
    assert response.get_json() == {"code": "BAD_REQUEST", "message": message}


def test_registration_rejects_non_json_and_non_object_bodies(client):
    invalid_json = client.post(
        "/register",
        data="{",
        content_type="application/json",
    )
    non_object = client.post("/register", json=["student", "password"])

    assert invalid_json.status_code == 400
    assert invalid_json.get_json() == {
        "code": "BAD_REQUEST",
        "message": "request body must be valid JSON",
    }
    assert non_object.status_code == 400
    assert non_object.get_json() == {
        "code": "BAD_REQUEST",
        "message": "request body must be a JSON object",
    }


def test_registration_rejects_duplicate_username_case_insensitively(client):
    first = client.post(
        "/register",
        json={"username": "Student_1", "password": "first password is long"},
    )
    duplicate = client.post(
        "/register",
        json={"username": " student_1 ", "password": "another long password"},
    )

    assert first.status_code == 201
    assert duplicate.status_code == 409
    assert duplicate.get_json() == {
        "code": "USERNAME_TAKEN",
        "message": "username is already in use",
    }


def test_login_accepts_correct_credentials(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_1", "password": password},
    )

    response = client.post(
        "/login",
        json={"username": " STUDENT_1 ", "password": password},
    )

    assert response.status_code == 200
    token = response.get_json()["access_token"]
    claims = jwt.decode(token, TEST_JWT_SECRET, algorithms=["HS256"])
    user = db.session.scalar(db.select(User).where(User.username == "student_1"))

    assert claims["sub"] == str(user.id)
    assert claims["role"] == "student"
    assert claims["exp"] > int(datetime.now(timezone.utc).timestamp())


@pytest.mark.parametrize(
    "credentials",
    [
        {"username": "unknown_student", "password": "correct horse battery staple"},
        {"username": "student_1", "password": "incorrect password candidate"},
    ],
)
def test_login_returns_same_error_for_unknown_user_and_wrong_password(
    client, credentials
):
    client.post(
        "/register",
        json={"username": "student_1", "password": "correct horse battery staple"},
    )

    response = client.post("/login", json=credentials)

    assert response.status_code == 401
    assert response.get_json() == {
        "code": "INVALID_CREDENTIALS",
        "message": "invalid username or password",
    }


def test_protected_route_rejects_missing_bearer_token(client):
    response = client.get("/protected-test")

    assert response.status_code == 401
    assert response.get_json() == {
        "code": "UNAUTHORIZED",
        "message": "a valid bearer token is required",
    }


def test_protected_route_allows_admin_login_token(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "admin_1", "password": password},
    )
    admin = db.session.scalar(
        db.select(User).where(User.username == "admin_1")
    )
    admin.role = "admin"
    db.session.commit()

    login_response = client.post(
        "/login",
        json={"username": "admin_1", "password": password},
    )
    token = login_response.get_json()["access_token"]

    response = client.get(
        "/protected-test",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.get_json() == {"ok": True, "user_id": 1}


def test_protected_route_rejects_non_admin_with_forbidden(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_1", "password": password},
    )
    login_response = client.post(
        "/login",
        json={"username": "student_1", "password": password},
    )
    token = login_response.get_json()["access_token"]

    response = client.get(
        "/protected-test",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 403
    assert response.get_json() == {
        "code": "FORBIDDEN",
        "message": "admin access is required",
    }


@pytest.mark.parametrize(
    ("claims", "expected_error"),
    [
        (
            {
                "sub": "not-an-integer",
                "role": "student",
                "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            },
            {
                "code": "UNAUTHORIZED",
                "message": "a valid bearer token is required",
            },
        ),
        (
            {
                "sub": "1",
                "role": "student",
                "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
            },
            {"code": "TOKEN_EXPIRED", "message": "token has expired"},
        ),
    ],
)
def test_protected_route_rejects_bad_subject_or_expired_token(
    client, claims, expected_error
):
    token = jwt.encode(claims, TEST_JWT_SECRET, algorithm="HS256")

    response = client.get(
        "/protected-test",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.get_json() == expected_error


def test_me_returns_the_profile_for_each_authenticated_user(client):
    password = "correct horse battery staple"
    first_registration = client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    second_registration = client.post(
        "/register",
        json={"username": "student_b", "password": password},
    )
    first_login = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    )
    second_login = client.post(
        "/login",
        json={"username": "student_b", "password": password},
    )

    first_response = client.get(
        "/me",
        headers={
            "Authorization": f"Bearer {first_login.get_json()['access_token']}"
        },
    )
    second_response = client.get(
        "/me",
        headers={
            "Authorization": f"Bearer {second_login.get_json()['access_token']}"
        },
    )

    first_profile = first_response.get_json()
    second_profile = second_response.get_json()
    assert first_response.status_code == second_response.status_code == 200
    assert first_profile == {
        "id": first_registration.get_json()["id"],
        "username": "student_a",
        "role": "student",
        "created_at": first_profile["created_at"],
    }
    assert second_profile == {
        "id": second_registration.get_json()["id"],
        "username": "student_b",
        "role": "student",
        "created_at": second_profile["created_at"],
    }
    assert "password_hash" not in first_profile
    assert "password_hash" not in second_profile


def test_me_returns_not_found_when_authenticated_user_no_longer_exists(client):
    token = jwt.encode(
        {
            "sub": "999",
            "role": "student",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )

    response = client.get(
        "/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 404
    assert response.get_json() == {
        "code": "USER_NOT_FOUND",
        "message": "user profile not found",
    }


def test_patch_me_updates_username_and_returns_public_profile(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    login_response = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    )
    token = login_response.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    before = client.get("/me", headers=headers).get_json()
    response = client.patch(
        "/me",
        json={"username": " New_Student "},
        headers=headers,
    )

    assert response.status_code == 200
    profile = response.get_json()
    assert profile["id"] == before["id"]
    assert profile["username"] == "new_student"
    assert profile["role"] == "student"
    assert profile["created_at"] == before["created_at"]
    assert "password_hash" not in profile


def test_patch_me_rejects_role_and_leaves_profile_unchanged(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = client.patch(
        "/me",
        json={"username": "new_student", "role": "admin"},
        headers=headers,
    )
    profile = client.get("/me", headers=headers).get_json()

    assert response.status_code == 400
    assert response.get_json() == {
        "code": "BAD_REQUEST",
        "message": "unexpected field: role",
    }
    assert profile["username"] == "student_a"
    assert profile["role"] == "student"


def test_patch_me_rejects_username_conflicts(client):
    password = "correct horse battery staple"
    client.post("/register", json={"username": "student_a", "password": password})
    client.post("/register", json={"username": "student_b", "password": password})
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]

    response = client.patch(
        "/me",
        json={"username": "STUDENT_B"},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 409
    assert response.get_json() == {
        "code": "USERNAME_TAKEN",
        "message": "username is already in use",
    }


def test_create_expense_uses_authenticated_user_instead_of_client_user_id(client):
    password = "correct horse battery staple"
    first_registration = client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    second_registration = client.post(
        "/register",
        json={"username": "student_b", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]

    response = client.post(
        "/expenses",
        json={
            "user_id": second_registration.get_json()["id"],
            "amount_cents": 1234,
            "category": "Food",
            "description": "Lunch",
            "date": "2026-11-24",
        },
        headers={"Authorization": f"Bearer {token}"},
    )

    payload = response.get_json()
    expense = db.session.get(Expense, payload["id"])
    assert response.status_code == 201
    assert payload == {
        "id": expense.id,
        "user_id": first_registration.get_json()["id"],
        "amount_cents": 1234,
        "category": "Food",
        "description": "Lunch",
        "date": "2026-11-24",
    }
    assert expense.user_id != second_registration.get_json()["id"]


def test_list_expenses_returns_only_authenticated_users_expenses(client):
    password = "correct horse battery staple"
    first_registration = client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    second_registration = client.post(
        "/register",
        json={"username": "student_b", "password": password},
    )
    first_token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    second_token = client.post(
        "/login",
        json={"username": "student_b", "password": password},
    ).get_json()["access_token"]

    first_expense = client.post(
        "/expenses",
        json={"amount_cents": 1234, "category": "Food"},
        headers={"Authorization": f"Bearer {first_token}"},
    ).get_json()
    client.post(
        "/expenses",
        json={"amount_cents": 2500, "category": "Books"},
        headers={"Authorization": f"Bearer {second_token}"},
    )

    response = client.get(
        "/expenses",
        headers={"Authorization": f"Bearer {first_token}"},
    )

    assert response.status_code == 200
    assert response.get_json() == {
        "items": [
            {
                "id": first_expense["id"],
                "user_id": first_registration.get_json()["id"],
                "amount_cents": 1234,
                "category": "Food",
                "description": None,
                "date": first_expense["date"],
            }
        ],
        "page": 1,
        "per_page": 10,
        "total": 1,
        "pages": 1,
    }
    assert response.get_json()["items"][0]["user_id"] != second_registration.get_json()["id"]


def test_list_expenses_paginates_scoped_results_and_handles_past_end(client):
    password = "correct horse battery staple"
    client.post("/register", json={"username": "student_a", "password": password})
    client.post("/register", json={"username": "student_b", "password": password})
    token_a = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    token_b = client.post(
        "/login",
        json={"username": "student_b", "password": password},
    ).get_json()["access_token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    created_a = [
        client.post(
            "/expenses",
            json={"amount_cents": amount, "category": "Food"},
            headers=headers_a,
        ).get_json()
        for amount in (100, 200, 300)
    ]
    client.post(
        "/expenses",
        json={"amount_cents": 400, "category": "Books"},
        headers=headers_b,
    )

    second_page = client.get(
        "/expenses?page=2&per_page=2",
        headers=headers_a,
    )
    past_end = client.get(
        "/expenses?page=3&per_page=2",
        headers=headers_a,
    )

    assert second_page.status_code == 200
    assert second_page.get_json() == {
        "items": [created_a[2]],
        "page": 2,
        "per_page": 2,
        "total": 3,
        "pages": 2,
    }
    assert past_end.status_code == 200
    assert past_end.get_json() == {
        "items": [],
        "page": 3,
        "per_page": 2,
        "total": 3,
        "pages": 2,
    }


def test_list_expenses_returns_zero_pages_when_user_has_no_expenses(client):
    password = "correct horse battery staple"
    client.post("/register", json={"username": "student_a", "password": password})
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]

    response = client.get(
        "/expenses",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.get_json() == {
        "items": [],
        "page": 1,
        "per_page": 10,
        "total": 0,
        "pages": 0,
    }


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("page=0", "page must be at least 1"),
        ("page=-3", "page must be at least 1"),
        ("page=foo", "page must be an integer"),
        ("per_page=0", "per_page must be at least 1"),
        ("per_page=-5", "per_page must be at least 1"),
        ("per_page=999", "per_page must be no greater than 50"),
        ("per_page=abc", "per_page must be an integer"),
    ],
)
def test_list_expenses_rejects_invalid_pagination_parameters(
    client, query, message
):
    password = "correct horse battery staple"
    client.post("/register", json={"username": "student_a", "password": password})
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]

    response = client.get(
        f"/expenses?{query}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 400
    assert response.get_json() == {
        "code": "BAD_REQUEST",
        "message": message,
    }


def test_get_expense_is_owner_scoped_and_uses_json_not_found(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    client.post(
        "/register",
        json={"username": "student_b", "password": password},
    )
    token_a = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    token_b = client.post(
        "/login",
        json={"username": "student_b", "password": password},
    ).get_json()["access_token"]
    expense = client.post(
        "/expenses",
        json={"amount_cents": 1234, "category": "Food"},
        headers={"Authorization": f"Bearer {token_a}"},
    ).get_json()

    own_response = client.get(
        f"/expenses/{expense['id']}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    other_owner_response = client.get(
        f"/expenses/{expense['id']}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    missing_response = client.get(
        "/expenses/999",
        headers={"Authorization": f"Bearer {token_a}"},
    )

    assert own_response.status_code == 200
    assert own_response.get_json() == expense
    assert other_owner_response.status_code == missing_response.status_code == 404
    assert other_owner_response.is_json
    assert other_owner_response.get_json() == missing_response.get_json() == {
        "code": "EXPENSE_NOT_FOUND",
        "message": "expense not found",
    }


def test_patch_expense_updates_owned_expense_and_persists_changes(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    expense = client.post(
        "/expenses",
        json={"amount_cents": 1234, "category": "Food"},
        headers=headers,
    ).get_json()

    response = client.patch(
        f"/expenses/{expense['id']}",
        json={"amount_cents": 1500, "description": "Updated lunch"},
        headers=headers,
    )
    persisted = client.get(f"/expenses/{expense['id']}", headers=headers)

    assert response.status_code == 200
    assert response.get_json()["amount_cents"] == 1500
    assert response.get_json()["description"] == "Updated lunch"
    assert persisted.status_code == 200
    assert persisted.get_json() == response.get_json()


def test_patch_expense_rejects_empty_body(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    expense = client.post(
        "/expenses",
        json={"amount_cents": 1234, "category": "Food"},
        headers={"Authorization": f"Bearer {token}"},
    ).get_json()

    response = client.patch(
        f"/expenses/{expense['id']}",
        json={},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 400
    assert response.get_json() == {
        "code": "BAD_REQUEST",
        "message": "at least one expense field is required",
    }


def test_delete_expense_removes_owned_expense(client):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    expense = client.post(
        "/expenses",
        json={"amount_cents": 1234, "category": "Food"},
        headers=headers,
    ).get_json()

    response = client.delete(f"/expenses/{expense['id']}", headers=headers)
    missing_response = client.get(f"/expenses/{expense['id']}", headers=headers)

    assert response.status_code == 204
    assert response.data == b""
    assert missing_response.status_code == 404
    assert missing_response.get_json() == {
        "code": "EXPENSE_NOT_FOUND",
        "message": "expense not found",
    }


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (
            {"amount_cents": 0, "category": "Food"},
            "amount_cents must be a positive integer",
        ),
        (
            {"amount_cents": 100, "category": "Food", "date": "not-a-date"},
            "date must be a valid ISO date",
        ),
    ],
)
def test_create_expense_rejects_invalid_fields(client, payload, message):
    password = "correct horse battery staple"
    client.post(
        "/register",
        json={"username": "student_a", "password": password},
    )
    token = client.post(
        "/login",
        json={"username": "student_a", "password": password},
    ).get_json()["access_token"]

    response = client.post(
        "/expenses",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 400
    assert response.get_json() == {"code": "BAD_REQUEST", "message": message}
