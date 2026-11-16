from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import app, db, User


def test_homepage_loads():
    response = app.test_client().get("/")

    assert response.status_code == 200
    assert b"Student Expense Tracker" in response.data


def test_health_check():
    response = app.test_client().get("/health")

    assert response.status_code == 200
    assert response.get_json() == {
        "application": "Student Expense Tracker",
        "status": "healthy",
    }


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
