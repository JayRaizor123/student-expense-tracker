import re
from datetime import date, datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db
from models import Expense, User

auth_bp = Blueprint("auth", __name__)


def token_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        authorization = request.headers.get("Authorization", "")
        scheme, separator, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not separator or not token.strip():
            return jsonify(
                code="UNAUTHORIZED",
                message="a valid bearer token is required",
            ), 401

        secret = current_app.config["JWT_SECRET"]
        if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
            raise RuntimeError("JWT_SECRET must be configured with at least 32 bytes")

        try:
            payload = jwt.decode(token.strip(), secret, algorithms=["HS256"])
            subject = payload.get("sub")
            if not isinstance(subject, str):
                raise ValueError("JWT subject must be a string")
            g.current_user_id = int(subject)
        except jwt.ExpiredSignatureError:
            return jsonify(
                code="TOKEN_EXPIRED",
                message="token has expired",
            ), 401
        except (jwt.InvalidTokenError, ValueError):
            return jsonify(
                code="UNAUTHORIZED",
                message="a valid bearer token is required",
            ), 401

        return view_function(*args, **kwargs)

    return wrapped_view


def _profile_payload(user):
    created_at = user.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    created_at = created_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "created_at": created_at,
    }


def _expense_payload(expense):
    return {
        "id": expense.id,
        "user_id": expense.user_id,
        "amount_cents": expense.amount_cents,
        "category": expense.category,
        "description": expense.description,
        "date": expense.date.isoformat(),
    }


@auth_bp.post("/register")
def register():
    if not request.is_json:
        return jsonify(code="BAD_REQUEST", message="request body must be JSON"), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify(code="BAD_REQUEST", message="request body must be valid JSON"), 400
    if not isinstance(data, dict):
        return jsonify(code="BAD_REQUEST", message="request body must be a JSON object"), 400

    expected_fields = {"username", "password"}
    missing_fields = expected_fields - data.keys()
    if missing_fields:
        field = sorted(missing_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"{field} is required"), 400

    extra_fields = data.keys() - expected_fields
    if extra_fields:
        field = sorted(extra_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"unexpected field: {field}"), 400

    if not isinstance(data["username"], str):
        return jsonify(code="BAD_REQUEST", message="username must be a string"), 400
    if not isinstance(data["password"], str):
        return jsonify(code="BAD_REQUEST", message="password must be a string"), 400

    username = data["username"].strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
        return jsonify(
            code="BAD_REQUEST",
            message="username must be 3-30 characters and contain only lowercase letters, numbers, and underscores",
        ), 400

    password = data["password"]
    if not 12 <= len(password) <= 128:
        return jsonify(
            code="BAD_REQUEST",
            message="password must be between 12 and 128 characters",
        ), 400
    if not password.strip():
        return jsonify(
            code="BAD_REQUEST",
            message="password must contain a non-whitespace character",
        ), 400

    username_exists = db.session.scalar(
        db.select(User.id).where(func.lower(User.username) == username)
    )
    if username_exists is not None:
        return jsonify(
            code="USERNAME_TAKEN",
            message="username is already in use",
        ), 409

    user = User(
        username=username,
        password_hash=generate_password_hash(password),
    )
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        username_exists = db.session.scalar(
            db.select(User.id).where(func.lower(User.username) == username)
        )
        if username_exists is not None:
            return jsonify(
                code="USERNAME_TAKEN",
                message="username is already in use",
            ), 409
        raise

    created_at = user.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    created_at = created_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    return jsonify(
        id=user.id,
        username=user.username,
        created_at=created_at,
    ), 201


@auth_bp.post("/login")
def login():
    if not request.is_json:
        return jsonify(code="BAD_REQUEST", message="request body must be JSON"), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify(code="BAD_REQUEST", message="request body must be valid JSON"), 400
    if not isinstance(data, dict):
        return jsonify(code="BAD_REQUEST", message="request body must be a JSON object"), 400

    expected_fields = {"username", "password"}
    missing_fields = expected_fields - data.keys()
    if missing_fields:
        field = sorted(missing_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"{field} is required"), 400

    extra_fields = data.keys() - expected_fields
    if extra_fields:
        field = sorted(extra_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"unexpected field: {field}"), 400

    if not isinstance(data["username"], str):
        return jsonify(code="BAD_REQUEST", message="username must be a string"), 400
    if not isinstance(data["password"], str):
        return jsonify(code="BAD_REQUEST", message="password must be a string"), 400

    username = data["username"].strip().lower()
    user = db.session.scalar(
        db.select(User).where(func.lower(User.username) == username)
    )
    if user is None or not check_password_hash(user.password_hash, data["password"]):
        return jsonify(
            code="INVALID_CREDENTIALS",
            message="invalid username or password",
        ), 401

    secret = current_app.config["JWT_SECRET"]
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("JWT_SECRET must be configured with at least 32 bytes")

    payload = {
        "sub": str(user.id),
        "role": user.role,
        "exp": datetime.now(timezone.utc)
        + timedelta(seconds=current_app.config["JWT_LIFETIME_SECONDS"]),
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    return jsonify(access_token=token)


@auth_bp.get("/protected-test")
@token_required
def protected_test():
    user = db.session.get(User, g.current_user_id)
    if user is None or user.role != "admin":
        return jsonify(
            code="FORBIDDEN",
            message="admin access is required",
        ), 403

    return jsonify(ok=True, user_id=g.current_user_id)


@auth_bp.get("/me")
@token_required
def get_me():
    user = db.session.get(User, g.current_user_id)
    if user is None:
        return jsonify(
            code="USER_NOT_FOUND",
            message="user profile not found",
        ), 404

    return jsonify(_profile_payload(user))


@auth_bp.patch("/me")
@token_required
def update_me():
    user = db.session.get(User, g.current_user_id)
    if user is None:
        return jsonify(
            code="USER_NOT_FOUND",
            message="user profile not found",
        ), 404

    if not request.is_json:
        return jsonify(code="BAD_REQUEST", message="request body must be JSON"), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify(code="BAD_REQUEST", message="request body must be valid JSON"), 400
    if not isinstance(data, dict):
        return jsonify(code="BAD_REQUEST", message="request body must be a JSON object"), 400

    extra_fields = data.keys() - {"username"}
    if extra_fields:
        field = sorted(extra_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"unexpected field: {field}"), 400
    if "username" not in data:
        return jsonify(code="BAD_REQUEST", message="username is required"), 400
    if not isinstance(data["username"], str):
        return jsonify(code="BAD_REQUEST", message="username must be a string"), 400

    username = data["username"].strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
        return jsonify(
            code="BAD_REQUEST",
            message="username must be 3-30 characters and contain only lowercase letters, numbers, and underscores",
        ), 400

    username_exists = db.session.scalar(
        db.select(User.id).where(
            func.lower(User.username) == username,
            User.id != user.id,
        )
    )
    if username_exists is not None:
        return jsonify(
            code="USERNAME_TAKEN",
            message="username is already in use",
        ), 409

    user.username = username
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        username_exists = db.session.scalar(
            db.select(User.id).where(
                func.lower(User.username) == username,
                User.id != user.id,
            )
        )
        if username_exists is not None:
            return jsonify(
                code="USERNAME_TAKEN",
                message="username is already in use",
            ), 409
        raise

    return jsonify(_profile_payload(user))


@auth_bp.get("/expenses")
@token_required
def list_expenses():
    user = db.session.get(User, g.current_user_id)
    if user is None:
        return jsonify(
            code="USER_NOT_FOUND",
            message="user profile not found",
        ), 404

    expenses = db.session.scalars(
        db.select(Expense)
        .where(Expense.user_id == g.current_user_id)
        .order_by(Expense.id)
    ).all()
    return jsonify([_expense_payload(expense) for expense in expenses])


@auth_bp.get("/expenses/<int:expense_id>")
@token_required
def get_expense(expense_id):
    expense = db.session.scalar(
        db.select(Expense).where(
            Expense.id == expense_id,
            Expense.user_id == g.current_user_id,
        )
    )
    if expense is None:
        return jsonify(
            code="EXPENSE_NOT_FOUND",
            message="expense not found",
        ), 404

    return jsonify(_expense_payload(expense))


@auth_bp.post("/expenses")
@token_required
def create_expense():
    user = db.session.get(User, g.current_user_id)
    if user is None:
        return jsonify(
            code="USER_NOT_FOUND",
            message="user profile not found",
        ), 404

    if not request.is_json:
        return jsonify(code="BAD_REQUEST", message="request body must be JSON"), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify(code="BAD_REQUEST", message="request body must be valid JSON"), 400
    if not isinstance(data, dict):
        return jsonify(code="BAD_REQUEST", message="request body must be a JSON object"), 400

    data.pop("user_id", None)
    allowed_fields = {"amount_cents", "category", "description", "date"}
    extra_fields = data.keys() - allowed_fields
    if extra_fields:
        field = sorted(extra_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"unexpected field: {field}"), 400

    required_fields = {"amount_cents", "category"}
    missing_fields = required_fields - data.keys()
    if missing_fields:
        field = sorted(missing_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"{field} is required"), 400

    amount_cents = data["amount_cents"]
    if type(amount_cents) is not int or amount_cents <= 0:
        return jsonify(
            code="BAD_REQUEST",
            message="amount_cents must be a positive integer",
        ), 400

    if not isinstance(data["category"], str):
        return jsonify(code="BAD_REQUEST", message="category must be a string"), 400
    category = data["category"].strip()
    if not category or len(category) > 50:
        return jsonify(
            code="BAD_REQUEST",
            message="category must be 1-50 characters",
        ), 400

    description = data.get("description")
    if description is not None and not isinstance(description, str):
        return jsonify(
            code="BAD_REQUEST",
            message="description must be a string or null",
        ), 400

    expense_date = date.today()
    if "date" in data:
        if not isinstance(data["date"], str):
            return jsonify(code="BAD_REQUEST", message="date must be an ISO date string"), 400
        try:
            expense_date = date.fromisoformat(data["date"])
        except ValueError:
            return jsonify(
                code="BAD_REQUEST",
                message="date must be a valid ISO date",
            ), 400

    expense = Expense(
        user_id=g.current_user_id,
        amount_cents=amount_cents,
        category=category,
        description=description,
        date=expense_date,
    )
    db.session.add(expense)
    db.session.commit()

    return jsonify(_expense_payload(expense)), 201
