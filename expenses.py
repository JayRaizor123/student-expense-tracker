from datetime import date

from flask import Blueprint, g, jsonify, request
from sqlalchemy import func

from auth import token_required
from extensions import db
from models import Expense, User

expenses_bp = Blueprint("expenses", __name__)


def _expense_payload(expense):
    return {
        "id": expense.id,
        "user_id": expense.user_id,
        "amount_cents": expense.amount_cents,
        "category": expense.category,
        "description": expense.description,
        "date": expense.date.isoformat(),
    }


@expenses_bp.get("/expenses")
@token_required
def list_expenses():
    try:
        page = int(request.args.get("page", "1"))
    except ValueError:
        return jsonify(
            code="BAD_REQUEST",
            message="page must be an integer",
        ), 400
    if page < 1:
        return jsonify(
            code="BAD_REQUEST",
            message="page must be at least 1",
        ), 400

    try:
        per_page = int(request.args.get("per_page", "10"))
    except ValueError:
        return jsonify(
            code="BAD_REQUEST",
            message="per_page must be an integer",
        ), 400
    if per_page < 1:
        return jsonify(
            code="BAD_REQUEST",
            message="per_page must be at least 1",
        ), 400
    if per_page > 50:
        return jsonify(
            code="BAD_REQUEST",
            message="per_page must be no greater than 50",
        ), 400

    user = db.session.get(User, g.current_user_id)
    if user is None:
        return jsonify(
            code="USER_NOT_FOUND",
            message="user profile not found",
        ), 404

    scoped_query = db.select(Expense).where(
        Expense.user_id == g.current_user_id
    )
    total = db.session.scalar(
        db.select(func.count(Expense.id)).where(
            Expense.user_id == g.current_user_id
        )
    )
    pages = (total + per_page - 1) // per_page

    expenses = []
    if page <= pages:
        expenses = db.session.scalars(
            scoped_query
            .order_by(Expense.id.asc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        ).all()

    return jsonify(
        items=[_expense_payload(expense) for expense in expenses],
        page=page,
        per_page=per_page,
        total=total,
        pages=pages,
    )


@expenses_bp.get("/expenses/<int:expense_id>")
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


@expenses_bp.patch("/expenses/<int:expense_id>")
@token_required
def update_expense(expense_id):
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

    if not request.is_json:
        return jsonify(code="BAD_REQUEST", message="request body must be JSON"), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify(code="BAD_REQUEST", message="request body must be valid JSON"), 400
    if not isinstance(data, dict):
        return jsonify(code="BAD_REQUEST", message="request body must be a JSON object"), 400

    if not data:
        return jsonify(
            code="BAD_REQUEST",
            message="at least one expense field is required",
        ), 400

    allowed_fields = {"amount_cents", "category", "description", "date"}
    extra_fields = data.keys() - allowed_fields
    if extra_fields:
        field = sorted(extra_fields)[0]
        return jsonify(code="BAD_REQUEST", message=f"unexpected field: {field}"), 400

    updates = {}
    if "amount_cents" in data:
        amount_cents = data["amount_cents"]
        if type(amount_cents) is not int or amount_cents <= 0:
            return jsonify(
                code="BAD_REQUEST",
                message="amount_cents must be a positive integer",
            ), 400
        updates["amount_cents"] = amount_cents

    if "category" in data:
        if not isinstance(data["category"], str):
            return jsonify(code="BAD_REQUEST", message="category must be a string"), 400
        category = data["category"].strip()
        if not category or len(category) > 50:
            return jsonify(
                code="BAD_REQUEST",
                message="category must be 1-50 characters",
            ), 400
        updates["category"] = category

    if "description" in data:
        description = data["description"]
        if description is not None and not isinstance(description, str):
            return jsonify(
                code="BAD_REQUEST",
                message="description must be a string or null",
            ), 400
        updates["description"] = description

    if "date" in data:
        if not isinstance(data["date"], str):
            return jsonify(code="BAD_REQUEST", message="date must be an ISO date string"), 400
        try:
            updates["date"] = date.fromisoformat(data["date"])
        except ValueError:
            return jsonify(
                code="BAD_REQUEST",
                message="date must be a valid ISO date",
            ), 400

    for field, value in updates.items():
        setattr(expense, field, value)
    db.session.commit()

    return jsonify(_expense_payload(expense))


@expenses_bp.delete("/expenses/<int:expense_id>")
@token_required
def delete_expense(expense_id):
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

    db.session.delete(expense)
    db.session.commit()
    return "", 204


@expenses_bp.post("/expenses")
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
