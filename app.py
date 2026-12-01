import os
import re

import click
from flask import Flask, jsonify
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from extensions import db, migrate
from models import User


def home():
    return """
    <!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Student Expense Tracker</title>
      </head>
      <body>
        <main>
          <h1>Student Expense Tracker</h1>
          <p>Welcome! Your expense tracker is ready.</p>
        </main>
      </body>
    </html>
    """


def health():
    return jsonify(
        application="Student Expense Tracker",
        status="healthy",
    )


def create_app():
    app = Flask(__name__)
    app.config.from_mapping(
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "STUDENT_EXPENSE_TRACKER_DATABASE_URI",
            "sqlite:///dev.db",
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        JWT_SECRET=os.environ.get("JWT_SECRET"),
        JWT_LIFETIME_SECONDS=int(
            os.environ.get("JWT_LIFETIME_SECONDS", "3600")
        ),
    )

    db.init_app(app)
    migrate.init_app(app, db)

    app.add_url_rule("/", endpoint="home", view_func=home)
    app.add_url_rule("/health", endpoint="health", view_func=health)

    @app.cli.command("create-admin")
    @click.argument("username")
    def create_admin(username):
        normalized_username = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9_]{3,30}", normalized_username):
            raise click.BadParameter(
                "must be 3-30 characters and contain only lowercase letters, "
                "numbers, and underscores"
            )

        username_exists = db.session.scalar(
            db.select(User.id).where(
                func.lower(User.username) == normalized_username
            )
        )
        if username_exists is not None:
            raise click.ClickException(
                "username is already in use; existing users are not promoted"
            )

        password = click.prompt(
            "Password",
            hide_input=True,
            confirmation_prompt=True,
        )
        if not 12 <= len(password) <= 128:
            raise click.ClickException(
                "password must be between 12 and 128 characters"
            )
        if not password.strip():
            raise click.ClickException(
                "password must contain a non-whitespace character"
            )

        admin = User(
            username=normalized_username,
            password_hash=generate_password_hash(password),
            role="admin",
        )
        db.session.add(admin)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            username_exists = db.session.scalar(
                db.select(User.id).where(
                    func.lower(User.username) == normalized_username
                )
            )
            if username_exists is not None:
                raise click.ClickException(
                    "username is already in use; existing users are not promoted"
                ) from None
            raise

        click.echo(f"Admin user '{normalized_username}' created.")

    from auth import auth_bp
    from expenses import expenses_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(expenses_bp)
    return app


if __name__ == "__main__":
    create_app().run(debug=True)
