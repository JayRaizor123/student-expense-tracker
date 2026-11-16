from datetime import datetime, timezone

from flask import Flask, jsonify
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///dev.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


@app.get("/")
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


@app.get("/health")
def health():
    return jsonify(
        application="Student Expense Tracker",
        status="healthy",
    )


if __name__ == "__main__":
    app.run(debug=True)
