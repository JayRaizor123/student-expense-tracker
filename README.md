# Student Expense Tracker

A minimal Flask starter app with a homepage and a health-check endpoint.
It uses SQLite for development and Flask-Migrate for schema migrations.

## Setup

From this directory, create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

On Windows, activate it with:

```bat
venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Database migrations

The development database is `instance/dev.db`. After changing a model, create
and apply a migration:

```bash
flask --app app db init
flask --app app db migrate -m "Create user table"
flask --app app db upgrade
```

Run `db init` only once. The `User` model stores a unique username, a password
hash, and a creation timestamp.

## Run

```bash
python app.py
```

Open [http://127.0.0.1:5000/](http://127.0.0.1:5000/) for the homepage or
[http://127.0.0.1:5000/health](http://127.0.0.1:5000/health) for the JSON
health check.

## Test

```bash
pytest
```
