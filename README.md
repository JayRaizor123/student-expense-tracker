# Student Expense Tracker

A minimal Flask starter app with a homepage and a health-check endpoint.
It uses SQLite for development and Flask-Migrate for schema migrations.
The `create_app()` factory is in `app.py`; authentication routes and the JWT
guard are in `auth.py`, and the `User` model is in `models.py`.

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

The development database is `instance/dev.db`. Set
`STUDENT_EXPENSE_TRACKER_DATABASE_URI` to override its URI (for example, when
deploying). After changing a model, create and apply a migration:

```bash
flask --app app db init
flask --app app db migrate -m "Create user table"
flask --app app db upgrade
```

Run `db init` only once. The `User` model stores a unique username, a password
hash, a role (defaulting to `student`), and a creation timestamp.

To create an administrator, run this after applying the database migrations:

```bash
flask --app app create-admin admin_username
```

The command prompts for the password without displaying it and requires
confirmation. It hashes the password and refuses to promote an existing user.

## JWT configuration

The app reads `JWT_SECRET` from the environment and defaults
`JWT_LIFETIME_SECONDS` to 3600 seconds (one hour). Generate a secret and set it
in the same terminal before starting the app:

```bash
export JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Do not commit the secret. Set `JWT_LIFETIME_SECONDS` in the environment to
override the default.

`POST /login` accepts a JSON `username` and `password`. On successful
credentials it returns an HS256 JWT in the `access_token` field with the
user ID (`sub`), role, and expiration (`exp`) claims.
The example `GET /protected-test` route requires that token in the
`Authorization: Bearer <token>` header.
`GET /me` returns the authenticated user's public profile, and `PATCH /me`
allows changing only the username; extra fields are rejected.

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
