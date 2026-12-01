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

`GET /expenses` returns only the authenticated user's expenses. It accepts
positive integer `page` and `per_page` query parameters, defaulting to page 1
with 10 items per page; `per_page` is capped at 50. The response includes
`items`, `page`, `per_page`, `total`, and `pages`. Pages beyond the last page
return an empty `items` list with the same totals.

## Running with Docker Compose

### Prerequisites

Install Docker Desktop, or Docker Engine with the Docker Compose plugin. Python
and a virtual environment are only needed if you want to run the test suite
outside Docker.

### Configure the environment

Clone the repository and move into the project directory:

```bash
git clone <repository-url>
cd student-expense-tracker
```

Copy the example environment file:

```bash
cp .env.example .env
```

Edit `.env` and set:

- `JWT_SECRET` to a random secret at least 32 bytes long. You can generate one
  with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.
- `POSTGRES_PASSWORD` to a strong URL-safe password, since Compose uses it in
  the PostgreSQL connection URL.

The `.env` file is ignored by Git; do not commit real secrets.

### Start the services

Build the web image and start the app and PostgreSQL:

```bash
docker compose up --build --wait --wait-timeout 60
```

Compose waits for both `db` and `web` to become healthy. Gunicorn listens on
`0.0.0.0:8000` inside the container, and the app is available at
`http://localhost:8000`.

Apply the database migrations to the PostgreSQL database:

```bash
docker compose exec web flask --app app db upgrade
```

### Verify the API

Check the health endpoint:

```bash
curl http://localhost:8000/health
```

It should return JSON with `"status":"healthy"`.

Register a user (choose a unique username and a strong password):

```bash
curl -H 'Content-Type: application/json' \
  -d '{"username":"demo_user","password":"replace-with-a-long-unique-password"}' \
  http://localhost:8000/register
```

Log in with the same credentials and copy `access_token` from the response:

```bash
curl -H 'Content-Type: application/json' \
  -d '{"username":"demo_user","password":"replace-with-a-long-unique-password"}' \
  http://localhost:8000/login
```

Use that token to create an expense, then list the user's expenses:

```bash
TOKEN='<paste access_token here>'
curl -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"amount_cents":425,"category":"food","description":"compose-check"}' \
  http://localhost:8000/expenses

curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/expenses
```

The list response should include the new expense in `items`.

### Verify persistence

Stop and recreate the containers without removing the named database volume:

```bash
docker compose down
docker compose up --wait --wait-timeout 60
```

Log in again to get a fresh token, then request `GET /expenses` with that
token. The same expense should still be present. Do not use `docker compose
down -v` if you want to keep the database volume.

## Deploying to Render with Neon

The root `render.yaml` defines a free Render web service built from the
project's Dockerfile, with `/health` as its health check. It asks Render to
generate `JWT_SECRET` and prompts you to provide
`STUDENT_EXPENSE_TRACKER_DATABASE_URI`; no database credentials belong in
this repository.

1. Create a Neon project and database, then copy its connection URL.
2. Push this repository to GitHub and connect it to Render. Create a Blueprint
   using the root `render.yaml` and select the branch containing this file.
3. In Render, set `STUDENT_EXPENSE_TRACKER_DATABASE_URI` to the Neon connection
   URL in SQLAlchemy Psycopg format:
   `postgresql+psycopg://<user>:<password>@<host>/<database>?sslmode=require`.
   Keep any required URL-encoding and SSL query parameters from Neon's URL.
4. Apply database migrations to Neon from a local environment with the project
   dependencies installed:

   ```bash
   STUDENT_EXPENSE_TRACKER_DATABASE_URI='postgresql+psycopg://<user>:<password>@<host>/<database>?sslmode=require' \
     flask --app app db upgrade
   ```

5. After Render reports the service as healthy, use its public URL to verify
   `/health`, then follow the registration, login, and expense API checks
   above. Keep the Neon connection URL private; do not commit it to Git.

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
