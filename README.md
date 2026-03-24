# Secure Password Manager API

A production-ready password management API built with **FastAPI**.

## Features

| Feature | Description |
|---|---|
| **Password Strength Checker** | Validates length, character classes, rejects whitespace/empty |
| **Breach Detection** | HIBP API with k-anonymity (only 5-char hash prefix leaves your machine) |
| **Password Generator** | CSPRNG via `secrets`, configurable length, optional no-symbols |
| **Slack Integration** | Send passwords via Slack incoming webhook |
| **Rate Limiting** | Per-IP rate limiting via `slowapi` |
| **Security** | No passwords stored or logged — ever |

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Copy and edit configuration
cp .env.example .env

# Run the server
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000/docs** for interactive Swagger UI.

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/check-password` | Check strength + HIBP breach |
| `POST` | `/generate-password` | Generate secure password |
| `POST` | `/send-to-slack` | Send password to Slack |
| `GET`  | `/health` | Health check |

## Docker

```bash
docker build -t password-manager .
docker run -p 8000:8000 --env-file .env password-manager
```

## Tests

```bash
pytest tests/ -v
```
