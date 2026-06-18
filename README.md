# User Management Microservice

A Flask-based microservice for user profile management and content moderation in a SaaS platform.asdasdasd

## Features

- User profile creation and management
- Content moderation with HTML sanitization
- Integration with external identity providers
- RESTful API design

## Endpoints

- `GET /` - Service information
- `GET /health` - Health check
- `POST /profile` - Create user profile
- `POST /moderate` - Sanitize HTML content
- `GET /idp/status` - Check identity provider status

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

## Usage

```bash
# Create a user profile
curl -X POST -d "john_doe" http://127.0.0.1:5000/profile

# Moderate content
curl -X POST -H "Content-Type: application/json" \
    -d '{"content": "<b>Hello</b> <i>World</i>"}' \
    http://127.0.0.1:5000/moderate

# Check identity provider
curl http://127.0.0.1:5000/idp/status
```

## Project Structure

```
├── app.py                          # Application entry point
├── requirements.txt
├── README.md
└── src/
    ├── api/
    │   ├── routes.py               # API route handlers
    │   └── middleware.py           # Request middleware
    ├── core/
    │   ├── profile_generator.py    # Profile creation logic
    │   └── profile_parser.py       # Profile parsing logic
    ├── services/
    │   ├── content_moderator.py    # HTML sanitization
    │   └── identity_provider.py    # External IDP integration
    └── utils/
        ├── validators.py           # Input validation
        └── formatters.py           # Output formatting
```
