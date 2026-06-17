"""
User Management Microservice
A service for handling user profiles and content moderation.
"""
from flask import Flask

from src.api.routes import register_routes


def create_app():
    """
    Application factory for the user management service.
    """
    app = Flask(__name__)
    register_routes(app)
    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
