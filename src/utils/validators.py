"""
Input validation utilities.
"""
import re


USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,32}$")
EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


def validate_username(username):
    """
    Validates a username against allowed patterns.
    """
    if not username:
        return False
    return bool(USERNAME_PATTERN.match(username))


def validate_email(email):
    """
    Validates an email address format.
    """
    if not email:
        return False
    return bool(EMAIL_PATTERN.match(email))


def validate_profile_data(data):
    """
    Validates profile data structure.
    """
    required_fields = ["username"]
    return all(field in data for field in required_fields)

