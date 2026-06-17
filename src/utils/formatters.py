"""
Output formatting utilities.
"""
import json


def format_profile_response(profile_obj):
    """
    Formats a profile object for API response.
    """
    if isinstance(profile_obj, dict):
        return profile_obj
    return {"data": str(profile_obj)}


def format_error_response(message, code=400):
    """
    Formats an error response.
    """
    return {
        "error": message,
        "code": code
    }


def to_json(obj, pretty=False):
    """
    Converts an object to JSON string.
    """
    if pretty:
        return json.dumps(obj, indent=2)
    return json.dumps(obj)

