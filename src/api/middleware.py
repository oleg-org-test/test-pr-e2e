"""
Request middleware for the API.
Handles logging, rate limiting, and request validation.
"""
import time
from functools import wraps


REQUEST_LOG = []
RATE_LIMIT = 100
RATE_WINDOW = 60


def log_request(endpoint, method):
    """
    Logs an API request.
    """
    REQUEST_LOG.append({
        "endpoint": endpoint,
        "method": method,
        "timestamp": time.time()
    })


def get_recent_requests(window_seconds=60):
    """
    Returns requests from the last N seconds.
    """
    cutoff = time.time() - window_seconds
    return [r for r in REQUEST_LOG if r["timestamp"] > cutoff]


def rate_limit(f):
    """
    Rate limiting decorator.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        recent = get_recent_requests(RATE_WINDOW)
        if len(recent) > RATE_LIMIT:
            return {"error": "Rate limit exceeded"}, 429
        return f(*args, **kwargs)
    return decorated

