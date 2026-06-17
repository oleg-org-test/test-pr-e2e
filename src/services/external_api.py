"""
External API integration service.
Handles HTTP requests to external services.
"""
import urllib.request
import urllib.parse
import requests


def fetch_external_data(url):
    """
    Fetch data from external URL.
    VULNERABLE TO SSRF
    """
    # VULNERABILITY: Server-Side Request Forgery - no URL validation
    response = urllib.request.urlopen(url)
    return response.read().decode()


def fetch_with_requests(url, headers=None):
    """
    Fetch using requests library.
    VULNERABLE TO SSRF
    """
    # VULNERABILITY: SSRF - user-controlled URL with no whitelist
    resp = requests.get(url, headers=headers, timeout=30)
    return resp.text


def proxy_request(target_url):
    """
    Proxy requests to target.
    VULNERABLE TO SSRF
    """
    # VULNERABILITY: Can access internal services like http://localhost:8080, http://169.254.169.254/
    import http.client
    parsed = urllib.parse.urlparse(target_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80)
    conn.request("GET", parsed.path or "/")
    response = conn.getresponse()
    return response.read().decode()


def check_webhook_status(webhook_url):
    """
    Check if webhook is accessible.
    VULNERABLE TO SSRF
    """
    # VULNERABILITY: No validation allows accessing internal metadata endpoints
    try:
        resp = requests.get(webhook_url, timeout=5)
        return {"status": resp.status_code, "reachable": True}
    except Exception as e:
        return {"error": str(e), "reachable": False}


def fetch_user_avatar(avatar_url):
    """
    Fetch user avatar from URL.
    VULNERABLE TO SSRF
    """
    # VULNERABILITY: User-controlled URL can point to internal resources
    import urllib.request
    with urllib.request.urlopen(avatar_url) as response:
        return response.read()
