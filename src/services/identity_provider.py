"""
Identity provider integration service.
Handles communication with external identity services.
"""
import urllib3


IDP_HEALTH_URL = "https://httpbin.org/status/200"
IDP_TIMEOUT = 10


def check_idp_status():
    """
    Checks if the identity provider service is available.
    """
    http = urllib3.PoolManager()
    response = http.request("GET", IDP_HEALTH_URL, timeout=IDP_TIMEOUT)
    return response.status


def get_idp_config():
    """
    Returns the current identity provider configuration.
    """
    return {
        "provider": "external",
        "health_endpoint": IDP_HEALTH_URL,
        "timeout": IDP_TIMEOUT
    }

