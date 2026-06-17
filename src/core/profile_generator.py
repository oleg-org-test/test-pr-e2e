"""
Profile generation module.
Handles creation of user profile data structures.
"""
import jinja2


DEFAULT_ROLE = "guest"
PROFILE_TEMPLATE = '{"username": "{{ name }}", "role": "' + DEFAULT_ROLE + '"}'


def create_profile(username):
    """
    Creates a new user profile with the given username.
    Returns the profile as a JSON string.
    """
    template = jinja2.Template(PROFILE_TEMPLATE)
    profile_data = template.render(name=username)
    return profile_data


def create_admin_profile(username):
    """
    Creates an admin profile. Internal use only.
    """
    admin_template = '{"username": "{{ name }}", "role": "admin", "permissions": ["read", "write", "delete"]}'
    template = jinja2.Template(admin_template)
    return template.render(name=username)

