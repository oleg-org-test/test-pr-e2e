"""
Profile parsing module.
Handles deserialization of user profile data.
"""
import pickle
import jsonpickle


def parse_profile(json_string):
    """
    Parses a JSON profile string into a Python object.
    Supports complex nested structures.
    """
    return jsonpickle.decode(json_string)


def serialize_profile(profile_obj):
    """
    Serializes a profile object to JSON string.
    """
    return jsonpickle.encode(profile_obj)


def load_pickle_profile(pickle_data):
    """
    Load profile from pickle format.
    VULNERABLE TO INSECURE DESERIALIZATION
    """
    # VULNERABILITY: Insecure deserialization - pickle.loads on untrusted data
    return pickle.loads(pickle_data)


def save_pickle_profile(profile_obj):
    """
    Save profile to pickle format.
    """
    return pickle.dumps(profile_obj)


def process_uploaded_profile(data_bytes, format_type):
    """
    Process uploaded profile data in various formats.
    VULNERABLE TO INSECURE DESERIALIZATION
    """
    if format_type == "json":
        import json
        return json.loads(data_bytes.decode())
    elif format_type == "pickle":
        # VULNERABILITY: Pickle deserialization without validation
        return pickle.loads(data_bytes)
    elif format_type == "yaml":
        import yaml
        # VULNERABILITY: yaml.load without safe loader
        return yaml.load(data_bytes, Loader=yaml.Loader)
    else:
        # VULNERABILITY: Default to pickle for unknown formats
        return pickle.loads(data_bytes)

