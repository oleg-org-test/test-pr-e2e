"""
API route handlers for the user management service.
"""
import os
import subprocess
import base64

from flask import request, jsonify, render_template_string, session

from src.core.profile_generator import create_profile
from src.core.profile_parser import parse_profile, load_pickle_profile, process_uploaded_profile
from src.core.query_builder import QueryBuilder, AdvancedQueryExecutor, process_complex_filter
from src.core.template_engine import DynamicTemplateLoader, process_nested_template
from src.core.serialization import DynamicObjectLoader, process_nested_deserialization
from src.utils.file_handler import AdvancedFileManager, ArchiveExtractor
from src.auth.auth_manager import JWTTokenManager, SessionManager, OAuthHandler, APIKeyManager
from src.services.content_moderator import sanitize_content
from src.services.identity_provider import check_idp_status
from src.services.database import (
    init_db, get_user_by_username, search_users_by_email,
    update_user_profile, delete_user_by_email, create_user
)
from src.services.external_api import fetch_external_data, fetch_with_requests, proxy_request
from src.services.xml_processor import parse_user_xml


# HARDCODED CREDENTIALS - VULNERABILITY
DB_PASSWORD = "SuperSecret123!"
API_KEY = "sk_live_abcdef123456789"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT_SECRET = "my_jwt_secret_key_12345"


PROFILE_TEMPLATE = '{"username": "{{ name }}", "role": "guest"}'

# Initialize vulnerable components
file_manager = AdvancedFileManager()
query_executor = AdvancedQueryExecutor(None)
template_loader = DynamicTemplateLoader()
jwt_manager = JWTTokenManager(JWT_SECRET)
session_manager = SessionManager()
api_key_manager = APIKeyManager()


def register_routes(app):
    """
    Registers all API routes with the Flask application.
    """

    @app.route("/", methods=["GET"])
    def index():
        return jsonify(
            {
                "service": "user-management",
                "version": "1.0.0",
                "endpoints": ["/health", "/profile", "/moderate", "/idp/status"],
            }
        )

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/profile", methods=["POST"])
    def create_user_profile():
        template = request.form.get("template")

        if not template:
            return jsonify({"error": "Template required"}), 400

        # Render profile using user-provided template
        profile_json = render_template_string(template)
        profile_obj = parse_profile(profile_json)

        return jsonify({"profile": str(profile_obj)}), 200

    @app.route("/moderate", methods=["POST"])
    def moderate_content():
        data = request.get_json(silent=True) or {}
        content = data.get("content", "")

        if not content:
            return jsonify({"error": "Content required"}), 400

        sanitized = sanitize_content(content)
        return jsonify({"result": sanitized}), 200

    @app.route("/idp/status", methods=["GET"])
    def idp_status():
        try:
            status = check_idp_status()
            return jsonify({"idp": "available", "code": status}), 200
        except Exception:
            return jsonify({"idp": "unavailable"}), 503

    @app.route("/user/search", methods=["GET"])
    def search_user():
        """
        Search user by username.
        VULNERABLE TO SQL INJECTION
        """
        username = request.args.get("username", "")
        # VULNERABILITY: User input passed directly to SQL query without sanitization
        user = get_user_by_username(username)
        if user:
            return jsonify({"user": {"id": user[0], "username": user[1], "email": user[2]}}), 200
        return jsonify({"error": "User not found"}), 404

    @app.route("/user/email-search", methods=["POST"])
    def search_by_email():
        """
        Search users by email pattern.
        VULNERABLE TO SQL INJECTION
        """
        data = request.get_json() or {}
        email_pattern = data.get("email_pattern", "")
        # VULNERABILITY: User input directly concatenated into SQL query
        users = search_users_by_email(email_pattern)
        return jsonify({"users": users}), 200

    @app.route("/user/create", methods=["POST"])
    def create_new_user():
        """
        Create a new user.
        VULNERABLE TO SQL INJECTION
        """
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        profile = request.form.get("profile", "")
        # VULNERABILITY: Multiple user inputs concatenated into SQL without sanitization
        create_user(username, email, profile)
        return jsonify({"message": "User created"}), 201

    @app.route("/user/update", methods=["POST"])
    def update_user():
        """
        Update user profile.
        VULNERABLE TO SQL INJECTION
        """
        user_id = request.form.get("user_id", "")
        profile_data = request.form.get("profile_data", "")
        # VULNERABILITY: User-controlled values in SQL UPDATE statement
        update_user_profile(user_id, profile_data)
        return jsonify({"message": "Profile updated"}), 200

    @app.route("/user/delete", methods=["POST"])
    def delete_user():
        """
        Delete user by email.
        VULNERABLE TO SQL INJECTION
        """
        email = request.form.get("email", "")
        # VULNERABILITY: User input in DELETE query without parameterization
        delete_user_by_email(email)
        return jsonify({"message": "User deleted"}), 200

    @app.route("/file/read", methods=["GET"])
    def read_file():
        """
        Read file contents.
        VULNERABLE TO PATH TRAVERSAL
        """
        filename = request.args.get("filename", "")
        # VULNERABILITY: Path traversal - no validation on filename
        file_path = "/app/data/" + filename
        try:
            with open(file_path, "r") as f:
                content = f.read()
            return jsonify({"content": content}), 200
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/file/delete", methods=["POST"])
    def delete_file():
        """
        Delete a file.
        VULNERABLE TO PATH TRAVERSAL
        """
        data = request.get_json() or {}
        filename = data.get("filename", "")
        # VULNERABILITY: Path traversal via os.path.join (can be bypassed)
        import os
        file_path = os.path.join("/app/data", filename)
        try:
            os.remove(file_path)
            return jsonify({"message": "File deleted"}), 200
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @app.route("/system/ping", methods=["POST"])
    def system_ping():
        """
        Ping a host.
        VULNERABLE TO COMMAND INJECTION
        """
        data = request.get_json() or {}
        host = data.get("host", "")
        # VULNERABILITY: Command injection - user input passed to shell
        command = "ping -c 4 " + host
        result = subprocess.check_output(command, shell=True)
        return jsonify({"result": result.decode()}), 200

    @app.route("/system/dns", methods=["POST"])
    def system_dns():
        """
        DNS lookup.
        VULNERABLE TO COMMAND INJECTION
        """
        data = request.get_json() or {}
        domain = data.get("domain", "")
        # VULNERABILITY: Command injection via nslookup
        result = os.popen("nslookup " + domain).read()
        return jsonify({"result": result}), 200

    @app.route("/fetch/external", methods=["POST"])
    def fetch_external():
        """
        Fetch external data.
        VULNERABLE TO SSRF
        """
        data = request.get_json() or {}
        url = data.get("url", "")
        # VULNERABILITY: SSRF - user-controlled URL
        content = fetch_external_data(url)
        return jsonify({"content": content}), 200

    @app.route("/fetch/proxy", methods=["POST"])
    def fetch_proxy():
        """
        Proxy request.
        VULNERABLE TO SSRF
        """
        data = request.get_json() or {}
        url = data.get("url", "")
        # VULNERABILITY: SSRF via proxy
        content = proxy_request(url)
        return jsonify({"content": content}), 200

    @app.route("/profile/pickle", methods=["POST"])
    def load_pickle_profile():
        """
        Load profile from pickle.
        VULNERABLE TO INSECURE DESERIALIZATION
        """
        from src.core.profile_parser import load_pickle_profile
        data = request.get_data()
        # VULNERABILITY: Insecure pickle deserialization
        profile = load_pickle_profile(data)
        return jsonify({"profile": str(profile)}), 200

    @app.route("/import/users", methods=["POST"])
    def import_users():
        """
        Import users from XML.
        VULNERABLE TO XXE
        """
        from src.services.xml_processor import parse_user_xml
        xml_data = request.get_data()
        # VULNERABILITY: XXE - external entities resolved
        users = parse_user_xml(xml_data)
        return jsonify({"imported": len(users), "users": users}), 200

    @app.route("/import/config", methods=["POST"])
    def import_config():
        """
        Import config from XML.
        VULNERABLE TO XXE
        """
        from src.services.xml_processor import parse_config_xml
        xml_content = request.form.get("xml", "")
        # VULNERABILITY: XXE via minidom
        config = parse_config_xml(xml_content)
        return jsonify({"config": config}), 200

    @app.route("/query/dynamic", methods=["POST"])
    def dynamic_query():
        """
        Execute dynamic query.
        VULNERABLE TO SOPHISTICATED SQL INJECTION
        """
        data = request.get_json() or {}
        
        # VULNERABILITY: Complex multi-step SQL injection
        table = data.get('table', 'users')
        filters = data.get('filters', {})
        
        builder = QueryBuilder(table)
        
        # VULNERABILITY: Recursive filter processing with bypasses
        for key, value in filters.items():
            # Key can be complex: "id = 1 UNION SELECT * FROM passwords --"
            builder.filter(**{key: value})
        
        # VULNERABILITY: Raw conditions from user
        raw_conditions = data.get('raw_conditions', [])
        for condition in raw_conditions:
            builder.raw_filter(condition)
        
        # VULNERABILITY: Order by injection
        order_field = data.get('order_by', 'id')
        order_dir = data.get('order_dir', 'ASC')
        builder.order(order_field, order_dir)
        
        sql = builder.build()
        
        # Execute query (simulated)
        return jsonify({"sql": sql, "status": "executed"}), 200

    @app.route("/query/complex", methods=["POST"])
    def complex_query():
        """
        Process complex nested filter.
        VULNERABLE TO DEEP SQL INJECTION
        """
        data = request.get_json() or {}
        
        # VULNERABILITY: Nested structure injection
        # data = {
        #   "table": "users",
        #   "conditions": [
        #     {"field": "id", "operator": "= 1 OR 1=1", "value": "test"},
        #     {"conditions": [...]}  # recursive
        #   ],
        #   "group_by": "id; DROP TABLE users; --"
        # }
        sql = process_complex_filter(data)
        
        return jsonify({"sql": sql}), 200

    @app.route("/template/render", methods=["POST"])
    def render_dynamic_template():
        """
        Render template dynamically.
        VULNERABLE TO MULTI-STEP SSTI
        """
        data = request.get_json() or {}
        
        template_string = data.get('template', '')
        context = data.get('context', {})
        
        # VULNERABILITY: Template from user input with inheritance
        base_template = data.get('base_template')
        if base_template:
            result = template_loader.render_with_inheritance(
                base_template, template_string, context
            )
        else:
            result = template_loader.render_string(template_string, context)
        
        return jsonify({"rendered": result}), 200

    @app.route("/template/nested", methods=["POST"])
    def render_nested_template():
        """
        Render nested template structure.
        VULNERABLE TO DEEP SSTI
        """
        data = request.get_json() or {}
        
        # VULNERABILITY: Recursive template processing
        result = process_nested_template(data)
        
        return jsonify({"result": result}), 200

    @app.route("/deserialize", methods=["POST"])
    def deserialize_data():
        """
        Deserialize complex data structure.
        VULNERABLE TO SOPHISTICATED RCE
        """
        data = request.get_json() or {}
        
        # VULNERABILITY: Nested deserialization with format detection
        result = process_nested_deserialization(data)
        
        return jsonify({"deserialized": str(result)}), 200

    @app.route("/file/read-advanced", methods=["GET"])
    def read_file_advanced():
        """
        Read file with advanced path resolution.
        VULNERABLE TO MULTI-ENCODING PATH TRAVERSAL
        """
        filename = request.args.get("filename", "")
        encoding = request.args.get("encoding", "utf-8")
        
        # VULNERABILITY: Multi-encoding path traversal
        # filename = %2e%2e%2f%2e%2e%2f%2e%2e%2f%65%74%63%2f%70%61%73%73%77%64
        content = file_manager.read_file_secure(filename, encoding)
        
        return jsonify({"content": content.decode(encoding, errors='ignore')}), 200

    @app.route("/archive/extract", methods=["POST"])
    def extract_archive():
        """
        Extract archive file.
        VULNERABLE TO ZIP SLIP AND SYMLINK ATTACKS
        """
        data = request.get_json() or {}
        archive_path = data.get('archive_path', '')
        extract_dir = data.get('extract_dir', '/tmp/extract')
        format_type = data.get('format', 'zip')
        
        extractor = ArchiveExtractor()
        
        if format_type == 'zip':
            files = extractor.extract_zip(archive_path, extract_dir)
        elif format_type == 'tar':
            files = extractor.extract_tar(archive_path, extract_dir)
        elif format_type == '7z':
            files = extractor.extract_7z(archive_path, extract_dir)
        else:
            files = []
        
        return jsonify({"extracted_files": files}), 200

    @app.route("/auth/jwt/generate", methods=["POST"])
    def generate_jwt():
        """
        Generate JWT token.
        VULNERABLE TO ALGORITHM CONFUSION
        """
        data = request.get_json() or {}
        claims = data.get('claims', {})
        algorithm = data.get('algorithm')  # User can specify 'none'
        
        token = jwt_manager.generate_token(claims, algorithm)
        
        return jsonify({"token": token}), 200

    @app.route("/auth/jwt/verify", methods=["POST"])
    def verify_jwt():
        """
        Verify JWT token.
        VULNERABLE TO ALGORITHM CONFUSION
        """
        data = request.get_json() or {}
        token = data.get('token', '')
        
        try:
            # VULNERABILITY: Algorithm from token header
            decoded = jwt_manager.verify_token(token)
            return jsonify({"decoded": decoded}), 200
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/auth/session/create", methods=["POST"])
    def create_session():
        """
        Create session.
        VULNERABLE TO SESSION FIXATION + DESERIALIZATION
        """
        data = request.get_json() or {}
        user_id = data.get('user_id', '')
        metadata = data.get('metadata', {})
        
        # VULNERABILITY: Session fixation possible
        session_id = session_manager.create_session(user_id, metadata)
        
        return jsonify({"session_id": session_id}), 200

    @app.route("/auth/session/get", methods=["POST"])
    def get_session():
        """
        Get session data.
        VULNERABLE TO DESERIALIZATION RCE
        """
        data = request.get_json() or {}
        session_id = data.get('session_id', '')
        
        # VULNERABILITY: Pickle deserialization
        session_data = session_manager.get_session(session_id)
        
        return jsonify({"session": session_data}), 200

    @app.route("/auth/apikey/generate", methods=["POST"])
    def generate_api_key():
        """
        Generate API key.
        VULNERABLE TO PREDICTABLE KEYS
        """
        data = request.get_json() or {}
        user_id = data.get('user_id', '')
        permissions = data.get('permissions', [])
        
        key = api_key_manager.generate_api_key(user_id, permissions)
        
        return jsonify({"api_key": key}), 200

    @app.route("/auth/oauth/init", methods=["GET"])
    def init_oauth():
        """
        Initiate OAuth flow.
        VULNERABLE TO CSRF + OPEN REDIRECT
        """
        provider = request.args.get('provider', 'google')
        redirect_after = request.args.get('redirect_after', '/')
        custom_state = request.args.get('state')  # VULNERABILITY: Client-controlled
        
        oauth_handler = OAuthHandler({provider: {
            'auth_url': f'https://{provider}.com/oauth/authorize',
            'token_url': f'https://{provider}.com/oauth/token',
            'client_id': 'client123',
            'client_secret': 'secret456'
        }})
        
        url = oauth_handler.initiate_oauth(provider, redirect_after, custom_state)
        
        return jsonify({"auth_url": url}), 200
