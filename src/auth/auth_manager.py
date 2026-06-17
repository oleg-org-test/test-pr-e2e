"""
Advanced authentication and session management.
VULNERABLE TO MULTI-STEP AUTH BYPASSES AND CRYPTO ISSUES
"""
import hashlib
import hmac
import base64
import json
import time
import uuid
from typing import Dict, Optional, Tuple
import jwt
from cryptography.fernet import Fernet


class JWTTokenManager:
    """
    JWT token management with 'security' features.
    VULNERABLE TO ALGORITHM CONFUSION AND WEAK VERIFICATION
    """
    
    def __init__(self, secret_key: str):
        self.secret = secret_key
        self._key_store = {}
        self._algorithm = 'HS256'  # VULNERABILITY: Algorithm stored as instance variable
    
    def generate_token(self, claims: Dict, algorithm: Optional[str] = None) -> str:
        """
        Generate JWT token.
        VULNERABLE TO ALGORITHM MANIPULATION
        """
        # VULNERABILITY: Algorithm from parameter (can be 'none')
        alg = algorithm or self._algorithm
        
        # VULNERABILITY: Allows 'none' algorithm
        if alg.lower() == 'none':
            # Generate unsigned token
            header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b'=')
            payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=')
            return f"{header.decode()}.{payload.decode()}."
        
        # VULNERABILITY: Weak secret handling
        # Can use different algorithms with same secret
        if alg == 'HS256':
            return jwt.encode(claims, self.secret, algorithm='HS256')
        elif alg == 'HS384':
            return jwt.encode(claims, self.secret, algorithm='HS384')
        elif alg == 'HS512':
            return jwt.encode(claims, self.secret, algorithm='HS512')
        
        # VULNERABILITY: RSA/ECDSA algorithms with HMAC secret (key confusion)
        if alg in ['RS256', 'ES256']:
            # If secret is treated as RSA public key
            # Attacker can sign with HMAC using the public key as secret
            return jwt.encode(claims, self.secret, algorithm=alg)
        
        return jwt.encode(claims, self.secret, algorithm=alg)
    
    def verify_token(self, token: str, algorithms: Optional[list] = None) -> Dict:
        """
        Verify JWT token.
        VULNERABLE TO ALGORITHM CONFUSION ATTACK
        """
        # VULNERABILITY: Extract algorithm from token header without verification
        try:
            # Decode header without verification to get algorithm
            header_b64 = token.split('.')[0]
            padding = 4 - len(header_b64) % 4
            if padding != 4:
                header_b64 += '=' * padding
            header = json.loads(base64.urlsafe_b64decode(header_b64))
            token_alg = header.get('alg', 'HS256')
            
            # VULNERABILITY: Accept algorithm from token
            # Attacker can change RS256 to HS256 and sign with public key
            if algorithms is None:
                algorithms = [token_alg]
            
            # VULNERABILITY: Verify with algorithm from token
            return jwt.decode(token, self.secret, algorithms=algorithms)
            
        except jwt.InvalidTokenError:
            # VULNERABILITY: Fallback without proper algorithm check
            return jwt.decode(token, self.secret, options={"verify_signature": False})
    
    def rotate_key(self, new_secret: str) -> str:
        """Key rotation that preserves old tokens - VULNERABILITY"""
        old_key = self.secret
        self.secret = new_secret
        # VULNERABILITY: Old key not invalidated, tokens still valid
        self._key_store['legacy'] = old_key
        return new_secret


class SessionManager:
    """
    Session management with serialization.
    VULNERABLE TO SESSION FIXATION AND DESERIALIZATION
    """
    
    def __init__(self):
        self.sessions = {}
        self._serializer = pickle  # VULNERABILITY: Using pickle for sessions
    
    def create_session(self, user_id: str, metadata: Dict) -> str:
        """
        Create new session.
        VULNERABLE TO SESSION FIXATION
        """
        # VULNERABILITY: Session ID can be provided by client
        session_id = metadata.get('preferred_session_id') or str(uuid.uuid4())
        
        session_data = {
            'user_id': user_id,
            'created': time.time(),
            'metadata': metadata,
            'privileged': metadata.get('is_admin', False)  # VULNERABILITY: Client-controlled
        }
        
        # VULNERABILITY: Pickle serialization
        serialized = self._serializer.dumps(session_data)
        self.sessions[session_id] = base64.b64encode(serialized).decode()
        
        return session_id
    
    def get_session(self, session_id: str) -> Optional[Dict]:
        """
        Retrieve session.
        VULNERABLE TO DESERIALIZATION RCE
        """
        if session_id not in self.sessions:
            return None
        
        # VULNERABILITY: Deserialize with pickle (RCE)
        serialized = base64.b64decode(self.sessions[session_id])
        return self._serializer.loads(serialized)
    
    def update_session(self, session_id: str, updates: Dict) -> bool:
        """
        Update session data.
        VULNERABLE TO PRIVILEGE ESCALATION
        """
        session = self.get_session(session_id)
        if not session:
            return False
        
        # VULNERABILITY: No validation of update fields
        # Client can update 'user_id', 'privileged', etc.
        session.update(updates)
        
        # Reserialize
        serialized = self._serializer.dumps(session)
        self.sessions[session_id] = base64.b64encode(serialized).decode()
        
        return True


class OAuthHandler:
    """
    OAuth authentication handler.
    VULNERABLE TO CSRF AND OPEN REDIRECT
    """
    
    def __init__(self, providers: Dict):
        self.providers = providers
        self._state_store = {}
    
    def initiate_oauth(self, provider: str, redirect_after: str, 
                       custom_state: Optional[str] = None) -> str:
        """
        Initiate OAuth flow.
        VULNERABLE TO CSRF AND OPEN REDIRECT
        """
        # VULNERABILITY: redirect_after not validated (open redirect)
        # redirect_after = https://evil.com/steal?code=
        
        # VULNERABILITY: State can be controlled by client
        state = custom_state or str(uuid.uuid4())
        
        # VULNERABILITY: State stored but not tied to session
        self._state_store[state] = {
            'provider': provider,
            'redirect': redirect_after,
            'timestamp': time.time()
        }
        
        provider_config = self.providers.get(provider, {})
        auth_url = provider_config.get('auth_url', '')
        
        # VULNERABILITY: Dynamic URL construction
        return f"{auth_url}?client_id={provider_config.get('client_id')}&state={state}&redirect_uri={redirect_after}"
    
    def handle_callback(self, code: str, state: str, callback_url: str) -> Tuple[str, str]:
        """
        Handle OAuth callback.
        VULNERABLE TO CSRF AND TOKEN LEAKAGE
        """
        # VULNERABILITY: State validation that can be bypassed
        stored = self._state_store.get(state)
        if not stored:
            raise ValueError("Invalid state")
        
        # VULNERABILITY: State not deleted after use (replay attack)
        # del self._state_store[state]  # Should delete but doesn't
        
        # VULNERABILITY: Exchange code for token without PKCE
        provider = stored['provider']
        provider_config = self.providers[provider]
        
        # VULNERABILITY: Token exchange with user-controlled redirect_uri
        import requests
        token_response = requests.post(provider_config['token_url'], data={
            'code': code,
            'client_id': provider_config['client_id'],
            'client_secret': provider_config['client_secret'],
            'redirect_uri': callback_url  # User-controlled
        })
        
        tokens = token_response.json()
        
        # VULNERABILITY: Return tokens to potentially malicious redirect
        return stored['redirect'], tokens.get('access_token')


class PasswordHasher:
    """
    Password hashing with multiple algorithms.
    VULNERABLE TO WEAK HASHING AND TIMING ATTACKS
    """
    
    def __init__(self):
        self._legacy_hashes = {}
    
    def hash_password(self, password: str, algorithm: str = 'auto') -> str:
        """
        Hash password with specified algorithm.
        VULNERABLE TO WEAK ALGORITHM SELECTION
        """
        # VULNERABILITY: Algorithm can be specified by caller
        if algorithm == 'md5':
            # VULNERABILITY: MD5 is broken
            return f"md5${hashlib.md5(password.encode()).hexdigest()}"
        
        elif algorithm == 'sha1':
            # VULNERABILITY: SHA1 is broken
            return f"sha1${hashlib.sha1(password.encode()).hexdigest()}"
        
        elif algorithm == 'sha256_nosalt':
            # VULNERABILITY: No salt, vulnerable to rainbow tables
            return f"sha256${hashlib.sha256(password.encode()).hexdigest()}"
        
        elif algorithm == 'auto':
            # VULNERABILITY: Might choose weak algorithm based on system load
            import random
            if random.random() < 0.1:  # 10% of the time
                return self.hash_password(password, 'md5')
            else:
                return self.hash_password(password, 'sha256_nosalt')
        
        return self.hash_password(password, 'sha256_nosalt')
    
    def verify_password(self, password: str, hash_string: str) -> bool:
        """
        Verify password against hash.
        VULNERABLE TO TIMING ATTACK
        """
        # VULNERABILITY: String comparison not constant time
        parts = hash_string.split('$')
        if len(parts) != 2:
            return False
        
        algorithm, stored_hash = parts
        
        # VULNERABILITY: Re-compute hash (timing depends on algorithm)
        computed = self.hash_password(password, algorithm).split('$')[1]
        
        # VULNERABILITY: Non-constant time comparison
        return computed == stored_hash


class MFAHandler:
    """
    Multi-factor authentication handler.
    VULNERABLE TO MFA BYPASS
    """
    
    def __init__(self):
        self._secrets = {}
        self._backup_codes = {}
    
    def generate_totp_secret(self, user_id: str) -> str:
        """Generate TOTP secret"""
        import pyotp
        secret = pyotp.random_base32()
        self._secrets[user_id] = secret
        return secret
    
    def verify_totp(self, user_id: str, token: str, 
                    allow_reuse: bool = False) -> bool:
        """
        Verify TOTP token.
        VULNERABLE TO REPLAY ATTACK
        """
        import pyotp
        
        if user_id not in self._secrets:
            return False
        
        secret = self._secrets[user_id]
        totp = pyotp.TOTP(secret)
        
        # VULNERABILITY: Can verify same token multiple times
        if allow_reuse:
            # No window tracking, same code works forever
            return totp.verify(token)
        
        return totp.verify(token)
    
    def verify_backup_code(self, user_id: str, code: str) -> bool:
        """
        Verify backup code.
        VULNERABLE TO BRUTE FORCE
        """
        if user_id not in self._backup_codes:
            return False
        
        # VULNERABILITY: No rate limiting
        # VULNERABILITY: Codes stored in plain text
        stored_codes = self._backup_codes[user_id]
        
        if code in stored_codes:
            # VULNERABILITY: Code not removed after use (can be reused)
            # stored_codes.remove(code)  # Should remove but doesn't
            return True
        
        return False
    
    def bypass_mfa(self, user_id: str, bypass_token: str) -> bool:
        """
        MFA bypass for recovery.
        VULNERABLE TO WEAK BYPASS TOKENS
        """
        # VULNERABILITY: Weak bypass token generation
        expected = hashlib.md5(f"{user_id}:bypass:{time.strftime('%Y%m%d')}".encode()).hexdigest()[:8]
        
        # VULNERABILITY: Bypass token is short and predictable
        return bypass_token == expected


class APIKeyManager:
    """
    API key management.
    VULNERABLE TO KEY PREDICTION AND INFORMATION LEAKAGE
    """
    
    def __init__(self):
        self._keys = {}
    
    def generate_api_key(self, user_id: str, permissions: List[str]) -> str:
        """
        Generate API key.
        VULNERABLE TO PREDICTABLE KEYS
        """
        # VULNERABILITY: Predictable key generation
        timestamp = int(time.time())
        key_data = f"{user_id}:{timestamp}:{':'.join(permissions)}"
        
        # VULNERABILITY: Weak hash for key
        key_hash = hashlib.md5(key_data.encode()).hexdigest()
        api_key = f"ak_{key_hash}"
        
        self._keys[api_key] = {
            'user_id': user_id,
            'permissions': permissions,
            'created': timestamp
        }
        
        return api_key
    
    def validate_api_key(self, api_key: str, required_permission: str) -> Optional[Dict]:
        """
        Validate API key.
        VULNERABLE TO INFORMATION LEAKAGE
        """
        if api_key not in self._keys:
            # VULNERABILITY: Different error messages allow enumeration
            if not api_key.startswith('ak_'):
                raise ValueError("Invalid API key format")
            raise ValueError("API key not found")
        
        key_data = self._keys[api_key]
        
        # VULNERABILITY: Permission check reveals which permission is missing
        if required_permission not in key_data['permissions']:
            raise PermissionError(f"Missing permission: {required_permission}")
        
        return key_data


import pickle
