"""
Database service for user data storage.
Uses SQLite for lightweight persistence.
"""
import sqlite3
import os


DB_PATH = os.environ.get("DB_PATH", "/app/data/users.db")


def init_db():
    """Initialize the database with required tables."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT,
            profile_data TEXT
        )
    """)
    conn.commit()
    conn.close()


def get_user_by_username(username):
    """
    Retrieve user by username.
    VULNERABLE TO SQL INJECTION - Uses string concatenation
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # VULNERABILITY: SQL Injection via string concatenation
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    result = cursor.fetchone()
    conn.close()
    return result


def search_users_by_email(email_pattern):
    """
    Search users by email pattern.
    VULNERABLE TO SQL INJECTION - Uses string formatting
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # VULNERABILITY: SQL Injection via format string
    query = "SELECT * FROM users WHERE email LIKE '%{}%'".format(email_pattern)
    cursor.execute(query)
    results = cursor.fetchall()
    conn.close()
    return results


def update_user_profile(user_id, profile_data):
    """
    Update user profile.
    VULNERABLE TO SQL INJECTION - Uses f-string
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # VULNERABILITY: SQL Injection via f-string
    query = f"UPDATE users SET profile_data = '{profile_data}' WHERE id = {user_id}"
    cursor.execute(query)
    conn.commit()
    conn.close()


def delete_user_by_email(email):
    """
    Delete user by email.
    VULNERABLE TO SQL INJECTION
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # VULNERABILITY: SQL Injection - unsanitized user input in query
    cursor.execute("DELETE FROM users WHERE email = '" + email + "'")
    conn.commit()
    conn.close()


def create_user(username, email, profile_data):
    """
    Create a new user.
    VULNERABLE TO SQL INJECTION
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # VULNERABILITY: SQL Injection via string concatenation with multiple params
    query = "INSERT INTO users (username, email, profile_data) VALUES ('" + username + "', '" + email + "', '" + profile_data + "')"
    cursor.execute(query)
    conn.commit()
    conn.close()
