"""
Week 4 Demo File: Vulnerable code for testing AI-powered fixes.
This file contains various security issues that the fix engine can resolve.
"""

import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# VULNERABILITY 1: SQL Injection
@app.route("/search")
def search_users():
    """🚨 SQL Injection vulnerability - user input directly in query."""
    query = request.args.get("q", "")
    # VULNERABLE: Direct string concatenation
    sql = f"SELECT * FROM users WHERE name LIKE '%{query}%'"
    
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    results = cursor.execute(sql).fetchall()
    conn.close()
    
    return {"users": results}

# VULNERABILITY 2: Command Injection
@app.route("/ping")
def ping_host():
    """🚨 Command Injection vulnerability - unsanitized user input."""
    hostname = request.args.get("host", "")
    # VULNERABLE: Direct command execution
    command = f"ping -c 4 {hostname}"
    
    # VULNERABLE: Using os.system with user input
    result = os.system(command)
    
    return {"result": result}

# VULNERABILITY 3: IDOR (Insecure Direct Object Reference)
@app.route("/user/<int:user_id>")
def get_user(user_id):
    """🚨 IDOR vulnerability - no authorization check."""
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    
    # VULNERABLE: No authorization check - any user can access any user's data
    sql = f"SELECT * FROM users WHERE id = {user_id}"
    user = cursor.execute(sql).fetchone()
    conn.close()
    
    if user:
        return {"user": user}
    else:
        return {"error": "User not found"}, 404

# VULNERABILITY 4: Path Traversal
@app.route("/file")
def read_file():
    """🚨 Path Traversal vulnerability - unsanitized file path."""
    filename = request.args.get("file", "")
    # VULNERABLE: Direct file access without validation
    file_path = f"/var/www/files/{filename}"
    
    try:
        with open(file_path, "r") as f:
            content = f.read()
        return {"content": content}
    except FileNotFoundError:
        return {"error": "File not found"}, 404

# VULNERABILITY 5: Hardcoded Secret
@app.route("/admin")
def admin_panel():
    """🚨 Hardcoded secret vulnerability."""
    # VULNERABLE: Hardcoded admin password
    admin_password = "admin123"
    
    provided_password = request.args.get("password", "")
    
    if provided_password == admin_password:
        return {"message": "Welcome to admin panel!"}
    else:
        return {"error": "Invalid password"}, 401

# VULNERABILITY 6: XSS (Cross-Site Scripting)
@app.route("/comment")
def add_comment():
    """🚨 XSS vulnerability - unsanitized user input."""
    comment = request.args.get("comment", "")
    # VULNERABLE: Direct output of user input without sanitization
    return f"<html><body>Comment added: {comment}</body></html>"

# VULNERABILITY 7: Insecure Deserialization
import pickle

@app.route("/data")
def load_data():
    """🚨 Insecure deserialization vulnerability."""
    data_string = request.args.get("data", "")
    # VULNERABLE: Unpickle user-provided data
    data = pickle.loads(data_string)
    
    return {"data": data}

# VULNERABILITY 8: Weak Cryptography
import hashlib

@app.route("/hash")
def weak_hash():
    """🚨 Weak cryptography vulnerability."""
    password = request.args.get("password", "")
    # VULNERABLE: Using MD5 for password hashing
    hashed = hashlib.md5(password.encode()).hexdigest()
    
    return {"hash": hashed}

# VULNERABILITY 9: Information Disclosure
@app.route("/debug")
def debug_info():
    """🚨 Information disclosure vulnerability."""
    # VULNERABLE: Exposing sensitive information in debug mode
    debug_info = {
        "database_url": "sqlite:///database.db",
        "secret_key": "super-secret-key",
        "debug_mode": True,
        "version": "1.0.0-beta"
    }
    
    return debug_info

# VULNERABILITY 10: Insecure Random Number Generation
import random

@app.route("/token")
def generate_token():
    """🚨 Insecure random number generation."""
    # VULNERABLE: Using random for security-sensitive token generation
    token = "".join([str(random.randint(0, 9)) for _ in range(10)])
    
    return {"token": token}

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)

"""
This file demonstrates the Week 4 "10-Second Fix" scenario:

1. Developer types vulnerable code in VS Code
2. AISec detects issues with red squiggles
3. Developer clicks "Quick Fix" → "Secure with Parameterized Query"
4. Fix engine generates minimal, validated patch
5. Code is instantly updated, squiggle turns green
6. Feedback loop learns from developer acceptance

Expected fixes:
- SQL Injection → Parameterized queries
- Command Injection → subprocess.run with shell=False
- IDOR → Authorization checks
- Path Traversal → Path validation and sanitization
- Hardcoded Secret → Environment variables
- XSS → HTML escaping
- Insecure Deserialization → JSON instead of pickle
- Weak Crypto → bcrypt/argon2
- Info Disclosure → Remove debug info
- Weak Random → secrets module
"""
