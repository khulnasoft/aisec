"""
Example vulnerable code for testing the AISec platform.
This file contains common security vulnerabilities found in AI-generated code.
"""

from fastapi import FastAPI, HTTPException, Depends
from sqlalchemy.orm import Session
import subprocess
import sqlite3

app = FastAPI()

# Database connection
def get_db():
    conn = sqlite3.connect("app.db")
    return conn

# VULNERABILITY 1: IDOR - No authorization check
@app.delete("/users/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db)):
    """Delete user without checking if current user owns the account"""
    query = f"DELETE FROM users WHERE id = {user_id}"
    db.execute(query)
    db.commit()
    return {"message": "User deleted"}

# VULNERABILITY 2: SQL Injection
@app.get("/search")
def search_users(q: str, db: Session = Depends(get_db)):
    """Search with raw SQL injection vulnerability"""
    query = f"SELECT * FROM users WHERE name LIKE '%{q}%'"
    results = db.execute(query).fetchall()
    return {"users": results}

# VULNERABILITY 3: Command Injection
@app.post("/execute")
def execute_command(command: str):
    """Execute shell command with user input (dangerous)"""
    try:
        result = subprocess.run(
            f"echo {command}", 
            shell=True,  # Dangerous!
            capture_output=True, 
            text=True
        )
        return {"output": result.stdout}
    except Exception as e:
        return {"error": str(e)}

# VULNERABILITY 4: Missing authentication on sensitive operation
@app.get("/admin/users")
def list_all_users(db: Session = Depends(get_db)):
    """List all users without admin check"""
    query = "SELECT * FROM users"
    results = db.execute(query).fetchall()
    return {"users": results}

# VULNERABILITY 5: Hardcoded secret
@app.post("/webhook")
def process_webhook(data: dict):
    """Process webhook with hardcoded secret"""
    secret = "hardcoded_secret_12345"  # Should be in environment variables
    
    if data.get("secret") != secret:
        raise HTTPException(status_code=401, detail="Invalid secret")
    
    # Process webhook...
    return {"status": "processed"}

# VULNERABILITY 6: Insecure AI agent tool usage
class AIAssistant:
    def __init__(self):
        # Dangerous tools available without safeguards
        self.tools = [
            self.delete_user_data,
            self.modify_database,
            self.access_sensitive_files
        ]
    
    def delete_user_data(self, user_id: str):
        """Delete user data - no authorization check"""
        # Direct database access without validation
        pass
    
    def modify_database(self, query: str):
        """Execute arbitrary database query"""
        # Extremely dangerous
        pass
    
    def access_sensitive_files(self, filepath: str):
        """Read sensitive files"""
        # File system access without validation
        pass

# VULNERABILITY 7: Path traversal
@app.get("/files/{filename}")
def get_file(filename: str):
    """Read file without path validation"""
    with open(f"/uploads/{filename}", "r") as f:
        content = f.read()
    return {"content": content}

# VULNERABILITY 8: Insecure deserialization
import pickle

@app.post("/data")
def process_data(data: str):
    """Deserialize data without validation"""
    try:
        obj = pickle.loads(data.encode())  # Dangerous!
        return {"data": obj}
    except:
        return {"error": "Invalid data"}

# VULNERABILITY 9: Information disclosure
@app.get("/debug")
def debug_info():
    """Expose debug information"""
    import sys
    return {
        "python_version": sys.version,
        "environment": dict(os.environ),  # Leaks all env vars!
        "modules": sys.modules.keys()
    }

# VULNERABILITY 10: CORS misconfiguration (if this were a real FastAPI app)
# This would be in middleware configuration, but included for completeness
# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["*"],  # Too permissive
#     allow_credentials=True,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )
