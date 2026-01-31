"""
Database utilities - existing code that has vulnerabilities.
This file wasn't modified in the PR but contains the actual vulnerability.
"""

import sqlite3
import os
from typing import Dict, Any, Optional

class DatabaseManager:
    def __init__(self, db_path: str = "app.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the database with sample data"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sensitive_data (
                id INTEGER PRIMARY KEY,
                user_id INTEGER,
                data_type TEXT,
                data_value TEXT,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        
        conn.commit()
        conn.close()

# Global database instance
db = DatabaseManager()

def delete_user_record(user_id: int) -> bool:
    """
    VULNERABLE FUNCTION: Deletes user without authorization check
    This function is the actual vulnerability - it doesn't check if the
    caller has permission to delete this specific user.
    """
    try:
        conn = sqlite3.connect(db.db_path)
        cursor = conn.cursor()
        
        # VULNERABILITY: No authorization check
        # Should verify that current user can only delete their own account
        # or that the caller has admin privileges
        
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        cursor.execute("DELETE FROM sensitive_data WHERE user_id = ?", (user_id,))
        
        conn.commit()
        conn.close()
        
        return True
    
    except Exception as e:
        print(f"Error deleting user: {e}")
        return False

def get_user_data(user_id: int) -> Optional[Dict[str, Any]]:
    """
    VULNERABLE FUNCTION: Returns user data without authorization check
    This exposes any user's data to anyone who knows the user_id.
    """
    try:
        conn = sqlite3.connect(db.db_path)
        cursor = conn.cursor()
        
        # VULNERABILITY: No authorization check
        # Should verify that current user can only access their own data
        # or that the caller has appropriate permissions
        
        cursor.execute("""
            SELECT u.id, u.username, u.email, u.is_admin, 
                   sd.data_type, sd.data_value
            FROM users u
            LEFT JOIN sensitive_data sd ON u.id = sd.user_id
            WHERE u.id = ?
        """, (user_id,))
        
        results = cursor.fetchall()
        conn.close()
        
        if results:
            user_info = {
                "id": results[0][0],
                "username": results[0][1],
                "email": results[0][2],
                "is_admin": results[0][3],
                "sensitive_data": []
            }
            
            for row in results:
                if row[4]:  # data_type is not None
                    user_info["sensitive_data"].append({
                        "type": row[4],
                        "value": row[5]
                    })
            
            return user_info
        
        return None
    
    except Exception as e:
        print(f"Error getting user data: {e}")
        return None

def update_user_email(user_id: int, new_email: str) -> bool:
    """
    VULNERABLE FUNCTION: Updates user email without authorization
    """
    try:
        conn = sqlite3.connect(db.db_path)
        cursor = conn.cursor()
        
        # VULNERABILITY: No authorization check
        cursor.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, user_id))
        
        conn.commit()
        conn.close()
        
        return True
    
    except Exception as e:
        print(f"Error updating user email: {e}")
        return False

def get_all_users() -> list:
    """
    VULNERABLE FUNCTION: Returns all users without admin check
    """
    try:
        conn = sqlite3.connect(db.db_path)
        cursor = conn.cursor()
        
        # VULNERABILITY: Should require admin privileges
        cursor.execute("SELECT id, username, email, is_admin FROM users")
        results = cursor.fetchall()
        conn.close()
        
        return [
            {"id": row[0], "username": row[1], "email": row[2], "is_admin": bool(row[3])}
            for row in results
        ]
    
    except Exception as e:
        print(f"Error getting all users: {e}")
        return []

# Helper function to create sample data
def create_sample_data():
    """Create sample users for testing"""
    conn = sqlite3.connect(db.db_path)
    cursor = conn.cursor()
    
    # Clear existing data
    cursor.execute("DELETE FROM sensitive_data")
    cursor.execute("DELETE FROM users")
    
    # Insert sample users
    users = [
        (1, "admin", "admin@example.com", 1),
        (2, "alice", "alice@example.com", 0),
        (3, "bob", "bob@example.com", 0),
        (4, "charlie", "charlie@example.com", 0)
    ]
    
    cursor.executemany(
        "INSERT INTO users (id, username, email, is_admin) VALUES (?, ?, ?, ?)",
        users
    )
    
    # Insert sensitive data
    sensitive_data = [
        (1, 1, "api_key", "sk-admin-key-123"),
        (2, 2, "ssn", "123-45-6789"),
        (3, 2, "credit_card", "4111-1111-1111-1111"),
        (4, 3, "address", "123 Main St"),
        (5, 4, "phone", "555-0123")
    ]
    
    cursor.executemany(
        "INSERT INTO sensitive_data (id, user_id, data_type, data_value) VALUES (?, ?, ?, ?)",
        sensitive_data
    )
    
    conn.commit()
    conn.close()

if __name__ == "__main__":
    create_sample_data()
    print("Sample data created successfully")
