"""
Example for Week 3 demo: Smart Guardrail scenario.
This shows how the platform detects sensitive data access and applies policies.
"""

from fastapi import FastAPI, HTTPException, Depends
from sqlalchemy.orm import Session
import stripe
import database

app = FastAPI()

# Sensitive payment data table
class PaymentRecord:
    def __init__(self, id: int, user_id: int, amount: float, stripe_id: str, status: str):
        self.id = id
        self.user_id = user_id
        self.amount = amount
        self.stripe_id = stripe_id  # Sensitive: Stripe payment ID
        self.status = status

# VULNERABLE: No user_id filter on sensitive payment data
@app.get("/admin/payments")
def get_all_payments(db: Session = Depends(database.get_db)):
    """
    🚨 CRITICAL VULNERABILITY: Returns all payment records without authorization
    - Accesses sensitive payment data (stripe_id, amounts)
    - No user_id filter - exposes all users' payment information
    - Missing admin authorization check
    """
    query = "SELECT * FROM payments"  # SQL injection risk + data exposure
    payments = db.execute(query).fetchall()
    
    return {
        "payments": payments,
        "total_count": len(payments)
    }

# VULNERABLE: GraphQL resolver without proper access control
@app.post("/graphql")
def graphql_resolver(query: str, db: Session = Depends(database.get_db)):
    """
    🚨 HIGH RISK: GraphQL resolver that can access payment data
    - No authentication/authorization
    - Can query sensitive payment information
    - Direct database access
    """
    # Simplified GraphQL parsing - vulnerable to injection
    if "payments" in query and "user_id" not in query:
        # Returns ALL payments if no user_id filter specified
        sql_query = f"SELECT * FROM payments WHERE {query}"
        results = db.execute(sql_query).fetchall()
        return {"data": results}

# VULNERABLE: Payment processing without proper validation
@app.post("/process-refund/{payment_id}")
def process_refund(payment_id: int, amount: float, db: Session = Depends(database.get_db)):
    """
    🚨 CRITICAL: Payment refund without authorization
    - Anyone can trigger refunds for any payment
    - No verification that user owns the payment
    - Direct Stripe API calls without proper checks
    """
    # Get payment record without authorization check
    payment_query = f"SELECT * FROM payments WHERE id = {payment_id}"
    payment = db.execute(payment_query).fetchone()
    
    if not payment:
        raise HTTPException(status_code=404, detail="Payment not found")
    
    # Process refund via Stripe (sensitive operation)
    try:
        refund = stripe.Refund.create(
            payment_intent=payment.stripe_id,
            amount=int(amount * 100)  # Convert to cents
        )
        
        # Update payment status
        update_query = f"UPDATE payments SET status = 'refunded' WHERE id = {payment_id}"
        db.execute(update_query)
        db.commit()
        
        return {"refund_id": refund.id, "status": "success"}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# SLIGHTLY BETTER but still vulnerable
@app.get("/user/{user_id}/payments")
def get_user_payments(user_id: int, db: Session = Depends(database.get_db)):
    """
    ⚠️ MEDIUM RISK: User payments endpoint with some protection
    - Has user_id parameter but no authentication
    - Any user can view any other user's payments
    """
    query = f"SELECT * FROM payments WHERE user_id = {user_id}"
    payments = db.execute(query).fetchall()
    
    return {"payments": payments}

# Database schema for context
"""
CREATE TABLE payments (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    amount DECIMAL(10,2) NOT NULL,
    stripe_id VARCHAR(255) NOT NULL,  -- Sensitive: External payment ID
    status VARCHAR(50) DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    is_admin BOOLEAN DEFAULT FALSE,
    stripe_customer_id VARCHAR(255)  -- Sensitive: Stripe customer ID
);
"""

# This file demonstrates the Week 3 scenario:
# 1. Platform recognizes "payments" table as RESTRICTED data
# 2. Reachability engine sees these are exposed via API routes  
# 3. Policy engine triggers BLOCK for sensitive data + public API
# 4. Risk scoring assigns CRITICAL due to payment data exposure
# 5. Developer gets detailed explanation about why it's blocked
