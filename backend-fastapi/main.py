from fastapi import FastAPI, Request, HTTPException, Depends, Header
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import hashlib
import jwt
from datetime import datetime, timedelta

import settings
import database

# Initialize FastAPI application with debug mode
app = FastAPI(debug=settings.DEBUG)

@app.on_event("startup")
def startup_event():
    database.init_db()

# VULNERABILITY: Overly permissive CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def hash_password(password: str) -> str:
    """
    Hashes a password using MD5.
    VULNERABILITY: MD5 is a weak hashing algorithm susceptible to rainbow tables.
    """
    # VULNERABILITY: No salt used, very fast hashing algorithm
    return hashlib.md5(password.encode()).hexdigest()

def check_ip_reputation(ip_address: str):
    """
    Simulates checking an IP address against AbuseIPDB.
    """
    print(f"[SECURITY] Checking IP {ip_address} against AbuseIPDB using key {settings.ABUSEIPDB_API_KEY}")
    # VULNERABILITY: Doesn't actually call the API, just simulates it locally (Business logic failure)
    return {"ip": ip_address, "reputation": "Clean"}

@app.get("/api/login")
def login(email: str = "", password: str = "", request: Request = None):
    """
    Authenticates a user via GET parameters and returns a JWT token.
    VULNERABILITY: Credentials passed via GET request (URL exposure).
    VULNERABILITY: No rate limiting on login attempts (Brute force).
    """
    # VULNERABILITY: Logging plain text credentials to the terminal
    print(f"[AUTH ATTEMPT] Email: {email} | Password: {password}")
    
    if request and request.client:
        check_ip_reputation(request.client.host)

    hashed_pw = hash_password(password)
    
    # VULNERABILITY: Using inline SQL query string directly vulnerable to SQL Injection
    query = f"SELECT * FROM users WHERE email='{email}' AND password_hash='{hashed_pw}'"
    print(f"[DB QUERY] {query}")
    
    try:
        users = database.execute_query(query)
        if len(users) > 0:
            user_id = users[0]['id']
            # VULNERABILITY: Insecure JWT generation (too long expiry, basic HS256)
            token = jwt.encode(
                {
                    "user_id": user_id, 
                    "email": users[0]['email'], 
                    "is_admin": users[0]['is_admin'],
                    "exp": datetime.utcnow() + timedelta(days=30)
                }, 
                settings.SECRET_KEY, 
                algorithm="HS256"
            )
            
            # VULNERABILITY: Logging access token to stdout
            print(f"[AUTH SUCCESS] Generated Token for {email}: {token}")
            
            return {"message": "Success", "token": token, "user": users[0]}
        else:
            raise HTTPException(status_code=401, detail="Invalid credentials")
    except Exception as e:
        # VULNERABILITY: Detailed error messages / stack traces returned to client
        import traceback
        return JSONResponse(status_code=500, content={"error": "Database error", "details": str(e), "traceback": traceback.format_exc()})

@app.post("/api/register")
async def register(request: Request):
    """
    Registers a new user into the system.
    """
    data = await request.json()
    email = data.get("email", "")
    password = data.get("password", "")
    full_name = data.get("full_name", "")
    address = data.get("address", "")
    phone = data.get("phone", "")
    sin = data.get("sin", "")
    cc_number = data.get("cc_number", "")
    cc_cvv = data.get("cc_cvv", "")
    
    # VULNERABILITY: Logging all submitted registration data (including PII)
    print(f"[REGISTRATION EVENT] Data: {data}")
    
    hashed_pw = hash_password(password)
    
    # VULNERABILITY: Mass assignment without sanitization + SQL Injection
    query = f"""
    INSERT INTO users (email, password_hash, full_name, address, phone, sin, cc_number, cc_cvv)
    VALUES ('{email}', '{hashed_pw}', '{full_name}', '{address}', '{phone}', '{sin}', '{cc_number}', '{cc_cvv}')
    """
    print(f"[DB QUERY] {query}")
    
    try:
        new_id = database.execute_insert(query)
        return {"message": "Registration successful", "user_id": new_id}
    except Exception as e:
        # VULNERABILITY: Detailed error exposure
        return JSONResponse(status_code=500, content={"error": "Failed to register", "details": str(e)})

def get_current_user_id(request: Request):
    """
    Extracts the user ID from the JWT token.
    Accepts token via Authorization header or URL parameter.
    """
    authorization = request.headers.get('Authorization')
    token_param = request.query_params.get('token')
    
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
    elif token_param:
        # VULNERABILITY: Accepting token in URL parameters
        token = token_param
        print(f"[AUTH WARNING] Token received in URL parameter: {token}")
        
    if not token:
        raise HTTPException(status_code=401, detail="Missing authentication token")
        
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
        return payload.get("user_id")
    except Exception as e:
        print(f"[AUTH ERROR] JWT Decoding failed: {e}")
        raise HTTPException(status_code=401, detail="Invalid token")

@app.get("/api/profile")
def get_profile(request: Request):
    """
    Returns the user's profile information.
    """
    user_id = get_current_user_id(request)
    
    # VULNERABILITY: Another raw SQL query susceptible to injection if user_id was manipulated
    query = f"SELECT id, email, full_name, address, phone, sin, cc_number, cc_cvv, is_admin FROM users WHERE id={user_id}"
    print(f"[PROFILE FETCH] {query}")
    
    try:
        users = database.execute_query(query)
        if len(users) > 0:
            return users[0]
        else:
            raise HTTPException(status_code=404, detail="User not found")
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.post("/api/change-password")
async def change_password(request: Request):
    """
    Changes the user's password.
    """
    user_id = get_current_user_id(request)
    data = await request.json()
    new_password = data.get("new_password", "")
    
    # VULNERABILITY: Logging new password in plain text
    print(f"[PASSWORD CHANGE] User ID {user_id} changing password to: {new_password}")
    
    hashed_pw = hash_password(new_password)
    query = f"UPDATE users SET password_hash='{hashed_pw}' WHERE id={user_id}"
    
    try:
        database.execute_insert(query)
        return {"message": "Password updated successfully"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.post("/api/update-profile")
async def update_profile(request: Request):
    """
    Updates user profile data.
    """
    user_id = get_current_user_id(request)
    data = await request.json()
    
    # Retrieve passed fields, missing sanitization
    full_name = data.get("full_name", "")
    address = data.get("address", "")
    phone = data.get("phone", "")
    
    # VULNERABILITY: SQL Injection through update fields
    query = f"UPDATE users SET full_name='{full_name}', address='{address}', phone='{phone}' WHERE id={user_id}"
    
    try:
        database.execute_insert(query)
        return {"message": "Profile updated successfully"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

@app.post("/api/delete-account")
def delete_account(request: Request):
    """
    Deletes the current user's account.
    """
    user_id = get_current_user_id(request)
    query = f"DELETE FROM users WHERE id={user_id}"
    
    try:
        database.execute_insert(query)
        return {"message": "Account deleted successfully"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})
