from flask import Flask, render_template, request, redirect, url_for, make_response, flash
import requests

app = Flask(__name__)
# VULNERABILITY: Hardcoded secret key
app.secret_key = "flask_frontend_secret_key"

BACKEND_URL = "http://backend:8000/api"

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/about")
def about():
    # VULNERABILITY: No sanitization. Passing user input straight to template.
    name = request.args.get('name', 'Guest')
    return render_template("about.html", name=name)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        
        # VULNERABILITY: Passing credentials via URL parameters (GET) to the backend API instead of POST body
        try:
            response = requests.get(f"{BACKEND_URL}/login?email={email}&password={password}")
            if response.status_code == 200:
                data = response.json()
                token = data.get("token")
                
                # VULNERABILITY: Storing token in a cookie that lacks Secure flag (and might lack HttpOnly depending on configuration, though requested partially correct: HttpOnly, but we'll leave Secure off since it's HTTP only anyway)
                resp = make_response(redirect(url_for("dashboard")))
                # VULNERABILITY: Misconfigured cookie settings
                resp.set_cookie("jwt_token", token, httponly=True, secure=False)
                return resp
            else:
                flash(f"Login failed: {response.text}")
        except Exception as e:
            flash(f"Error connecting to backend: {str(e)}")
            
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = {
            "email": request.form.get("email"),
            "password": request.form.get("password"),
            "full_name": request.form.get("full_name"),
            "address": request.form.get("address"),
            "phone": request.form.get("phone"),
            "sin": request.form.get("sin"),
            "cc_number": request.form.get("cc_number"),
            "cc_cvv": request.form.get("cc_cvv")
        }
        
        # Log PII internally
        print(f"Submitting registration to backend: {data}")
        
        try:
            response = requests.post(f"{BACKEND_URL}/register", json=data)
            if response.status_code == 200:
                flash("Registration successful. Please login.")
                return redirect(url_for("login"))
            else:
                # VULNERABILITY: Exposing raw backend exception text to end user (XSS risk if using |safe in template)
                flash(f"Registration failed: {response.text}")
        except Exception as e:
            flash(f"Error: {str(e)}")

    return render_template("register.html")

@app.route("/dashboard")
def dashboard():
    token = request.cookies.get("jwt_token")
    if not token:
        # VULNERABILITY: Fallback to token in URL
        token = request.args.get("token")
        if not token:
            return redirect(url_for("login"))
            
    try:
        # VULNERABILITY: Appending token directly in URL param
        response = requests.get(f"{BACKEND_URL}/profile?token={token}")
        if response.status_code == 200:
            user = response.json()
            return render_template("dashboard.html", user=user)
        else:
            return redirect(url_for("login"))
    except Exception as e:
        return f"Error connecting to backend: {e}"

@app.route("/profile", methods=["GET", "POST"])
def profile():
    token = request.cookies.get("jwt_token")
    if not token:
        return redirect(url_for("login"))
        
    if request.method == "POST":
        action = request.form.get("action")
        
        if action == "update_profile":
            data = {
                "full_name": request.form.get("full_name"),
                "address": request.form.get("address"),
                "phone": request.form.get("phone")
            }
            # Add token to headers
            headers = {"Authorization": f"Bearer {token}"}
            requests.post(f"{BACKEND_URL}/update-profile", json=data, headers=headers)
            flash("Profile updated")
            
        elif action == "change_password":
            data = {"new_password": request.form.get("new_password")}
            headers = {"Authorization": f"Bearer {token}"}
            requests.post(f"{BACKEND_URL}/change-password", json=data, headers=headers)
            flash("Password changed")
            
        elif action == "delete_account":
            headers = {"Authorization": f"Bearer {token}"}
            requests.post(f"{BACKEND_URL}/delete-account", headers=headers)
            resp = make_response(redirect(url_for("index")))
            resp.set_cookie("jwt_token", "", expires=0)
            return resp
            
        return redirect(url_for("profile"))

    # GET request handler
    try:
        headers = {"Authorization": f"Bearer {token}"}
        response = requests.get(f"{BACKEND_URL}/profile", headers=headers)
        if response.status_code == 200:
            user = response.json()
            return render_template("profile.html", user=user)
        return redirect(url_for("login"))
    except Exception as e:
        return f"Error: {e}"

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("index")))
    resp.set_cookie("jwt_token", "", expires=0)
    return resp

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
