
import traceback

from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import (
    UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash

from security.database import (
    register_user,
    get_user_by_email,
    get_user_by_id
)

auth = Blueprint("auth", __name__)


class User(UserMixin):
    def __init__(self, user_data):
        self.id = str(user_data["id"])
        self.username = user_data["username"]
        self.email = user_data["email"]
        self.password_hash = user_data["password_hash"]


def load_user(user_id):
    user_data = get_user_by_id(user_id)

    if user_data:
        return User(user_data)

    return None


@auth.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("Please fill in all required fields.", "error")
            return render_template("register.html")

        if len(username) > 50:
            flash("Username must be 50 characters or fewer.", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        try:
            if get_user_by_email(email):
                flash("This email is already registered.", "error")
                return render_template("register.html")

            password_hash = generate_password_hash(password)

            user_id = register_user(
                username,
                email,
                password_hash
            )

            user_data = get_user_by_id(user_id)

            if not user_data:
                raise Exception("User was not found after registration.")

            login_user(User(user_data))

            flash("Account created successfully!", "success")
            return redirect(url_for("dashboard"))

        except Exception:
            print("\n--- NETSHIELD REGISTRATION ERROR ---")
            traceback.print_exc()
            print("--- END REGISTRATION ERROR ---\n")

            flash(
                "Registration failed. Check the Flask terminal for the actual error.",
                "error"
            )

    return render_template("register.html")


@auth.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user_data = get_user_by_email(email)

        if user_data and check_password_hash(
            user_data["password_hash"], password
        ):
            login_user(User(user_data))
            flash("Welcome back to NetShield!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


@auth.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()
    flash("You have been logged out.", "success")

    return redirect(url_for("auth.login"))
