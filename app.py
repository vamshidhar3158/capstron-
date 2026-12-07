from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_login import login_user, logout_user, login_required, current_user

from config import Config
from models import db, User, ScanHistory, bcrypt, login_manager

from scanner.web_scanner import scan_website
from scanner.ssl_scanner import ssl_scan
from scanner.cookie_scanner import cookie_scan
from scanner.robots_scanner import robots_scan
from scanner.http_methods_scanner import http_methods_scan
from scanner.security_score import security_score
from scanner.dns_scanner import dns_scan
from scanner.sql_injection_scanner import sql_injection_scan


app = Flask(__name__)

app.config.from_object(Config)

db.init_app(app)
bcrypt.init_app(app)
login_manager.init_app(app)

with app.app_context():
    db.create_all()


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():
    return render_template("index.html")


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        user = User.query.filter_by(email=email).first()

        if user is None:
            flash("Email not found!", "danger")
            return redirect(url_for("login"))

        if bcrypt.check_password_hash(user.password, password):

            login_user(user)

            session["dark_mode"] = user.dark_mode

            flash("Login Successful!", "success")

            return redirect(url_for("dashboard"))

        flash("Incorrect Password!", "danger")

        return redirect(url_for("login"))

    return render_template("login.html")


# =========================================================
# REGISTER
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        fullname = request.form["fullname"]
        email = request.form["email"]
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:

            flash("Passwords do not match.", "danger")

            return redirect(url_for("register"))

        user = User.query.filter_by(email=email).first()

        if user:

            flash("Email already exists.", "warning")

            return redirect(url_for("register"))

        hashed_password = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        new_user = User(
            fullname=fullname,
            email=email,
            password=hashed_password
        )

        db.session.add(new_user)
        db.session.commit()

        flash("Registration Successful!", "success")

        return redirect(url_for("login"))

    return render_template("register.html")


# =========================================================
# FORGOT PASSWORD
# =========================================================

@app.route("/forgot-password")
def forgot_password():

    return render_template("forgot_password.html")


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template("dashboard.html")


# =========================================================
# SCANNER
# =========================================================

@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():

    # Show the scan form when the page is opened normally.
    if request.method == "GET":
        return render_template("scan.html")

    # Get URL submitted by the user.
    url = request.form.get("url", "").strip()

    if not url:
        flash("Please enter a website URL.", "warning")
        return redirect(url_for("scan"))

    # -------------------------------------------------
    # BASIC WEB SCANNER
    # -------------------------------------------------

    result = scan_website(url)

    # -------------------------------------------------
    # SSL SCANNER
    # -------------------------------------------------

    ssl_result = ssl_scan(url)

    # -------------------------------------------------
    # COOKIE SECURITY SCANNER
    # -------------------------------------------------

    cookie_result = cookie_scan(url)

    # -------------------------------------------------
    # ROBOTS.TXT SCANNER
    # -------------------------------------------------

    robots_result = robots_scan(url)

    # -------------------------------------------------
    # HTTP METHODS SCANNER
    # -------------------------------------------------

    http_methods_result = http_methods_scan(url)

    # -------------------------------------------------
    # DNS INFORMATION SCANNER
    # -------------------------------------------------

    dns_result = dns_scan(url)

    # -------------------------------------------------
    # SQL INJECTION SCANNER
    # -------------------------------------------------

    sql_result = sql_injection_scan(url)

    # -------------------------------------------------
    # SECURITY SCORE
    # -------------------------------------------------

    score_result = security_score(
        result,
        ssl_result,
        cookie_result,
        robots_result,
        http_methods_result
    )

    # -------------------------------------------------
    # SAVE SCAN HISTORY
    # -------------------------------------------------

    new_scan = ScanHistory(
        user_id=current_user.id,
        website=url,
        status=result["status"],
        ssl_status=ssl_result["ssl"],
        security_score=score_result["score"],
        risk_level=score_result["risk"]
    )

    db.session.add(new_scan)
    db.session.commit()

    # -------------------------------------------------
    # DISPLAY RESULTS
    # -------------------------------------------------

    return render_template(
        "results.html",
        url=url,
        result=result,
        ssl_result=ssl_result,
        cookie_result=cookie_result,
        robots_result=robots_result,
        http_methods_result=http_methods_result,
        dns_result=dns_result,
        sql_result=sql_result,
        score_result=score_result
    )


# =========================================================
# HISTORY
# =========================================================

@app.route("/history")
@login_required
def history():

    scans = ScanHistory.query.filter_by(
        user_id=current_user.id
    ).order_by(
        ScanHistory.scan_date.desc()
    ).all()

    return render_template(
        "history.html",
        scans=scans
    )


# =========================================================
# REPORTS
# =========================================================

@app.route("/reports")
@login_required
def reports():

    reports = ScanHistory.query.filter_by(
        user_id=current_user.id
    ).order_by(
        ScanHistory.scan_date.desc()
    ).all()

    return render_template(
        "reports.html",
        reports=reports
    )


# =========================================================
# VIEW REPORT
# =========================================================

@app.route("/reports/view/<int:report_id>")
@login_required
def view_report(report_id):

    report = ScanHistory.query.get_or_404(report_id)

    # Make sure the user can only view their own report
    if report.user_id != current_user.id:

        flash("You are not authorized to view this report.", "danger")

        return redirect(url_for("reports"))

    return render_template(
        "view_report.html",
        report=report
    )


# =========================================================
# DELETE REPORT
# =========================================================

@app.route("/reports/delete/<int:report_id>")
@login_required
def delete_report(report_id):

    report = ScanHistory.query.get_or_404(report_id)

    # Make sure the user can only delete their own report
    if report.user_id != current_user.id:

        flash("You are not authorized to delete this report.", "danger")

        return redirect(url_for("reports"))

    db.session.delete(report)
    db.session.commit()

    flash("Report deleted successfully!", "success")

    return redirect(url_for("reports"))


# =========================================================
# PROFILE
# =========================================================

@app.route("/profile")
@login_required
def profile():

    total_scans = ScanHistory.query.filter_by(
        user_id=current_user.id
    ).count()

    return render_template(
        "profile.html",
        user=current_user,
        total_scans=total_scans
    )


# =========================================================
# SETTINGS
# =========================================================

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():

    if request.method == "POST":

        current_user.dark_mode = (
            "dark_mode" in request.form
        )

        current_user.scan_timeout = int(
            request.form["scan_timeout"]
        )

        current_user.auto_save_reports = (
            "auto_save_reports" in request.form
        )

        current_user.notifications = (
            "notifications" in request.form
        )

        current_user.default_scan = request.form[
            "default_scan"
        ]

        current_user.report_format = request.form[
            "report_format"
        ]

        db.session.commit()

        session["dark_mode"] = current_user.dark_mode

        flash(
            "Settings updated successfully!",
            "success"
        )

        return redirect(url_for("settings"))

    return render_template("settings.html")


# =========================================================
# TOGGLE THEME
# =========================================================

@app.route("/toggle-theme")
@login_required
def toggle_theme():

    current_user.dark_mode = not current_user.dark_mode

    db.session.commit()

    session["dark_mode"] = current_user.dark_mode

    return redirect(
        request.referrer or url_for("dashboard")
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
@login_required
def logout():

    logout_user()

    session.pop("dark_mode", None)

    flash(
        "Logged out successfully!",
        "success"
    )

    return redirect(url_for("login"))


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )