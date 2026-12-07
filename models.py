from datetime import datetime

from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin

db = SQLAlchemy()
bcrypt = Bcrypt()
login_manager = LoginManager()

login_manager.login_view = "login"


class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)

    fullname = db.Column(db.String(100), nullable=False)

    email = db.Column(db.String(100), unique=True, nullable=False)

    password = db.Column(db.String(255), nullable=False)

    # ---------------- Settings ---------------- #

    dark_mode = db.Column(db.Boolean, default=True)

    scan_timeout = db.Column(db.Integer, default=10)

    auto_save_reports = db.Column(db.Boolean, default=True)

    notifications = db.Column(db.Boolean, default=True)

    default_scan = db.Column(db.String(20), default="Standard")

    report_format = db.Column(db.String(20), default="PDF")

    def __repr__(self):
        return f"<User {self.email}>"


class ScanHistory(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    website = db.Column(
        db.String(300),
        nullable=False
    )

    status = db.Column(db.String(50))

    ssl_status = db.Column(db.String(50))

    scan_date = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )

    security_score = db.Column(
        db.Integer,
        default=0
    )

    risk_level = db.Column(
        db.String(30),
        default="Unknown"
    )


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))