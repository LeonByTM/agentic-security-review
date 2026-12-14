from datetime import datetime, timezone

from flask import Flask, abort, render_template
from flask_login import LoginManager, current_user, login_required
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///helpdesk.db"
db = SQLAlchemy(app)
login_manager = LoginManager(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    is_active = True
    is_authenticated = True

    def get_id(self):
        return str(self.id)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    requester_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(20), default="open")
    opened_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class Reply(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.Integer, db.ForeignKey("ticket.id"), nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    internal = db.Column(db.Boolean, default=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.route("/tickets/<int:ticket_id>")
@login_required
def view_ticket(ticket_id):
    ticket = db.get_or_404(Ticket, ticket_id)
    if not (current_user.is_admin or ticket.requester_id == current_user.id):
        abort(403)
    replies = Reply.query.filter_by(ticket_id=ticket.id)
    if not current_user.is_admin:
        replies = replies.filter_by(internal=False)
    return render_template("ticket.html", ticket=ticket, replies=replies.order_by(Reply.id).all())
