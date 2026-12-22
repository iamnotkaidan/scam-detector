"""Scam Detector: the Flask web application.

Start it with:  python app.py
"""

import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from database import Database
from detector import ScamDetector, highlight
from examples import EXAMPLES
from privacy import hide_personal_data

MIN_LENGTH = 10
MAX_LENGTH = 5000
BISHKEK_TIME = timezone(timedelta(hours=6))
DATA_FOLDER = Path(__file__).resolve().parent / "instance"

LEVEL_NAMES = {
    "scam": "Likely a scam",
    "suspicious": "Suspicious",
    "low": "No known tricks found",
}
ADVICE = {
    "scam": [
        "Do not reply, do not open links, do not send money.",
        "If it mentions your bank, call the number printed on your card.",
        "Already sent a code or money? Call your bank right away, then the police: 102.",
        "Block the sender and warn your family.",
    ],
    "suspicious": [
        "Do not send money or codes until you have checked.",
        "Contact the person or company yourself, using a number or site you already know.",
        "Ask someone you trust to read the message.",
    ],
    "low": [
        "This does not prove that the message is safe. New tricks appear all the time.",
        "If it asks for money, codes or a quick decision, check with the sender yourself.",
        "Never share SMS codes, PINs or card details, whoever asks.",
    ],
}


def load_secret_key(folder):
    """Take the key from the environment, or create one that never goes to GitHub."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    key_file = folder / "secret_key"
    if not key_file.exists():
        folder.mkdir(parents=True, exist_ok=True)
        key_file.write_text(secrets.token_hex(32), encoding="utf-8")
    return key_file.read_text(encoding="utf-8")


def find_input_error(message):
    """Return a text that explains what is wrong with the input, or None."""
    if not message:
        return "The field is empty. Paste the message you want to check."
    if not any(character.isalpha() for character in message):
        return "There are no words here. Paste the text of the message."
    if len(message) < MIN_LENGTH:
        return f"This is too short to check. Paste the whole message, at least {MIN_LENGTH} characters."
    if len(message) > MAX_LENGTH:
        return (f"This is too long: {len(message)} characters. "
                f"Keep the most important part, up to {MAX_LENGTH}.")
    return None


def get_visitor_id():
    """Give every browser a random id, so people see only their own history."""
    if "visitor_id" not in session:
        session["visitor_id"] = secrets.token_hex(16)
        session.permanent = True
    return session["visitor_id"]


def create_app(data_folder=DATA_FOLDER):
    data_folder = Path(data_folder)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=load_secret_key(data_folder),
        MAX_CONTENT_LENGTH=256 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(days=365),
        SESSION_COOKIE_SAMESITE="Lax",
    )
    database = Database(data_folder / "scam_detector.db")
    detector = ScamDetector()

    @app.template_filter("local_time")
    def local_time(value):
        moment = datetime.fromisoformat(value).astimezone(BISHKEK_TIME)
        return f"{moment.day} {moment:%B %Y, %H:%M}"

    @app.context_processor
    def shared_values():
        return {"level_names": LEVEL_NAMES}

    @app.get("/")
    def index():
        example = EXAMPLES.get(request.args.get("example", ""))
        return render_template("index.html", examples=EXAMPLES, max_length=MAX_LENGTH,
                               message=example["text"] if example else "")

    @app.post("/check")
    def check_message():
        message = request.form.get("message", "").strip()
        error = find_input_error(message)
        if error:
            return render_template("index.html", examples=EXAMPLES, max_length=MAX_LENGTH,
                                   message=message, error=error), 400
        result = detector.check(hide_personal_data(message))
        check_id = database.save_check(get_visitor_id(), result)
        return redirect(url_for("show_check", check_id=check_id))

    @app.get("/check/<int:check_id>")
    def show_check(check_id):
        saved = database.get_check(get_visitor_id(), check_id)
        if saved is None:
            abort(404)
        check, findings = saved
        parts = highlight(check["message"], [finding["evidence"] for finding in findings])
        return render_template("result.html", check=check, findings=findings,
                               parts=parts, advice=ADVICE[check["level"]])

    @app.post("/check/<int:check_id>/delete")
    def delete_check(check_id):
        if not database.delete_check(get_visitor_id(), check_id):
            abort(404)
        flash("Check deleted.")
        return redirect(url_for("history"))

    @app.get("/history")
    def history():
        return render_template("history.html", checks=database.list_checks(get_visitor_id()))

    @app.get("/stats")
    def stats():
        levels, flags = database.get_stats()
        return render_template("stats.html", levels=levels, flags=flags,
                               total=sum(levels.values()))

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", title="This page does not exist",
                               text="The check was deleted, or it was made in another browser."), 404

    @app.errorhandler(405)
    def wrong_method(_error):
        return redirect(url_for("index"))

    @app.errorhandler(413)
    def too_large(_error):
        return render_template("error.html", title="The message is too long",
                               text=f"Keep the most important part, up to {MAX_LENGTH} characters."), 413

    @app.errorhandler(500)
    def server_error(_error):
        return render_template("error.html", title="The check could not be completed",
                               text="Something broke on our side. Try again in a minute."), 500

    return app


app = create_app()

if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5000)))
