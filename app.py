"""Flask web application for the security header scanner."""

from flask import Flask

app = Flask(__name__)


@app.route("/")
def index():
    """Return a placeholder message for the home page."""
    return "Security header scanner: work in progress."
