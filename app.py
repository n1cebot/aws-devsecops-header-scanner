"""Flask web application for the Security Header Scanner."""

from flask import Flask, render_template, request

app = Flask(__name__)


@app.get("/")
def index():
    """Render the home page with the scan form."""
    return render_template("index.html")


@app.post("/scan")
def scan():
    """Display the URL submitted through the scan form."""
    target_url = request.form["url"]
    return render_template("result.html", target_url=target_url)
