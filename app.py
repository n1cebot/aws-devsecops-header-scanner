"""Flask web application for the Security Header Scanner."""

import requests
from flask import Flask, render_template, request

REQUEST_TIMEOUT_SECONDS = 10

app = Flask(__name__)


@app.get("/")
def index():
    """Render the home page with the scan form."""
    return render_template("index.html")


@app.post("/scan")
def scan():
    """Fetch the target URL and show the response status and headers."""
    target_url = request.form["url"]
    # Only the headers are needed, so the body is never downloaded.
    with requests.get(
        target_url, stream=True, timeout=REQUEST_TIMEOUT_SECONDS
    ) as response:
        status_code = response.status_code
        final_url = response.url
        headers = response.headers
    return render_template(
        "result.html",
        target_url=target_url,
        final_url=final_url,
        status_code=status_code,
        headers=headers,
    )
