# aws-devsecops-header-scanner

A small Flask application that checks the HTTP security headers of a website. I'm building it to learn DevSecOps on AWS.

The application itself is intentionally simple. The focus of the project is everything around it: containers, a CI/CD pipeline with security scanning, infrastructure as code, and deployment to AWS. The plan is to finish with a controlled SSRF attack on my own application, fixes in both the code and the infrastructure, and a detection layer.

## Status

Work in progress. The Flask application works locally, also in a Docker container, and nothing is deployed yet.

You enter a URL, and the app sends a GET request to it, reads only the response headers (the body is never downloaded), and shows a score. Every scan that gets a response from the site is saved to a SQLite database, even if the status code is 404 or 503. The history page lists the 50 most recent scans. If the URL is invalid or the request fails, for example because of a timeout or a certificate error, the app shows an error page and saves nothing.

## What it checks

The app checks the final response after redirects. For most headers it only checks that they are present, not their values.

- `Strict-Transport-Security` is set.
- `Content-Security-Policy` is set. `Content-Security-Policy-Report-Only` on its own doesn't count.
- The page is protected from clickjacking by `X-Frame-Options` or by `frame-ancestors` in the CSP.
- `X-Content-Type-Options` is `nosniff`.
- `Referrer-Policy` is set.
- `Permissions-Policy` is set.
- The `Server` header doesn't show a version number like `nginx/1.18.0`.
- There are no technology headers like `X-Powered-By` or `X-AspNet-Version`.

The app also sends its own security headers with every response. In Docker, scanning `http://127.0.0.1:8080/` gives 7/8. It fails only on HSTS, because the app runs over plain HTTP.

## Running locally

You need Python 3.14.

```bash
git clone https://github.com/n1cebot/aws-devsecops-header-scanner.git
cd aws-devsecops-header-scanner
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
flask run
```

Then open http://127.0.0.1:5000.

`.env` sets `DATABASE_PATH`, the path to the SQLite file. It has no default, so the app doesn't start without it. `requirements-dev.txt` also installs pytest and python-dotenv. python-dotenv is what lets `flask run` read `.env`. Without it, you can set the variable yourself, for example `DATABASE_PATH=scanner.db flask run`.

To run the tests:

```bash
python -m pytest
```

## Running in Docker

```bash
docker build -t header-scanner:dev .
docker run -d --name header-scanner -p 127.0.0.1:8080:8080 -e DATABASE_PATH=/data/scanner.db header-scanner:dev
```

Then open http://127.0.0.1:8080.

The container runs the app with gunicorn instead of Flask's development server. The app runs as a non-root user, which can't write to `/app`, so the database is stored in `/data`.

The port is published only on `127.0.0.1`, because the app doesn't block requests to internal addresses, so other devices on the network shouldn't be able to use it. The database is inside the container, so removing the container also deletes the scan history.

## Roadmap

- [x] Flask application: scan a URL, score its security headers, and store the scan history
- [ ] Docker and Docker Compose (application and PostgreSQL)
- [ ] GitHub Actions: tests, linting, secret scanning, SAST, SCA, and container image scanning
- [ ] AWS account security baseline
- [ ] Terraform: VPC with public and private subnets
- [ ] Deployment to AWS: EC2 in private subnets behind an Application Load Balancer
- [ ] Continuous deployment with OIDC instead of long-lived AWS keys
- [ ] High availability, RDS PostgreSQL, logging, and alarms
- [ ] SSRF: a controlled attack on my own application and defenses in the code and the infrastructure
- [ ] Detection and response: CloudTrail-based alerts tested with attack simulations
