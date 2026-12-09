# aws-devsecops-header-scanner

A small Flask application that checks the HTTP security headers of a website. I'm building it to learn DevSecOps on AWS.

The application itself is intentionally simple. The focus of the project is everything around it: containers, a CI/CD pipeline with security scanning, infrastructure as code, and deployment to AWS. The plan is to finish with a controlled SSRF attack on my own application, fixes in both the code and the infrastructure, and a detection layer.

## Status

Work in progress. The repository currently contains only the initial project setup, and nothing is deployed yet.

## Roadmap

- [ ] Flask application: scan a URL, score its security headers, and store the scan history
- [ ] Docker and Docker Compose (application and PostgreSQL)
- [ ] GitHub Actions: tests, linting, secret scanning, SAST, SCA, and container image scanning
- [ ] AWS account security baseline
- [ ] Terraform: VPC with public and private subnets
- [ ] Deployment to AWS: EC2 in private subnets behind an Application Load Balancer
- [ ] Continuous deployment with OIDC instead of long-lived AWS keys
- [ ] High availability, RDS PostgreSQL, logging, and alarms
- [ ] SSRF: a controlled attack on my own application and defenses in the code and the infrastructure
- [ ] Detection and response: CloudTrail-based alerts tested with attack simulations
