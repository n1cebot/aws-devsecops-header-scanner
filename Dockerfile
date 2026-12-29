FROM python:3.14-slim
WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app.py scoring.py storage.py validation.py ./
COPY static/ ./static/
COPY templates/ ./templates/

EXPOSE 8080
CMD ["gunicorn", \
     "--bind", "0.0.0.0:8080", \
     "--workers", "2", \
     "--threads", "4", \
     "--access-logfile", "-", \
     "app:app"]
