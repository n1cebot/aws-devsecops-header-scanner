FROM python:3.14-slim
WORKDIR /app
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
RUN mkdir /data && chown app:app /data

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app.py scoring.py storage.py validation.py ./
COPY static/ ./static/
COPY templates/ ./templates/

USER app
EXPOSE 8080
CMD ["gunicorn", \
     "--bind", "0.0.0.0:8080", \
     "--workers", "2", \
     "--threads", "4", \
     "--access-logfile", "-", \
     "--no-control-socket", \
     "app:app"]
