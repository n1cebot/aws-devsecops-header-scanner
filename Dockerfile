FROM python:3.14
WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app.py scoring.py storage.py validation.py ./
COPY templates/ ./templates/
COPY static/ ./static/

EXPOSE 5000
CMD ["flask", "run", "--host", "0.0.0.0"]
