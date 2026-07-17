FROM python:3.9

# Intentional: pins an old base image with known CVEs. Trivy will flag.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Intentional: running as root. Trivy misconfig will flag DS002.
COPY app.py .

CMD ["python", "app.py"]
