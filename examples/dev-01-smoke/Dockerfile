# Intentionally insecure image used to demo the image security stage.
# DO NOT USE FOR REAL WORKLOADS.
#  - old, end-of-life base image  -> many OS package CVEs (trivy-image)
#  - PyYAML 5.3 from requirements  -> CVE-2020-14343 (trivy-image + trivy fs)
#  - runs as root
FROM python:3.8-slim-buster

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

EXPOSE 5000
CMD ["python", "-m", "flask", "--app", "app", "run", "--host", "0.0.0.0"]
