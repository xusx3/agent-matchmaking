FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml ./
COPY matchmaking ./matchmaking
RUN pip install --no-cache-dir .

EXPOSE 8080
CMD ["python", "-m", "matchmaking", "--host", "0.0.0.0", "--port", "8080"]
