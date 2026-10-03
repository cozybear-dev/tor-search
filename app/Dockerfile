FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY torsearch ./torsearch
RUN pip install --no-cache-dir -e ".[dev]"
COPY tests ./tests
ENTRYPOINT ["python", "-m", "torsearch"]
