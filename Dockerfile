FROM python:3.12-slim
WORKDIR /app
COPY proxy.py .
ENV PYTHONUNBUFFERED=1
# Railway injects $PORT; the gateway listens on it (default 6432 locally).
CMD ["python", "proxy.py"]
