# PromptShield service: proxy + scan API + dashboard on port 8000 (CPU only, ~400 MB image)
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md LICENSE ./
COPY promptshield ./promptshield
RUN pip install --no-cache-dir . && useradd -m shield
USER shield
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"
CMD ["uvicorn", "promptshield.server:app", "--host", "0.0.0.0", "--port", "8000"]
