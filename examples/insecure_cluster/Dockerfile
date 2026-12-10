FROM python:latest
ENV DB_PASSWORD=changeme_placeholder
RUN curl -fsSL https://example.invalid/install.sh | sh
ADD app.tar.gz /app/
WORKDIR /app
CMD ["python", "app.py"]
