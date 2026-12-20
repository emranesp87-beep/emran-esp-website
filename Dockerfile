FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN python3 generate_seed_pdf.py

ENV COOKIE_SECURE=true
ENV DATABASE_PATH=/app/emran_esp.db
ENV UPLOAD_DIR=/app/uploads

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
