FROM python:3.11-slim

# Установка системных утилит и зависимостей
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    dnsutils \
    whois \
    build-essential \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копирование и установка зависимостей Python
COPY requirements.txt .
RUN pip install --no-cache-dir -U pip setuptools wheel && \
    pip install --no-cache-dir -r requirements.txt

# Копирование исходного кода
COPY . .

# Создание директории для отчетов
RUN mkdir -p /tmp/osint_reports

# Переменные окружения
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

# Запуск бота
CMD ["python", "bot/main.py"]
