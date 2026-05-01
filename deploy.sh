#!/bin/bash
set -e

echo "Запуск развертывания Django-приложения..."

echo "Применение миграций..."
python manage.py migrate

echo "Проверка проекта..."
python manage.py check

echo "Запуск сервера..."
python manage.py runserver 0.0.0.0:3000