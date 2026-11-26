FROM python:3.12-slim

WORKDIR /app
COPY . .
RUN python3 build.py

ENV PYTHONUNBUFFERED=1
EXPOSE 3000
CMD ["python3", "server.py"]
