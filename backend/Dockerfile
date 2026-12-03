FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY alembic.ini .
COPY alembic alembic
COPY entrypoint.sh .
RUN chmod +x entrypoint.sh
USER 65534
ENTRYPOINT ["./entrypoint.sh"]
