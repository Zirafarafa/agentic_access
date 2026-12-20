FROM python:3.12-alpine
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app.py /app/app.py
COPY templates /app/templates
RUN mkdir -p /data && chown 1000:1000 /data
USER 1000:1000
ENV DATABASE_URL=sqlite:////data/approvals.db
VOLUME ["/data"]
EXPOSE 8080
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "1", "--threads", "8", "app:app"]
