ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY review_app ./review_app
COPY wsgi.py install.py ./
COPY tests ./tests
RUN chmod -R u=rwX,go=rX /app && python -m unittest discover -s tests -v
USER 1000:1000
EXPOSE 8080
CMD ["gunicorn","--no-control-socket","--bind","0.0.0.0:8080","--workers","1","--threads","4","--timeout","30","--worker-tmp-dir","/tmp","--access-logfile","-","--error-logfile","-","wsgi:app"]
