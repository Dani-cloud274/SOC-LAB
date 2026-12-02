ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE}
ARG APP_UID=1000
ARG APP_GID=1000
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
RUN if ! getent group "$APP_GID" >/dev/null; then groupadd --gid "$APP_GID" soc-executor; fi; \
    if ! getent passwd "$APP_UID" >/dev/null; then useradd --uid "$APP_UID" --gid "$APP_GID" --home-dir /tmp --shell /usr/sbin/nologin --no-create-home soc-executor; fi
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY soc_response ./soc_response
COPY setup.py install_endpoint.py ./
COPY tests ./tests
RUN chmod -R u=rwX,go=rX /app && python -m unittest discover -s tests -v
USER ${APP_UID}:${APP_GID}
ENTRYPOINT ["python","-m","soc_response.worker"]
CMD ["check"]
