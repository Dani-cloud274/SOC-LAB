ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY soc_mcp ./soc_mcp
COPY tests ./tests
RUN chmod -R u=rwX,go=rX /app && python -m unittest discover -s tests -v
USER 1000:1000
ENTRYPOINT ["python","-m","soc_mcp.server"]
