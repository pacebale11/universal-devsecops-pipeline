FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS build
COPY requirements.txt .
RUN python -m venv /venv \
    && /venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt \
    && /venv/bin/pip uninstall --yes pip

FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
RUN pip uninstall --yes pip && useradd --system --uid 10001 app
COPY --from=build /venv /venv
COPY app.py config.py /app/
WORKDIR /app
USER 10001
EXPOSE 8000
HEALTHCHECK CMD ["/venv/bin/python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/ping', timeout=2)"]
CMD ["/venv/bin/gunicorn", "--bind", "0.0.0.0:8000", "app:app"]
