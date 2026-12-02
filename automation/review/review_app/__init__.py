import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.security import check_password_hash

from .domain import ReviewError, eligible, decision_label
from .repository import Repository


def read_secret(environment_name, default):
    value = Path(os.environ.get(environment_name, default)).read_text().strip()
    if not value:
        raise RuntimeError("Falta un secreto requerido por el panel")
    return value


def create_app(test_config=None, repository=None):
    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=8192, MAX_FORM_MEMORY_SIZE=8192, MAX_FORM_PARTS=10,
        SESSION_COOKIE_NAME="soc_review_session", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=False,
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        REVIEW_USERNAME=os.environ.get("SOC_REVIEW_USER", "dani"),
        DB_HOST=os.environ.get("DB_HOST", "mariadb"),
        DB_PORT=int(os.environ.get("DB_PORT", "3306")), DB_USER="soc_review",
    )
    if test_config is None:
        app.config.update(
            SECRET_KEY=read_secret("SESSION_KEY_FILE", "/run/secrets/session_key"),
            PASSWORD_HASH=read_secret("PASSWORD_HASH_FILE", "/run/secrets/password_hash"),
            DB_PASSWORD=read_secret("DB_PASSWORD_FILE", "/run/secrets/db_password"),
        )
    else:
        app.config.update(test_config)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", app.config["REVIEW_USERNAME"]):
        raise RuntimeError("El nombre de usuario del panel no es valido")
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("La clave de sesion es demasiado corta")
    repo = repository or Repository(app.config)
    app.extensions["review_repository"] = repo
    attempts = defaultdict(deque)
    attempts_lock = threading.Lock()

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return session["csrf"]

    app.jinja_env.globals.update(csrf_token=csrf_token, eligible=eligible, decision_label=decision_label)

    @app.template_filter("utc")
    def utc(value):
        return value.strftime("%d/%m/%Y %H:%M:%S") + " UTC" if value else "—"

    @app.before_request
    def protect_posts():
        if request.method != "POST":
            return None
        expected = session.get("csrf", "")
        supplied = request.form.get("csrf", "")
        if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
            abort(400, description="El formulario ha caducado o no es valido. Recarga la pagina.")
        origin = request.headers.get("Origin")
        if origin:
            parsed = urlsplit(origin)
            if parsed.scheme not in ("http", "https") or parsed.netloc != request.host:
                abort(403, description="El origen del formulario no esta permitido.")

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "img-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    def authenticated(view):
        @wraps(view)
        def inner(*args, **kwargs):
            if session.get("analyst") != app.config["REVIEW_USERNAME"]:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return inner

    @app.route("/healthz")
    def health():
        try:
            if repo.health():
                return {"status": "ok"}
        except Exception as error:
            app.logger.warning("Health check failed: %s", type(error).__name__)
        return {"status": "unavailable"}, 503

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if session.get("analyst") == app.config["REVIEW_USERNAME"]:
                return redirect(url_for("index"))
            return render_template("login.html")
        identity = request.remote_addr or "local"
        now = time.monotonic()
        with attempts_lock:
            # Bound memory and work; this limiter applies to one Gunicorn worker.
            if identity not in attempts and len(attempts) >= 1024:
                attempts.clear()
            bucket = attempts[identity]
            while bucket and now - bucket[0] >= 60:
                bucket.popleft()
            if len(bucket) >= 5:
                return render_template("login.html", error="Demasiados intentos. Espera un minuto."), 429
            bucket.append(now)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        valid_user = hmac.compare_digest(username.encode(), app.config["REVIEW_USERNAME"].encode())
        valid_password = len(password) <= 128 and check_password_hash(app.config["PASSWORD_HASH"], password)
        if not (valid_user and valid_password):
            return render_template("login.html", error="Usuario o contrasena incorrectos."), 401
        session.clear()
        session.permanent = True
        session["analyst"] = app.config["REVIEW_USERNAME"]
        csrf_token()
        return redirect(url_for("index"), code=303)

    @app.route("/logout", methods=["POST"])
    @authenticated
    def logout():
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.route("/")
    @authenticated
    def index():
        status = request.args.get("status", "pending")
        if status not in ("pending", "approved", "rejected", "all"):
            abort(400, description="El filtro no es valido.")
        try:
            page = int(request.args.get("page", "1"))
        except ValueError:
            abort(400, description="La pagina no es valida.")
        if not 1 <= page <= 10000:
            abort(400, description="La pagina no es valida.")
        rows, counts, total = repo.listing(status, page)
        return render_template("index.html", rows=rows, counts=counts, total=total,
                               status=status, page=page, has_next=page * 20 < total)

    @app.route("/incidents/<int:incident_id>")
    @authenticated
    def detail(incident_id):
        incident, decision, timeline = repo.detail(incident_id)
        try:
            raw = json.loads(incident["raw_alert"])
        except (ValueError, TypeError):
            raw = {"error": "El evento original no se puede interpretar"}
        for event in timeline:
            try:
                event["parsed"] = json.loads(event["details"])
            except (ValueError, TypeError):
                event["parsed"] = {}
            if not isinstance(event["parsed"], dict):
                event["parsed"] = {}
        return render_template("detail.html", incident=incident, decision=decision,
                               timeline=timeline, raw=json.dumps(raw, ensure_ascii=False, indent=2))

    @app.route("/incidents/<int:incident_id>/decision", methods=["POST"])
    @authenticated
    def decide(incident_id):
        allowed = {"csrf", "decision", "reason", "confirm"}
        if set(request.form) != allowed or any(len(request.form.getlist(key)) != 1 for key in allowed):
            abort(400, description="El formulario contiene campos inesperados o duplicados.")
        if request.form.get("confirm") != "yes":
            abort(400, description="Confirma que has revisado el incidente y la accion.")
        # Destination, action and identity always come from server policy / login.
        repo.decide(incident_id, request.form.get("decision", ""),
                    request.form.get("reason", ""), session["analyst"])
        flash("Decision registrada junto con su historial.")
        return redirect(url_for("detail", incident_id=incident_id), code=303)

    @app.errorhandler(ReviewError)
    def review_error(error):
        return render_template("error.html", message=str(error), code=error.status_code), error.status_code

    @app.errorhandler(HTTPException)
    def http_error(error):
        if isinstance(error, SecurityError):
            return "Host no permitido", 400, {"Content-Type": "text/plain; charset=utf-8"}
        return render_template("error.html", message=error.description, code=error.code), error.code

    @app.errorhandler(Exception)
    def internal_error(error):
        app.logger.error("Review operation failed: %s", type(error).__name__)
        return render_template("error.html", message="No se pudo completar la operacion. Revisa el estado de los servicios.", code=503), 503

    return app
