# Language Pack: Python (Django, Flask, FastAPI, Starlette, Celery, CLI tools)

> Loaded by Phase 1 when the repo contains `pyproject.toml`, `setup.py`,
> `setup.cfg`, `requirements*.txt`, `Pipfile`, `poetry.lock`, or a meaningful
> share of `.py` files. Reference material only — the gates in
> `phase2_shared.md` decide. Cite `file:line` for every claim; the repo wins
> over this pack.

## 1. Detection & scope
- Framework signals: `django` (`settings.py`, `urls.py`, `INSTALLED_APPS`),
  `flask` (`Flask(__name__)`, blueprints), `fastapi` (`FastAPI()`,
  `APIRouter`), `starlette`, `aiohttp`, `tornado`, `celery`, `click`/`typer`/
  `argparse`, AWS Lambda handlers (`def handler(event, context)`).
- Multiple apps in one repo: each `manage.py`/`wsgi.py`/`asgi.py`/`main.py`
  that builds an app object is a separate deployable.

## 2. Exclusions
`**/tests/**`, `**/test_*.py`, `**/*_test.py`, `**/conftest.py`,
`**/migrations/**` (Django auto-generated; still read `RunSQL` with runtime
input), `**/.venv/**`, `**/venv/**`, `**/site-packages/**`, `**/__pycache__/**`,
`**/*.pyi`. **Audit**: `settings*.py` (`DEBUG`, `ALLOWED_HOSTS`,
`SECRET_KEY`, `CSRF_*`, `SESSION_*`, `CORS_*`, middleware order).

## 3. Entry points & inputs
| Kind | Where | Inputs |
|---|---|---|
| Django | `urls.py` → views (FBV/CBV), DRF `APIView`/`ViewSet`/`@api_view` | `request.GET/POST/FILES/COOKIES/META/headers/body`, `request.data`, `request.query_params`, URL kwargs, serializer fields |
| Flask | `@app.route`, `@bp.route`, `MethodView` | `request.args/form/json/files/cookies/headers/data/values`, view args |
| FastAPI / Starlette | `@app.get/post/...`, `@router.*`, `WebSocket` | path/query/body params, Pydantic model fields (all bound), `Header()`, `Cookie()`, `Request` |
| Consumers | Celery `@app.task`/`@shared_task`, Kafka/SQS/PubSub consumers, Lambda `event` | message fields |
| CLI | `argparse`, `click`, `typer`, `sys.argv` | args |
| Infra | Django admin URL, DRF browsable API, `/docs`/`/openapi.json`, Flask debug (`debug=True`, Werkzeug console), `django-debug-toolbar`, Prometheus `/metrics` | exposure + auth |

## 4. Auth evidence
- Enforcement: Django `@login_required`, `LoginRequiredMixin`,
  `LoginRequiredMiddleware` (5.1+), DRF `DEFAULT_PERMISSION_CLASSES` /
  `permission_classes` (`AllowAny` is the DRF default if unset!), Flask-Login
  `@login_required`, FastAPI `Depends(get_current_user)` on the route/router.
- Identity binding: `jwt.decode(token, key, algorithms=[...])` with
  verification (not `options={"verify_signature": False}`), Django sessions,
  DRF `TokenAuthentication`/SimpleJWT, OIDC libraries.
- Per-resource: queryset filtered by `request.user`, DRF
  `has_object_permission`, `get_object_or_404(Model, pk=pk, owner=request.user)`.

## 5. Sinks
- **INJ**: `cursor.execute(f"..."/% /+ /.format)`, `Model.objects.raw/extra`,
  `RawSQL`, SQLAlchemy `text(f"...")`/`.execute(str)`; `subprocess.*` with
  `shell=True` or `sh -c`, `os.system`, `os.popen`; `open()/pathlib` with user
  paths, `send_file`/`send_from_directory` (safe join) vs `os.path.join(base, user)`
  (absolute `user` wins), `tarfile.extractall`/`zipfile` (slip; Python 3.12+
  `filter="data"`); `requests/httpx/urllib` URLs; `mark_safe`, `|safe`,
  `{% autoescape off %}`, `Markup()`, `render_template_string(user)` (SSTI),
  `jinja2.Environment(autoescape=False)`; `redirect(user)`; `lxml.etree`
  with `resolve_entities=True` / `XMLParser(no_network=False)`, `xml.dom.minidom`
  (entity expansion); `eval/exec/compile`, `ldap3` filters.
- **NAV**: DRF `ModelSerializer` with `fields="__all__"` (mass assignment),
  `Model(**request.data)`, `@csrf_exempt`, `CSRF_COOKIE_HTTPONLY` irrelevant
  vs missing `CsrfViewMiddleware`, `CORS_ALLOW_ALL_ORIGINS` +
  `CORS_ALLOW_CREDENTIALS`, `ALLOWED_HOSTS=['*']` + host-based links.
- **LOG**: `pickle.loads`, `yaml.load` without `SafeLoader`, `jsonpickle`,
  `shelve`, `marshal`; `hashlib.md5/sha1` for passwords, `random` for tokens
  (use `secrets`), `verify=False` in requests, `ssl._create_unverified_context`;
  `re` with catastrophic patterns on input; `DEBUG=True` in production settings.

### Absent controls & client-held state
Login/OTP views without `django-axes`/`django-ratelimit`/Flask-Limiter/
slowapi or a lockout counter → CWE-307 candidate. Signed cookies
(`django.core.signing`, `itsdangerous`) protect client state; plain cookies,
hidden fields, `pickle`/`jsonpickle`/`yaml` round-trips or unverified JWTs
driving role/price/user decisions → candidate. Vendored JS under
`static/**/vendor` → Phase 1 Step 5. Security-critical libraries (cite
name@version for SAFE verdicts relying on them): MarkupSafe/Jinja2, bleach
(deprecated), nh3, lxml/defusedxml, PyYAML, PyJWT/authlib, cryptography.

## 6. Defaults / FP traps
Django templates & Jinja2 in Flask autoescape HTML; Django ORM/QuerySet API
and SQLAlchemy bound params are parameterized; Django `CsrfViewMiddleware` is
on by default; `werkzeug.utils.safe_join`/`send_from_directory` reject
traversal; Pydantic validates shape, not authorization.

## 7. Grep starters
```
@(app|bp|router|api_view|shared_task)\b|\burlpatterns\b|path\(|re_path\(
\brequest\.(GET|POST|FILES|COOKIES|META|args|form|json|files|data|query_params|headers)\b
\b(execute|raw|extra|RawSQL|text)\(|f"(SELECT|INSERT|UPDATE|DELETE)
\b(subprocess\.|os\.system|os\.popen|shell=True)\b
\b(pickle\.loads?|yaml\.load|jsonpickle|marshal\.loads)\b
\b(mark_safe|render_template_string|Markup\(|autoescape)\b
\b(csrf_exempt|AllowAny|ALLOWED_HOSTS|CORS_ALLOW_ALL_ORIGINS|DEBUG\s*=\s*True|verify=False)\b
```

## 8. Exploit tests
pytest file `${CODESCAN_DIR}/exploit_tests/test_vuln_NNN_<desc>.py` (top-level, one per finding); Django
`Client`/DRF `APIClient`, Flask `app.test_client()`, FastAPI `TestClient`.
Run with `python -m pytest ${CODESCAN_DIR}/exploit_tests -q` in Bash mode.

## 9. Dependency install (Bash mode)
`pip install -r requirements.txt` / `pip install -e .` / `poetry install` /
`pipenv install --dev` / `uv sync` — `setup.py` and build backends execute
code; trusted code only. SCA: `pip-audit`.
