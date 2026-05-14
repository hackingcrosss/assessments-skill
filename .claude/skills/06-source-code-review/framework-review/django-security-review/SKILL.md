---
name: django-security-review
description: >
  Review Django source code for security vulnerabilities including ORM .extra()/.raw()
  SQL injection, template mark_safe/|safe XSS, settings.py SECRET_KEY/DEBUG exposure,
  CSRF @csrf_exempt abuse, custom authentication backends, middleware ordering, and
  file upload handling.
  Use when reviewing Django source code for security vulnerabilities.
---

# Django Security Review

## Purpose

Systematically identify security vulnerabilities in Django applications by examining ORM
query construction, template rendering, settings configuration, CSRF protection, authentication
implementation, middleware pipeline, and file upload handling. Django has strong security
defaults ("batteries included"), but developers frequently bypass them through specific patterns.

## Prerequisites

- Access to the target Django source code, `settings.py`, and `requirements.txt`
- Familiarity with Django ORM, template engine, and middleware system
- Understanding of Django's authentication and authorization framework
- Knowledge of Django version (2.x, 3.x, 4.x, 5.x) — security defaults improve with each release
- Awareness of Django REST Framework (DRF) if used for API endpoints

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all URL patterns in `urls.py` files across all apps
2. Map view functions/classes and their HTTP method handling
3. Review `settings.py` for security-relevant configuration
4. Check `INSTALLED_APPS` for third-party packages with known CVEs
5. Catalog all custom middleware in `MIDDLEWARE` setting and their order
6. Search for `@csrf_exempt`, `mark_safe`, `.raw()`, `.extra()` usage
7. Note Django and DRF versions — check against security release notes

### Phase 2: SQL Injection via ORM Bypass

Django's ORM is safe by default for parameterized queries, but several methods accept raw SQL.

**Vulnerable: .raw(), .extra(), cursor.execute() with string formatting**
```python
# VULNERABLE — raw() with string formatting
def search_users(request):
    query = request.GET.get('q')
    users = User.objects.raw(
        f"SELECT * FROM auth_user WHERE username LIKE '%{query}%'"  # SQLi
    )
    return render(request, 'users.html', {'users': users})

# VULNERABLE — extra() with user input
def filter_products(request):
    sort_field = request.GET.get('sort', 'name')
    products = Product.objects.extra(
        order_by=[sort_field]  # SQL injection via ORDER BY
    )

# VULNERABLE — extra() where clause
products = Product.objects.extra(
    where=[f"category = '{request.GET.get('cat')}'"]  # SQLi
)

# VULNERABLE — cursor.execute with format strings
from django.db import connection
def custom_query(request):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT * FROM products WHERE name = '%s'" % request.GET['name']  # SQLi
        )
        # Note: %s with % operator is string formatting, NOT parameterization

# VULNERABLE — annotate/aggregate with string SQL
from django.db.models import Func
Product.objects.annotate(
    custom=Func(f"'{user_input}'", function='CUSTOM_FUNC')  # SQLi
)
```

**Secure alternatives:**
```python
# SECURE — ORM filter (parameterized automatically)
users = User.objects.filter(username__icontains=query)

# SECURE — raw() with parameters
users = User.objects.raw(
    "SELECT * FROM auth_user WHERE username LIKE %s",
    [f'%{query}%']
)

# SECURE — cursor.execute with parameters
with connection.cursor() as cursor:
    cursor.execute(
        "SELECT * FROM products WHERE name = %s",
        [request.GET['name']]  # parameterized
    )

# SECURE — validate sort field against allowlist
ALLOWED_SORT_FIELDS = ['name', '-name', 'price', '-price', 'created']
sort_field = request.GET.get('sort', 'name')
if sort_field in ALLOWED_SORT_FIELDS:
    products = Product.objects.order_by(sort_field)
```

### Phase 3: Template XSS via mark_safe and |safe

**Vulnerable: marking user data as safe**
```python
# VULNERABLE — mark_safe on user input in view
from django.utils.safestring import mark_safe
def profile(request, username):
    user = get_object_or_404(User, username=username)
    bio = mark_safe(user.bio)  # XSS if bio contains <script>
    return render(request, 'profile.html', {'bio': bio})

# VULNERABLE — |safe filter in template
# profile.html
# {{ user.bio|safe }}  ← renders raw HTML, XSS

# VULNERABLE — format_html with unescaped user input
from django.utils.html import format_html
html = format_html('<a href="{}">{}</a>', user_url, mark_safe(user_name))
# mark_safe on user_name bypasses escaping

# VULNERABLE — custom template tag that returns SafeString
from django import template
from django.utils.safestring import mark_safe
register = template.Library()

@register.simple_tag
def render_comment(comment):
    return mark_safe(f'<div class="comment">{comment.body}</div>')  # XSS
```

**Secure alternatives:**
```python
# SECURE — Django auto-escapes template variables by default
# profile.html
# {{ user.bio }}  ← auto-escaped, no XSS

# SECURE — use format_html for structured HTML (escapes arguments)
from django.utils.html import format_html
html = format_html('<a href="{}">{}</a>', user_url, user_name)
# Both arguments are auto-escaped

# SECURE — use escape explicitly if needed
from django.utils.html import escape
safe_bio = mark_safe(f'<div class="bio">{escape(user.bio)}</div>')

# SECURE — custom template tag with proper escaping
@register.simple_tag
def render_comment(comment):
    from django.utils.html import escape
    return format_html('<div class="comment">{}</div>', comment.body)

# SECURE — use bleach for allowing limited HTML
import bleach
clean_html = bleach.clean(user_html, tags=['b', 'i', 'a'], attributes={'a': ['href']})
```

### Phase 4: Settings.py SECRET_KEY and DEBUG Exposure

**Vulnerable: secrets and debug mode in production**
```python
# VULNERABLE — hardcoded SECRET_KEY committed to repo
SECRET_KEY = 'django-insecure-abc123def456ghi789jkl012mno345pqr678'
DEBUG = True  # exposes stack traces, SQL queries, settings
ALLOWED_HOSTS = ['*']  # cache poisoning, password reset hijack

# VULNERABLE — database password in version control
DATABASES = {'default': {'PASSWORD': 'production_db_password'}}

# VULNERABLE — session cookies without security flags
SESSION_COOKIE_SECURE = False  # sent over HTTP
CSRF_COOKIE_SECURE = False
```

**Secure alternatives:**
```python
# SECURE — load secrets from environment
import environ
env = environ.Env()
SECRET_KEY = env('DJANGO_SECRET_KEY')
DEBUG = env.bool('DJANGO_DEBUG', default=False)
ALLOWED_HOSTS = ['www.example.com', 'example.com']

# SECURE — security cookie and HTTPS settings
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Strict'
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
```

### Phase 5: CSRF Protection Bypass

**Vulnerable: csrf_exempt and CSRF misuse**
```python
# VULNERABLE — csrf_exempt on state-changing view
from django.views.decorators.csrf import csrf_exempt

@csrf_exempt
def transfer_funds(request):  # POST without CSRF protection
    amount = request.POST['amount']
    to_account = request.POST['to']
    perform_transfer(request.user, to_account, amount)
    return JsonResponse({'status': 'ok'})

# VULNERABLE — entire API exempt from CSRF
urlpatterns = [
    path('api/', csrf_exempt(include('api.urls'))),  # all API routes unprotected
]

# VULNERABLE — DRF with SessionAuthentication but missing CSRF
# DRF SessionAuthentication enforces CSRF, but if removed:
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework.authentication.BasicAuthentication',  # no CSRF
    ]
}

# VULNERABLE — AJAX without CSRF token
# Frontend JavaScript makes POST without including csrftoken cookie/header
```

**Secure alternatives:**
```python
# SECURE — keep CSRF protection on all state-changing endpoints
# Use Django's {% csrf_token %} in forms

# SECURE — for AJAX APIs, use CSRF token in header
# JavaScript:
# const csrftoken = document.querySelector('[name=csrfmiddlewaretoken]').value;
# fetch('/api/endpoint', {
#     method: 'POST',
#     headers: { 'X-CSRFToken': csrftoken },
#     body: JSON.stringify(data),
# });

# SECURE — DRF with proper authentication
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework.authentication.SessionAuthentication',  # includes CSRF
        'rest_framework.authentication.TokenAuthentication',
    ]
}

# SECURE — if API must be csrf_exempt, use token auth instead
@csrf_exempt  # acceptable only with token/JWT auth
@require_token_auth  # custom decorator verifying Authorization header
def api_endpoint(request):
    pass
```

### Phase 6: Custom Authentication Backends and Middleware

**Vulnerable: flawed custom authentication**
```python
# VULNERABLE — authentication backend with SQL injection
class CustomBackend:
    def authenticate(self, request, username=None, password=None):
        from django.db import connection
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT * FROM auth_user WHERE username = '{username}'"  # SQLi
            )

# VULNERABLE — timing attack in password comparison
class CustomBackend:
    def authenticate(self, request, username=None, password=None):
        user = User.objects.get(username=username)
        if user.password == password:  # no hashing, timing attack
            return user

# VULNERABLE — middleware ordering issues
MIDDLEWARE = [
    'myapp.middleware.CustomAuthMiddleware',     # depends on session
    'django.contrib.sessions.middleware.SessionMiddleware',  # but session is below!
    'django.middleware.security.SecurityMiddleware',  # should be first
]

# VULNERABLE — middleware that does not check all request methods
class AdminOnlyMiddleware:
    def __call__(self, request):
        if request.path.startswith('/admin/') and request.method == 'GET':
            if not request.user.is_staff:
                return HttpResponseForbidden()
        return self.get_response(request)
        # POST, PUT, DELETE to /admin/ bypass the check!
```

**Secure alternatives:**
```python
# SECURE — use Django's built-in authentication
from django.contrib.auth import authenticate
user = authenticate(request, username=username, password=password)

# SECURE — correct middleware ordering
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'myapp.middleware.CustomAuthMiddleware',  # after all Django middleware
]

# SECURE — method-agnostic middleware check
class AdminOnlyMiddleware:
    def __call__(self, request):
        if request.path.startswith('/admin/'):
            if not request.user.is_authenticated or not request.user.is_staff:
                return HttpResponseForbidden()
        return self.get_response(request)
```

### Phase 7: File Upload Handling

**Vulnerable: unsafe file upload processing**
```python
# VULNERABLE — saving with user-controlled filename (path traversal)
path = os.path.join('/var/uploads', uploaded.name)  # ../../etc/cron.d/evil

# VULNERABLE — no file type validation (accepts .php, .py, .sh)
default_storage.save(uploaded.name, uploaded)

# VULNERABLE — trusting Content-Type header (attacker controls it)
if uploaded.content_type == 'image/jpeg': save_image(uploaded)

# VULNERABLE — serving uploads directly (HTML/SVG → stored XSS)
path('media/<path:filepath>', serve_media)
```

**Secure alternatives:**
```python
# SECURE — generate random filename, validate content type with python-magic
import uuid, magic
ext = os.path.splitext(uploaded.name)[1].lower()
safe_name = f"{uuid.uuid4()}{ext}"
default_storage.save(os.path.join('uploads', safe_name), uploaded)

mime = magic.from_buffer(uploaded.read(2048), mime=True)
uploaded.seek(0)
if mime not in ['image/jpeg', 'image/png', 'application/pdf']:
    raise ValidationError('File type not allowed')

# SECURE — serve with Content-Disposition: attachment
response = FileResponse(upload.file)
response['Content-Type'] = 'application/octet-stream'
response['Content-Disposition'] = f'attachment; filename="{upload.safe_name}"'
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| SQL Injection          | `.raw(f"...")`, `.extra(where=[...])`, `cursor.execute(f"...")` | ORM `.filter()`, parameterized `.raw()` |
| XSS                    | `mark_safe(user_input)`, `{{ var\|safe }}`  | Default auto-escaping, `format_html()`      |
| Secret Exposure        | Hardcoded `SECRET_KEY`, `DEBUG = True`     | Environment variables, `django-environ`     |
| CSRF Bypass            | `@csrf_exempt` on state-changing views     | Keep CSRF, use token auth for APIs          |
| Auth Bypass            | Custom backend with SQLi or timing leak    | Django built-in `authenticate()`            |
| Middleware Order       | Auth before session, security not first    | Follow Django recommended ordering          |
| File Upload            | User-controlled filename, no type check    | UUID filenames, content-type validation     |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Django's ORM is safe by default — focus on `.raw()`, `.extra()`, `cursor.execute()`
- Django auto-escapes templates by default — focus on `mark_safe`, `|safe`, `format_html`
- `@csrf_exempt` is acceptable for token-authenticated API endpoints (JWT/Bearer)
- Django REST Framework has its own authentication and permission classes — review separately
- File upload security depends on both Django configuration and web server (nginx/Apache) setup
- `manage.py check --deploy` runs a built-in security checklist — complement with manual review
- Django version upgrades often include security-relevant default changes — check release notes
