---
name: flask-security-review
description: "Flask security review: Jinja2 SSTI via render_template_string, SECRET_KEY exposure, Werkzeug debugger PIN bypass, session cookie forging, Blueprint misconfiguration, CORS via flask-cors, file upload path traversal. Use when reviewing Flask source code for security vulnerabilities."
---

# Flask Security Review

## Purpose

Identify security vulnerabilities specific to Flask web applications by examining code patterns around template rendering, secret management, session handling, request routing, CORS configuration, and file operations. Flask's minimal design means security features are opt-in, making misconfiguration and omission the primary threat vectors.

## Prerequisites

- Access to Flask application source code including all Python modules, templates, and configuration files
- Familiarity with Flask, Jinja2 template engine, Werkzeug WSGI toolkit, and common Flask extensions
- Understanding of SSTI, session forging, CORS abuse, and path traversal attack classes
- Python 3.x environment for verifying vulnerable patterns

## Core Workflow

### Phase 1 -- Enumerate Application Structure

Map the Flask application layout to identify all entry points and configuration sources.

1. Locate the application factory or app instantiation (`Flask(__name__)`)
2. Identify all registered Blueprints, their URL prefixes, and import locations
3. Map route definitions across all modules including Blueprint routes
4. Catalog all Flask extensions initialized (flask-cors, flask-login, flask-wtf, flask-session)
5. Identify configuration loading: `app.config.from_object()`, `app.config.from_envvar()`, environment files

### Phase 2 -- Jinja2 Server-Side Template Injection

Audit all template rendering calls for user-controlled input reaching template compilation.

**VULNERABLE -- render_template_string with user input:**
```python
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    template = f'<h1>Hello {name}!</h1>'
    return render_template_string(template)
```

**SECURE -- use render_template with context variables:**
```python
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    return render_template('greet.html', name=name)
```

Check for SSTI in:
- `render_template_string()` calls where any part of the string originates from user input
- Custom Jinja2 `Environment()` instances with `autoescape=False`
- Template strings built via f-strings or `.format()` before passing to the renderer
- `Markup()` wrapping user input, which marks content as safe and bypasses autoescaping

### Phase 3 -- SECRET_KEY and Session Cookie Security

Audit secret management and session configuration for forgeability.

**VULNERABLE -- hardcoded or weak SECRET_KEY:**
```python
app.secret_key = 'development'
# or
app.config['SECRET_KEY'] = 'super-secret'
# or
app.config['SECRET_KEY'] = os.urandom(16)  # regenerates on restart
```

**SECURE -- externalized strong SECRET_KEY:**
```python
app.config['SECRET_KEY'] = os.environ['FLASK_SECRET_KEY']
# Generated once: python -c "import secrets; print(secrets.token_hex(32))"
```

Review session cookie configuration:
- `SESSION_COOKIE_SECURE` must be `True` in production (HTTPS only)
- `SESSION_COOKIE_HTTPONLY` must be `True` (default, but verify not overridden)
- `SESSION_COOKIE_SAMESITE` should be `'Lax'` or `'Strict'`
- `PERMANENT_SESSION_LIFETIME` should be reasonable (not excessively long)
- Flask's default client-side signed cookie means session data is visible -- verify no secrets stored in `session`

### Phase 4 -- Werkzeug Debugger Exposure

Identify debug mode enabled in production and Werkzeug debugger PIN bypass vectors.

**VULNERABLE -- debugger enabled in production:**
```python
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')
# or
app.config['DEBUG'] = True
# or environment: FLASK_DEBUG=1
```

**SECURE -- debug mode controlled by environment, disabled by default:**
```python
app.config['DEBUG'] = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
# Production deployment via gunicorn, not app.run()
```

Check for:
- `app.run(debug=True)` anywhere in codebase
- `FLASK_DEBUG=1` in deployment configs, Dockerfiles, or `.env` files committed to source
- Werkzeug PIN can be computed from: MAC address, machine-id, cgroup, username, module path
- Custom error handlers that expose tracebacks: `@app.errorhandler(500)` returning `traceback.format_exc()`

### Phase 5 -- Blueprint Misconfiguration and Route Security

Audit Blueprint registration for access control gaps and URL prefix collisions.

**VULNERABLE -- Blueprint without authentication middleware:**
```python
admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

@admin_bp.route('/users')
def list_users():
    return jsonify(User.query.all())

# No before_request hook enforcing authentication
app.register_blueprint(admin_bp)
```

**SECURE -- Blueprint with before_request authentication:**
```python
admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

@admin_bp.before_request
def require_admin():
    if not current_user.is_authenticated or not current_user.is_admin:
        abort(403)

@admin_bp.route('/users')
def list_users():
    return jsonify([u.to_dict() for u in User.query.all()])

app.register_blueprint(admin_bp)
```

Review:
- Blueprints registered without URL prefix (routes merge into root namespace)
- Missing `before_request` hooks on sensitive Blueprints
- Static file serving exposing sensitive directories: `Blueprint('bp', __name__, static_folder='/etc')`
- Conflicting route definitions across Blueprints (first registered wins)

### Phase 6 -- CORS Configuration via flask-cors

Audit Cross-Origin Resource Sharing settings for overly permissive policies.

**VULNERABLE -- wildcard CORS with credentials:**
```python
from flask_cors import CORS
CORS(app, origins='*', supports_credentials=True)
```

**SECURE -- restrictive CORS with explicit origins:**
```python
CORS(app, origins=['https://app.example.com'],
     supports_credentials=True,
     methods=['GET', 'POST'],
     allow_headers=['Content-Type', 'Authorization'])
```

Check for:
- `CORS(app)` with no arguments (defaults to `origins='*'`)
- `supports_credentials=True` combined with wildcard origins
- Per-route CORS decorators that override restrictive global settings
- Regular expressions in origins that are too broad (e.g., `r'.*\.example\.com'` matching `evil.example.com.attacker.com`)

### Phase 7 -- File Upload Path Traversal

Audit file upload handling for path traversal and unrestricted file types.

**VULNERABLE -- using user-supplied filename directly:**
```python
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    f.save(os.path.join('/uploads', f.filename))
    return 'OK'
```

**SECURE -- sanitized filename with extension validation:**
```python
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {'png', 'jpg', 'gif', 'pdf'}

@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    filename = secure_filename(f.filename)
    if not filename or '.' not in filename:
        abort(400)
    ext = filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        abort(400)
    f.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
    return 'OK'
```

Check for:
- `request.files['x'].filename` used directly in `os.path.join()` or `open()`
- Missing `secure_filename()` call from `werkzeug.utils`
- `send_from_directory()` with user-controlled directory parameter
- `send_file()` with user-controlled path without proper validation
- Upload directory inside the static folder (uploaded files become directly accessible)

## Quick Reference

| Vulnerability Class | Code Pattern to Search | Severity |
|---|---|---|
| SSTI | `render_template_string(` with f-string or .format | Critical |
| SECRET_KEY exposure | `secret_key =`, `SECRET_KEY` in source | Critical |
| Debug mode | `debug=True`, `FLASK_DEBUG=1` | Critical |
| Session forging | Weak SECRET_KEY + client-side sessions | High |
| Blueprint auth gap | Blueprint without `before_request` auth | High |
| CORS misconfiguration | `CORS(app)` with no origin restriction | High |
| Path traversal upload | `f.filename` without `secure_filename()` | High |
| Static folder exposure | `static_folder=` pointing outside app | Medium |
| Missing cookie flags | `SESSION_COOKIE_SECURE = False` | Medium |
| Autoescape disabled | `Environment(autoescape=False)` | High |

## Constraints

- This skill covers Flask-specific patterns only; general Python security issues require separate review
- Flask extensions have independent security considerations -- each extension warrants individual audit
- Review must include both application code and deployment configuration (WSGI server, reverse proxy)
- Do not assume Jinja2 autoescaping prevents all XSS -- it only applies in HTML context by default
- Werkzeug debugger PIN computation depends on deployment specifics; document host-level variables needed
- Always verify findings against the specific Flask and extension versions in `requirements.txt`
