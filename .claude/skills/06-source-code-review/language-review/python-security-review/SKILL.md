---
name: python-security-review
description: >
  Review Python source code for security vulnerabilities including eval/exec injection,
  pickle/YAML deserialization, subprocess shell injection, os.system calls, Jinja2 SSTI,
  format string injection, Django ORM bypass, and Flask secret_key exposure.
  Use when reviewing Python source code for security vulnerabilities.
---

# Python Security Review

## Purpose

Systematically identify security vulnerabilities in Python codebases by examining dangerous
built-in function usage, deserialization patterns, shell command execution, template rendering,
and framework-specific anti-patterns across Django, Flask, FastAPI, and other Python web frameworks.

## Prerequisites

- Access to the target Python source code repository
- Familiarity with Python standard library modules (os, subprocess, pickle, ast)
- Understanding of Python web frameworks (Django, Flask, FastAPI)
- Knowledge of the project's requirements.txt / pyproject.toml dependencies
- Awareness of Python version differences (2 vs 3 security implications)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all entry points: route handlers, CLI arguments, API endpoints, Celery tasks
2. Map data flow from user input (`request.args`, `request.form`, `sys.argv`) to dangerous sinks
3. Catalog all imports of security-sensitive modules: `os`, `subprocess`, `pickle`, `yaml`, `eval`
4. Note the Python version and framework versions — older versions lack security fixes
5. Review `requirements.txt` / `pyproject.toml` for known vulnerable dependencies
6. Check for `DEBUG = True` in production configuration files

### Phase 2: Code Execution and Eval Injection

Scan for dynamic code execution that allows arbitrary Python execution.

**Vulnerable: eval/exec with user input**
```python
# VULNERABLE — eval of user expression
@app.route('/calc')
def calc():
    expr = request.args.get('expr')
    result = eval(expr)  # RCE: eval("__import__('os').system('id')")
    return str(result)

# VULNERABLE — exec for dynamic code
def run_user_script(code):
    exec(code)  # arbitrary code execution

# VULNERABLE — compile + exec
code = compile(user_input, '<string>', 'exec')
exec(code)

# VULNERABLE — input() in Python 2 calls eval()
name = input("Enter name: ")  # Python 2 only — equivalent to eval(raw_input())
```

**Secure alternatives:**
```python
# SECURE — use ast.literal_eval for safe expression parsing
import ast
result = ast.literal_eval(user_input)  # only parses literals

# SECURE — use a restricted math parser
from simpleeval import simple_eval
result = simple_eval(expr)

# SECURE — explicit dispatch table
operations = {
    'add': lambda a, b: a + b,
    'sub': lambda a, b: a - b,
}
op = operations.get(user_choice)
if op:
    result = op(x, y)
```

### Phase 3: Deserialization Vulnerabilities

Identify unsafe deserialization that enables arbitrary object instantiation and code execution.

**Vulnerable: pickle deserialization**
```python
# VULNERABLE — pickle loads untrusted data
import pickle
data = pickle.loads(request.data)  # RCE via __reduce__

# VULNERABLE — pickle over network
import pickle, socket
data = pickle.loads(sock.recv(4096))

# VULNERABLE — shelve uses pickle internally
import shelve
db = shelve.open('data.db')  # if attacker controls db file, RCE
```

**Vulnerable: YAML deserialization**
```python
# VULNERABLE — yaml.load without SafeLoader
import yaml
config = yaml.load(user_input)  # RCE via !!python/object

# Attacker payload:
# !!python/object/apply:os.system ['id']
```

**Secure alternatives:**
```python
# SECURE — use json instead of pickle
import json
data = json.loads(request.data)

# SECURE — use yaml.safe_load
config = yaml.safe_load(user_input)  # only basic YAML types

# SECURE — if pickle is required, use hmac signing
import hmac, pickle
expected_sig = hmac.new(secret_key, data, 'sha256').digest()
if hmac.compare_digest(signature, expected_sig):
    obj = pickle.loads(data)
```

### Phase 4: Command Injection via subprocess and os

**Vulnerable patterns:**
```python
# VULNERABLE — shell=True with user input
import subprocess
subprocess.call(f"grep {pattern} /var/log/app.log", shell=True)

# VULNERABLE — os.system always uses shell
import os
os.system(f"convert {filename} output.png")

# VULNERABLE — os.popen
output = os.popen(f"whois {domain}").read()

# VULNERABLE — string formatting into shell commands
cmd = "curl -H 'Host: %s' https://api.example.com" % user_host
subprocess.Popen(cmd, shell=True)
```

**Secure alternatives:**
```python
# SECURE — subprocess with list args, no shell
subprocess.run(['grep', pattern, '/var/log/app.log'], check=True)

# SECURE — shlex.quote if shell is unavoidable
import shlex
subprocess.run(f"grep {shlex.quote(pattern)} /var/log/app.log", shell=True)

# SECURE — use Python libraries instead of shell commands
import ipwhois
result = ipwhois.IPWhois(ip_addr).lookup_rdap()
```

### Phase 5: Template Injection (SSTI)

**Vulnerable: Jinja2 server-side template injection**
```python
# VULNERABLE — user input rendered as template
from jinja2 import Template
template = Template(request.args.get('name'))  # SSTI
output = template.render()
# Attacker: {{config.items()}} or {{''.__class__.__mro__[1].__subclasses__()}}

# VULNERABLE — Flask render_template_string
@app.route('/greet')
def greet():
    name = request.args.get('name')
    return render_template_string(f'<h1>Hello {name}</h1>')  # SSTI
```

**Secure alternatives:**
```python
# SECURE — pass variables to template context, never concatenate
@app.route('/greet')
def greet():
    name = request.args.get('name')
    return render_template_string('<h1>Hello {{ name }}</h1>', name=name)

# SECURE — use Jinja2 sandbox
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
template = env.from_string(user_template)

# SECURE — use static template files
return render_template('greet.html', name=name)
```

### Phase 6: Format String Injection

**Vulnerable patterns:**
```python
# VULNERABLE — str.format with user-controlled format string
user_input = "{event.__init__.__globals__[CONFIG][SECRET_KEY]}"
output = user_input.format(event=event_obj)  # leaks secrets

# VULNERABLE — f-string construction (rare but possible)
template = f"Hello {request.args.get('name')}"  # typically safe
# But: eval(f"result = {user_input}")  # code execution

# VULNERABLE — %-formatting with user format string
log_msg = user_format % (username, action)  # format string attack
```

**Secure alternatives:**
```python
# SECURE — never let users control the format string
output = "Hello {}".format(safe_value)  # format string is hardcoded

# SECURE — use Template for user-controlled patterns
from string import Template
t = Template(user_pattern)  # only $variable substitution, no attribute access
output = t.safe_substitute(name=username)
```

### Phase 7: Django and Flask Specific Patterns

**Django ORM bypass:**
```python
# VULNERABLE — raw SQL with string formatting
User.objects.raw(f"SELECT * FROM users WHERE name = '{name}'")  # SQLi

# VULNERABLE — extra() with user input
queryset.extra(where=[f"name = '{user_input}'"])  # SQLi

# SECURE — parameterized queries
User.objects.raw("SELECT * FROM users WHERE name = %s", [name])
User.objects.filter(name=name)  # ORM handles escaping
```

**Flask secret_key exposure:**
```python
# VULNERABLE — hardcoded secret in source code
app.secret_key = 'super-secret-key-123'

# VULNERABLE — weak/predictable secret
app.secret_key = 'dev'

# SECURE — load from environment
app.secret_key = os.environ['FLASK_SECRET_KEY']

# SECURE — generate cryptographically random key
import secrets
app.secret_key = secrets.token_hex(32)
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                        |
|------------------------|--------------------------------------------|-------------------------------------------|
| Code Execution         | `eval()`, `exec()`, `compile()`            | `ast.literal_eval()`, dispatch table      |
| Pickle Deserialization | `pickle.loads(untrusted)`                  | JSON, signed pickle, restricted unpickler |
| YAML Deserialization   | `yaml.load(untrusted)`                     | `yaml.safe_load()`                        |
| Command Injection      | `subprocess(shell=True)`, `os.system()`    | `subprocess.run([list])`, `shlex.quote()` |
| SSTI                   | `Template(user_input).render()`            | `render_template('file.html', var=val)`   |
| Format String          | `user_string.format(obj=secret)`           | Hardcoded format string, `Template()`     |
| SQL Injection          | `.raw(f"... {input}")`, `.extra()`         | Parameterized `.raw()`, ORM `.filter()`   |
| Secret Exposure        | Hardcoded `secret_key` in source           | Environment variable, `secrets.token_hex` |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Python 2 codebases have additional risks (`input()` calls `eval()`, `unicode` issues)
- Format string injection requires the attacker to control the format string itself, not just values
- Jinja2 autoescaping prevents XSS but NOT SSTI — they are different vulnerability classes
- Django's ORM is safe by default; focus review on `.raw()`, `.extra()`, and `cursor.execute()`
- Virtual environment and dependency analysis should be paired with `pip audit` or `safety check`
- Type hints (mypy) do not prevent injection — they are development-time only
