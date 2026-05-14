---
name: template-engine-review
description: >
  Review template engine usage in source code for injection vulnerabilities including
  auto-escaping configuration, raw output functions, user-controlled template
  compilation, template injection via partial names, and context-aware encoding.
  Use when reviewing template engine usage in source code for injection vulnerabilities.
---

# Template Engine Security Source Code Review

## Purpose

Systematically review template engine configuration and usage to identify Server-Side Template Injection (SSTI), disabled or bypassed auto-escaping, unsafe raw output, user-controlled template compilation, and context-dependent encoding gaps that enable XSS or remote code execution.

## Prerequisites

- Access to application source code (templates, views, controllers, engine configuration)
- Understanding of the template engine in use (Jinja2, Twig, Handlebars, EJS, Pug, Razor, Thymeleaf)
- Knowledge of auto-escaping behavior and bypass mechanisms for the target engine
- Familiarity with context-dependent output encoding (HTML, JavaScript, CSS, URL)

## Core Workflow

### Phase 1: Identify Template Engine and Configuration

Locate template engine setup and configuration:

- Engine initialization and registration
- Auto-escaping configuration (global and per-template)
- Custom filter/function registration
- Template directory and loader configuration
- Sandbox mode settings (if applicable)

Search for: `render`, `template`, `jinja`, `twig`, `handlebars`, `ejs`, `pug`, `jade`, `Razor`, `Thymeleaf`, `autoescape`, `safe`, `raw`, `escape`.

### Phase 2: Auto-Escaping Configuration Review

Examine whether auto-escaping is properly enabled:

**Vulnerable: Auto-escaping disabled globally**
```python
# VULNERABLE - Jinja2 with auto-escaping disabled
from jinja2 import Environment, FileSystemLoader
env = Environment(
    loader=FileSystemLoader('templates'),
    autoescape=False  # All output unescaped by default
)
```

**Vulnerable: Auto-escaping only for HTML files**
```python
# VULNERABLE - autoescape only on .html, not .xml, .svg, .txt
from jinja2 import Environment, select_autoescape
env = Environment(
    loader=FileSystemLoader('templates'),
    autoescape=select_autoescape(['html'])  # .xml, .json templates unescaped
)
```

**Secure: Auto-escaping enabled for all template types**
```python
# SECURE - auto-escaping enabled globally
from jinja2 import Environment, FileSystemLoader
env = Environment(
    loader=FileSystemLoader('templates'),
    autoescape=True  # All templates auto-escaped
)
```

**EJS default behavior check:**
```javascript
// EJS auto-escapes with <%= %> but NOT with <%- %>
// Review all template files for <%- %> usage
// <%- userInput %>  -- VULNERABLE: raw output
// <%= userInput %>  -- Escaped output
```

### Phase 3: Raw/Unsafe Output Function Review

Search for explicit escaping bypass in templates:

**Jinja2/Flask - |safe filter and Markup:**
```html
<!-- VULNERABLE - |safe disables auto-escaping -->
<div>{{ user_bio | safe }}</div>
<!-- If user_bio contains <script>alert(1)</script>, it executes -->

<!-- VULNERABLE - Markup() in Python code -->
```
```python
from markupsafe import Markup
def render_comment(comment):
    return Markup(f"<div>{comment.text}</div>")  # No escaping applied
```

**Django templates - |safe and {% autoescape off %}:**
```html
<!-- VULNERABLE - safe filter -->
{{ user_content|safe }}

<!-- VULNERABLE - autoescape block disabled -->
{% autoescape off %}
  {{ user_content }}
{% endautoescape %}
```

**Laravel Blade - {!! !!}:**
```php
<!-- VULNERABLE - raw output -->
{!! $userInput !!}

<!-- SECURE - auto-escaped -->
{{ $userInput }}
```

**ASP.NET Razor - Html.Raw():**
```csharp
<!-- VULNERABLE - raw HTML output -->
@Html.Raw(Model.UserContent)

<!-- SECURE - auto-escaped -->
@Model.UserContent
```

**Thymeleaf - th:utext:**
```html
<!-- VULNERABLE - unescaped text -->
<div th:utext="${userContent}">Placeholder</div>

<!-- SECURE - escaped text -->
<div th:text="${userContent}">Placeholder</div>
```

### Phase 4: Server-Side Template Injection (SSTI) Review

Examine user input flow into template compilation:

**Vulnerable: User input compiled as template**
```python
# VULNERABLE - user input rendered as Jinja2 template
from flask import Flask, request, render_template_string

@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    template = f"Hello, {name}!"
    return render_template_string(template)
# Attacker input: {{config.items()}} or {{''.__class__.__mro__[1].__subclasses__()}}
```

**Vulnerable: User-controlled template path**
```javascript
// VULNERABLE - user controls which template file to load
app.get('/page/:template', (req, res) => {
  res.render(req.params.template, { user: req.user });
  // Attacker: /page/../../etc/passwd (path traversal)
  // Or: /page/admin-panel (access control bypass)
});
```

**Secure: User data passed as context, never in template string**
```python
# SECURE - user input only in template context
@app.route('/greet')
def greet():
    name = request.args.get('name', 'World')
    return render_template('greet.html', name=name)
```

```html
<!-- greet.html - name is auto-escaped in context -->
<h1>Hello, {{ name }}!</h1>
```

**Vulnerable: Twig SSTI**
```php
// VULNERABLE - user input in Twig template
$template = $twig->createTemplate("Hello, " . $_GET['name']);
echo $template->render([]);
// Attacker: {{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
```

### Phase 5: Template Injection via Partial Names

Review dynamic partial/include names:

**Vulnerable: User-controlled partial name**
```javascript
// VULNERABLE - Handlebars partial from user input
const template = Handlebars.compile('{{> (lookup . "partial_name") }}');
template({ partial_name: userInput, data: pageData });
// Attacker can load arbitrary registered partials
```

**Vulnerable: Dynamic include path in Jinja2**
```python
# VULNERABLE - user-controlled include
@app.route('/page')
def page():
    section = request.args.get('section', 'intro')
    return render_template_string(
        '{% include "sections/' + section + '.html" %}'
    )
# Attacker: section=../../config/database
```

**Secure: Allowlist for dynamic includes**
```python
# SECURE - validate against allowed templates
ALLOWED_SECTIONS = {'intro', 'features', 'pricing', 'contact'}

@app.route('/page')
def page():
    section = request.args.get('section', 'intro')
    if section not in ALLOWED_SECTIONS:
        abort(404)
    return render_template(f'sections/{section}.html')
```

### Phase 6: Context-Aware Encoding Review

Examine encoding appropriateness for the output context:

**Vulnerable: HTML encoding in JavaScript context**
```html
<!-- VULNERABLE - HTML escaping doesn't protect JS context -->
<script>
  var userData = "{{ user_input }}";
  // Auto-escaping converts < to &lt; but doesn't escape quotes or backslashes
  // Input: "; alert(1); // becomes: var userData = ""; alert(1); //";
</script>
```

**Secure: JavaScript-specific encoding**
```html
<!-- SECURE - use JSON serialization for JS context -->
<script>
  var userData = {{ user_input | tojson }};
  // tojson properly escapes for JavaScript context
</script>
```

**Vulnerable: User data in CSS context**
```html
<!-- VULNERABLE - user data in style attribute -->
<div style="background: {{ user_color }}">
  <!-- Input: red; background-image: url(javascript:alert(1)) -->
</div>
```

**Vulnerable: User data in URL context**
```html
<!-- VULNERABLE - user data in href without URL encoding -->
<a href="/search?q={{ search_term }}">Search</a>
<!-- Input: " onclick="alert(1) -->

<!-- SECURE - URL-encode user data in URL context -->
<a href="/search?q={{ search_term | urlencode }}">Search</a>
```

### Phase 7: Custom Filters and Sandbox Review

Review custom template filters and sandbox configuration:

**Vulnerable: Custom filter that bypasses escaping**
```python
# VULNERABLE - custom filter returns Markup (pre-escaped)
@app.template_filter('highlight')
def highlight_filter(text, query):
    highlighted = text.replace(query, f'<mark>{query}</mark>')
    return Markup(highlighted)
# If text contains user input, XSS via Markup wrapping
```

**Secure: Custom filter that preserves escaping**
```python
# SECURE - escape before wrapping in Markup
from markupsafe import Markup, escape

@app.template_filter('highlight')
def highlight_filter(text, query):
    escaped_text = escape(text)
    escaped_query = escape(query)
    highlighted = str(escaped_text).replace(
        str(escaped_query),
        f'<mark>{escaped_query}</mark>'
    )
    return Markup(highlighted)
```

Review Jinja2 SandboxedEnvironment usage:
```python
# For user-provided templates, use SandboxedEnvironment
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
# Restricts access to dangerous attributes and methods
# But verify it's actually used for user-supplied templates
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| User input in template compilation | Critical | `render_template_string(user_input)`, `createTemplate(user_input)` |
| Auto-escaping disabled globally | Critical | `autoescape=False` or equivalent |
| SSTI via string concatenation | Critical | Template string built with user input |
| Raw output of user data | High | `\|safe`, `{!! !!}`, `Html.Raw()`, `th:utext`, `<%- %>` |
| User-controlled template path | High | `render(req.params.template)` |
| HTML encoding in JS context | High | `{{ var }}` inside `<script>` without `tojson` |
| Dynamic partial from user input | Medium | `{{> (lookup . partial)}}` with user-controlled partial |
| Custom filter bypasses escaping | Medium | Filter returns `Markup()` wrapping unescaped user data |
| autoescape off blocks | Medium | `{% autoescape off %}` or `@html.Raw()` sections |
| Missing URL encoding in href | Medium | User data in URL attribute without `urlencode` |

## Constraints

- Auto-escaping is HTML-context only; JavaScript, CSS, and URL contexts need different encoding
- `|safe` and equivalent filters are legitimate for developer-controlled static HTML but never for user input
- SSTI detection requires tracing user input flow to template compilation functions
- Sandbox modes (Jinja2 SandboxedEnvironment) restrict but do not eliminate all SSTI risks
- Each template engine has unique bypass techniques; review engine-specific security documentation
- Template inheritance and macros can propagate unsafe output across template files
- Custom filters must be reviewed individually for escaping behavior
