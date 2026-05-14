---
name: rails-security-review
description: "Rails security review: strong_parameters bypass, render inline SSTI, html_safe/raw XSS, where/find_by SQL injection, permit! mass assignment, CSRF protect_from_forgery skip, session/cookie store secrets, Active Storage misconfig. Use when reviewing Ruby on Rails source code for security vulnerabilities."
---

# Rails Security Review

## Purpose

Identify security vulnerabilities specific to Ruby on Rails applications by examining code patterns around parameter handling, template rendering, database queries, mass assignment, CSRF protection, session management, and file storage. Rails provides strong defaults, but developers frequently override or bypass them, creating exploitable gaps.

## Prerequisites

- Access to the full Rails application source including models, controllers, views, initializers, and routes
- Familiarity with Rails conventions: MVC structure, Active Record, Action Pack, Action View
- Understanding of strong parameters, CSRF tokens, Active Record query interface, and ERB/Haml templating
- Ruby environment matching the target application's Ruby and Rails version

## Core Workflow

### Phase 1 -- Map Application Attack Surface

Enumerate all entry points and security-relevant configuration.

1. Review `config/routes.rb` for all route definitions, including resourceful routes, custom routes, and namespace scoping
2. List all controllers and their public actions (these are HTTP-accessible endpoints)
3. Identify `before_action` and `skip_before_action` filters across all controllers
4. Review `config/application.rb` and environment-specific configs for security settings
5. Catalog gems in `Gemfile` that handle security: devise, pundit, cancancan, rack-cors, doorkeeper
6. Check `config/initializers/` for security-relevant configuration overrides

### Phase 2 -- Strong Parameters Bypass and Mass Assignment

Audit parameter handling for mass assignment vulnerabilities.

**VULNERABLE -- permit! allows all parameters:**
```ruby
class UsersController < ApplicationController
  def update
    @user = User.find(params[:id])
    @user.update(params[:user].permit!)
    redirect_to @user
  end
end
```

**VULNERABLE -- overly broad permit list:**
```ruby
def user_params
  params.require(:user).permit(:name, :email, :role, :is_admin)
end
```

**SECURE -- minimal permit with role-based allowlisting:**
```ruby
def user_params
  permitted = [:name, :email, :avatar]
  permitted += [:role, :is_admin] if current_user.admin?
  params.require(:user).permit(*permitted)
end
```

Check for:
- `params.permit!` or `params[:x].permit!` anywhere in controllers or service objects
- Admin-only attributes (role, is_admin, verified) included in permit lists accessible to regular users
- `assign_attributes`, `update_attributes`, `update` called with raw `params` hash
- Nested attributes (`accepts_nested_attributes_for`) permitting destruction or foreign keys

### Phase 3 -- Template Injection and XSS via html_safe/raw

Audit views and controllers for cross-site scripting and server-side template injection.

**VULNERABLE -- render inline with user input (SSTI):**
```ruby
class PagesController < ApplicationController
  def preview
    render inline: params[:template]
  end
end
```

**VULNERABLE -- html_safe on user-controlled content:**
```erb
<%= @user.bio.html_safe %>
<%= raw @comment.body %>
<%= content_tag(:div, @post.content.html_safe) %>
```

**SECURE -- use sanitize helper for user HTML:**
```erb
<%= sanitize @user.bio, tags: %w[b i em strong p br], attributes: %w[class] %>
<%= @comment.body %>  <%# Auto-escaped by default %>
```

Check for:
- `render inline:` with any user-controlled data
- `.html_safe` called on model attributes or user input
- `raw()` helper wrapping user-controlled strings
- `<%== expression %>` syntax (outputs without escaping in some template engines)
- `content_tag` or `tag` helpers with unescaped attribute values
- Custom helper methods that return `.html_safe` strings built from user input
- `sanitize` with overly permissive tags/attributes allowing event handlers

### Phase 4 -- SQL Injection in Active Record

Audit database queries for injection via string interpolation in query methods.

**VULNERABLE -- string interpolation in where clause:**
```ruby
User.where("name = '#{params[:name]}'")
User.where("role = '#{role}' AND active = true")
User.find_by("email = '#{params[:email]}'")
User.order("#{params[:sort]} #{params[:direction]}")
```

**SECURE -- parameterized queries:**
```ruby
User.where(name: params[:name])
User.where('name = ?', params[:name])
User.where('role = :role AND active = true', role: role)
User.order(Arel.sql('name ASC'))  # Only with validated input
```

Check for:
- String interpolation (`#{}`) inside `where()`, `find_by()`, `order()`, `group()`, `having()`, `pluck()`, `select()`, `joins()`
- `connection.execute()` or `ActiveRecord::Base.connection.exec_query()` with interpolated SQL
- `Arel.sql()` wrapping user-controlled strings
- Dynamic column names: `User.order(params[:sort_by])` -- order accepts raw SQL
- `sanitize_sql_array` used incorrectly or bypassed

### Phase 5 -- CSRF Protection Bypass

Audit controllers for CSRF protection gaps.

**VULNERABLE -- skipping CSRF for web-facing actions:**
```ruby
class PaymentsController < ApplicationController
  skip_before_action :verify_authenticity_token
  
  def create
    Payment.create!(amount: params[:amount], user: current_user)
  end
end
```

**VULNERABLE -- null session strategy hiding the problem:**
```ruby
class ApplicationController < ActionController::Base
  protect_from_forgery with: :null_session
  # Silently nullifies session instead of raising -- attacker gets action executed
end
```

**SECURE -- exception strategy with API token for non-browser clients:**
```ruby
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
end

class ApiController < ActionController::Base
  skip_before_action :verify_authenticity_token
  before_action :authenticate_api_token
end
```

Check for:
- `skip_before_action :verify_authenticity_token` on controllers serving browser requests
- `protect_from_forgery with: :null_session` on non-API controllers
- Missing `protect_from_forgery` in controllers that don't inherit from `ApplicationController`
- State-changing actions (create, update, destroy) accessible via GET requests in routes
- CSRF token not included in JavaScript-initiated requests (missing `X-CSRF-Token` header handling)

### Phase 6 -- Session and Cookie Store Security

Audit session configuration and secret management.

**VULNERABLE -- weak or exposed secret_key_base:**
```ruby
# config/secrets.yml committed to repo
production:
  secret_key_base: 3b7cd727ee24e8444053437c36cc665439e...

# or hardcoded in initializer
Rails.application.config.secret_key_base = 'hardcoded_value'
```

**SECURE -- secret from environment variable:**
```ruby
# config/credentials.yml.enc (encrypted, key not in repo)
# or
Rails.application.config.secret_key_base = ENV.fetch('SECRET_KEY_BASE')
```

Check for:
- `secret_key_base` hardcoded in source files or committed `secrets.yml`
- `config/master.key` or `config/credentials.yml.enc` committed to the repository
- Cookie store (default) used for sessions containing sensitive data beyond user ID
- Missing `secure: true` on session cookies in production
- Session expiration not configured (`expire_after` option)
- `cookies.permanent` storing sensitive tokens

### Phase 7 -- Active Storage Misconfiguration

Audit file upload and storage for access control and content type issues.

**VULNERABLE -- public access to all uploads:**
```ruby
# config/storage.yml
amazon:
  service: S3
  bucket: my-app-uploads
  public: true  # All uploads publicly accessible

# No authorization check on blob access
class DocumentsController < ApplicationController
  def show
    redirect_to @document.file.url
  end
end
```

**SECURE -- private storage with authorized access:**
```ruby
# config/storage.yml
amazon:
  service: S3
  bucket: my-app-uploads
  public: false

class DocumentsController < ApplicationController
  before_action :authenticate_user!
  
  def show
    @document = current_user.documents.find(params[:id])
    redirect_to @document.file.url(expires_in: 5.minutes)
  end
end
```

Check for:
- `public: true` in storage configuration for sensitive file types
- Missing authorization on Active Storage blob/representation URLs
- No content type validation on uploads (`has_one_attached :file` with no validation)
- Direct disk service in production exposing files via predictable URLs
- Missing `content_disposition: :attachment` for downloadable files (inline rendering risks)
- Polymorphic blob routes accessible without authentication (`/rails/active_storage/blobs/`)

## Quick Reference

| Vulnerability Class | Code Pattern to Search | Severity |
|---|---|---|
| Mass assignment | `permit!`, admin attrs in permit | Critical |
| SSTI | `render inline:` with params | Critical |
| SQL injection | `where("...#{...}")`, `order(params)` | Critical |
| XSS | `.html_safe`, `raw()` on user input | High |
| CSRF bypass | `skip_before_action :verify_authenticity_token` | High |
| Secret exposure | `secret_key_base` in source/committed files | Critical |
| Active Storage auth | Public blobs without access control | High |
| Session config | Missing secure/httponly cookie flags | Medium |
| Null session CSRF | `protect_from_forgery with: :null_session` | Medium |
| Nested attributes | `accepts_nested_attributes_for` with broad permit | High |

## Constraints

- This skill covers Rails-specific patterns; general Ruby security issues require separate review
- Rails version differences matter significantly (Rails 5 vs 6 vs 7 have different defaults)
- Verify findings against the exact Rails version in `Gemfile.lock`
- Gem-specific security (Devise, Pundit) requires reviewing gem configuration independently
- Do not assume Rails defaults are unchanged -- always check initializers for overrides
- API-only applications (`ActionController::API`) have different default protections than full Rails apps
