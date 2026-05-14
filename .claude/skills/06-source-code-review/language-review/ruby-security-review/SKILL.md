---
name: ruby-security-review
description: >
  Review Ruby source code for security vulnerabilities including ERB template injection,
  send/public_send dynamic dispatch, system/exec/backticks command injection, Marshal.load
  deserialization, eval code execution, open-uri SSRF, Rails mass assignment, and YAML.load
  unsafe deserialization.
  Use when reviewing Ruby source code for security vulnerabilities.
---

# Ruby Security Review

## Purpose

Systematically identify security vulnerabilities in Ruby codebases by examining template
injection, dynamic method dispatch, command execution, deserialization, code evaluation,
server-side request forgery, mass assignment, and YAML processing. Covers core Ruby and
Rails framework patterns including ActiveRecord, ActionView, and ActionController.

## Prerequisites

- Access to the target Ruby source code and Gemfile / Gemfile.lock
- Familiarity with Ruby metaprogramming features and security implications
- Understanding of Rails MVC architecture and strong parameters
- Knowledge of the Ruby and Rails versions in use
- Awareness of gem dependency tree for known vulnerable libraries

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all entry points: Rails controller actions, Sinatra routes, Rack middleware, API endpoints
2. Map data flow from `params`, `request.headers`, `cookies`, `session` to processing logic
3. Review `Gemfile.lock` for known CVEs (`bundle audit` output)
4. Check `config/routes.rb` for overly permissive routing or exposed admin paths
5. Note Ruby version (2.x vs 3.x) and Rails version — security defaults change
6. Review `config/environments/production.rb` for security settings
7. Search for `config.force_ssl`, `config.action_dispatch.cookies_serializer` settings

### Phase 2: ERB Template Injection

**Vulnerable: user input in ERB template compilation**
```ruby
# VULNERABLE — user input compiled as ERB template
template = ERB.new(params[:template])
result = template.result(binding) # SSTI — full Ruby execution
# Attacker: <%= system('id') %> or <%= `cat /etc/passwd` %>

# VULNERABLE — render inline with user input
render inline: params[:content] # ERB by default — SSTI

# VULNERABLE — render with user-controlled template name
render params[:template_name] # can render arbitrary templates
```

**Secure alternatives:**
```ruby
# SECURE — render static template with variables
render 'templates/greeting', locals: { name: params[:name] }

# SECURE — use Liquid or Mustache for user-editable templates
template = Liquid::Template.parse(user_template)
output = template.render('name' => params[:name]) # sandboxed

# SECURE — never pass user input to ERB.new or render inline
```

### Phase 3: Dynamic Dispatch via send and public_send

**Vulnerable: user-controlled method names**
```ruby
# VULNERABLE — send with user-controlled method name
method_name = params[:action]
object.send(method_name, params[:value]) # can call private methods
# Attacker: action=system&value=id → calls system('id')

# VULNERABLE — public_send still allows any public method
object.public_send(params[:method], params[:arg])
# Attacker: method=eval&arg=system('id')

# VULNERABLE — constantize with user input
klass = params[:type].constantize # loads arbitrary class
obj = klass.new(params[:data])
# Attacker: type=Kernel → access to system-level methods

# VULNERABLE — method_missing with user-controlled names
def method_missing(name, *args)
  @data.send(name, *args) # forwards arbitrary method calls
end
```

**Secure alternatives:**
```ruby
# SECURE — allowlist of permitted methods
ALLOWED_METHODS = %w[show index search].freeze
method_name = params[:action]
if ALLOWED_METHODS.include?(method_name)
  object.public_send(method_name, params[:value])
end

# SECURE — allowlist for constantize
ALLOWED_CLASSES = %w[UserSerializer OrderSerializer].freeze
if ALLOWED_CLASSES.include?(params[:type])
  klass = params[:type].constantize
end

# SECURE — use case/when instead of dynamic dispatch
case params[:action]
when 'show' then show(params[:value])
when 'index' then index(params[:value])
end
```

### Phase 4: Command Injection

**Vulnerable: shell command execution with user input**
```ruby
# VULNERABLE — system with string interpolation
system("ping -c 1 #{params[:host]}") # shell injection
# Attacker: host=;id or host=$(cat /etc/passwd)

# VULNERABLE — exec
exec("convert #{filename} output.png")

# VULNERABLE — backticks
output = `nslookup #{params[:domain]}`

# VULNERABLE — %x() syntax
result = %x(whois #{params[:domain]})

# VULNERABLE — IO.popen with string
IO.popen("grep #{params[:term]} /var/log/app.log")

# VULNERABLE — Open3 with string command
Open3.capture3("curl #{params[:url]}")
```

**Secure alternatives:**
```ruby
# SECURE — system with array arguments (no shell)
system('ping', '-c', '1', params[:host])

# SECURE — Open3 with array arguments
stdout, stderr, status = Open3.capture3('nslookup', params[:domain])

# SECURE — Shellwords.escape
require 'shellwords'
system("ping -c 1 #{Shellwords.escape(params[:host])}")

# SECURE — input validation
raise ArgumentError unless params[:host].match?(/\A[a-zA-Z0-9.\-]+\z/)
system('ping', '-c', '1', params[:host])
```

### Phase 5: Deserialization via Marshal.load and YAML.load

**Vulnerable: Marshal.load with untrusted data**
```ruby
# VULNERABLE — Marshal.load deserializes arbitrary Ruby objects
data = Marshal.load(cookies[:session_data]) # RCE via gadget chain

# VULNERABLE — Marshal in Rails cookie store (older versions)
# If secret_key_base is leaked, attacker crafts malicious serialized cookie

# VULNERABLE — Marshal.load from user-uploaded file
data = Marshal.load(File.read(uploaded_file.path))
```

**Vulnerable: YAML.load with untrusted data**
```ruby
# VULNERABLE — YAML.load evaluates Ruby objects
data = YAML.load(params[:config]) # RCE
# Attacker payload:
# --- !ruby/object:Gem::Installer
# i: x
# --- !ruby/object:Gem::SpecFetcher
# i: y

# VULNERABLE — YAML.load from user-uploaded file
config = YAML.load(File.read(uploaded_config))
```

**Secure alternatives:**
```ruby
# SECURE — use JSON instead of Marshal
data = JSON.parse(request.body.read)

# SECURE — YAML.safe_load (Ruby 2.5+)
config = YAML.safe_load(params[:config]) # only basic types

# SECURE — YAML.safe_load with permitted classes
config = YAML.safe_load(
  params[:config],
  permitted_classes: [Date, Time, Symbol]
)

# SECURE — use JSON serializer for Rails cookies
# config/initializers/cookies_serializer.rb
Rails.application.config.action_dispatch.cookies_serializer = :json
```

### Phase 6: SSRF via open-uri and HTTP Libraries

**Vulnerable patterns:**
```ruby
# VULNERABLE — open-uri with user URL
require 'open-uri'
content = URI.open(params[:url]).read # SSRF to internal services
# Attacker: url=http://169.254.169.254/latest/meta-data/

# VULNERABLE — Net::HTTP with user-controlled URL
uri = URI.parse(params[:webhook_url])
response = Net::HTTP.get(uri) # SSRF

# VULNERABLE — RestClient with user URL
response = RestClient.get(params[:api_url])

# VULNERABLE — Faraday with user URL
conn = Faraday.new(url: params[:base_url])
response = conn.get('/endpoint')
```

**Secure alternatives:**
```ruby
# SECURE — validate URL scheme and host
uri = URI.parse(params[:url])
allowed_hosts = ['api.example.com', 'cdn.example.com']
unless %w[http https].include?(uri.scheme) && allowed_hosts.include?(uri.host)
  raise SecurityError, 'URL not allowed'
end
response = Net::HTTP.get(uri)

# SECURE — use ssrf_filter gem
require 'ssrf_filter'
response = SsrfFilter.get(params[:url]) # blocks internal IPs

# SECURE — resolve DNS and check IP range before request
ip = Resolv.getaddress(uri.host)
raise SecurityError if IPAddr.new('10.0.0.0/8').include?(ip)
```

### Phase 7: Rails Mass Assignment

**Vulnerable: unprotected mass assignment**
```ruby
# VULNERABLE — direct params assignment (Rails 3 and below without attr_accessible)
User.new(params[:user]) # sets any attribute including is_admin

# VULNERABLE — permit! allows all parameters
User.create(params.require(:user).permit!)

# VULNERABLE — incorrect strong parameters (too permissive)
params.require(:user).permit(:name, :email, :role, :is_admin)

# VULNERABLE — update_attributes with unsanitized params
@user.update(params[:user]) # without strong parameters
```

**Secure alternatives:**
```ruby
# SECURE — strong parameters with explicit allowlist
def user_params
  params.require(:user).permit(:name, :email, :password)
end
User.create(user_params)

# SECURE — separate parameter sets for different roles
def admin_user_params
  params.require(:user).permit(:name, :email, :role, :is_admin)
end

def regular_user_params
  params.require(:user).permit(:name, :email)
end

# SECURE — model-level attribute protection
class User < ApplicationRecord
  attr_readonly :role # cannot be changed after creation
end
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Template Injection     | `ERB.new(user_input)`, `render inline:`    | Static templates with variables, Liquid     |
| Dynamic Dispatch       | `object.send(params[:method])`             | Method allowlist, case/when                 |
| Command Injection      | `system("cmd #{input}")`, backticks        | `system('cmd', arg)`, `Shellwords.escape`   |
| Marshal Deserialization| `Marshal.load(untrusted)`                  | JSON parsing, signed data verification      |
| YAML Deserialization   | `YAML.load(untrusted)`                     | `YAML.safe_load()` with permitted classes   |
| SSRF                   | `URI.open(params[:url])`                   | Host allowlist, `ssrf_filter` gem           |
| Mass Assignment        | `User.new(params[:user])`, `permit!`       | Strong parameters with explicit allowlist   |
| Eval                   | `eval(user_input)`                         | Data-driven logic, safe parsers             |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Ruby's metaprogramming makes static analysis harder — grep for `send`, `eval`, `constantize`
- Rails version significantly impacts security defaults (especially mass assignment pre-Rails 4)
- Gem dependency vulnerabilities require `bundle audit` or `bundler-audit` gem
- YAML.load behavior changed in Ruby 3.1+ (uses safe_load by default with Psych 4)
- ActiveRecord is safe by default for parameterized queries — focus on `.where("string #{x}")`
- Rails cookie serializer default changed from Marshal to JSON in Rails 7 — check older apps
