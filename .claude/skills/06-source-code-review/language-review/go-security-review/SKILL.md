---
name: go-security-review
description: >
  Review Go source code for security vulnerabilities including text/template vs html/template
  injection, os/exec command injection, sql.Query string concatenation, filepath.Join
  path traversal, goroutine data races, unsafe pointer manipulation, net/http SSRF,
  and crypto/rand vs math/rand misuse.
  Use when reviewing Go source code for security vulnerabilities.
---

# Go Security Review

## Purpose

Systematically identify security vulnerabilities in Go codebases by examining template
rendering, command execution, SQL query construction, file path handling, concurrency
issues, unsafe memory access, HTTP request handling, and cryptographic random number
generation. Go's strong type system prevents some bug classes but introduces unique
risks through its standard library choices and concurrency model.

## Prerequisites

- Access to the target Go source code and `go.mod` / `go.sum`
- Familiarity with Go standard library packages (os/exec, net/http, database/sql)
- Understanding of Go's concurrency model (goroutines, channels, mutexes)
- Knowledge of the Go version in use and module dependencies
- Awareness of Go-specific security tools (govulncheck, gosec, staticcheck)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all entry points: HTTP handlers, gRPC services, CLI argument parsing, message consumers
2. Map data flow from `r.URL.Query()`, `r.FormValue()`, `r.Body`, `r.Header` to processing logic
3. Run `govulncheck` against `go.mod` to identify known vulnerable dependencies
4. Review `go.mod` for outdated dependencies and indirect dependency risks
5. Check for `go:generate` directives that may execute arbitrary commands
6. Note Go version — newer versions have improved TLS defaults and security fixes
7. Search for `//go:nosplit`, `//go:noescape`, and `//go:linkname` compiler directives

### Phase 2: Template Injection (text/template vs html/template)

**Vulnerable: text/template does not escape output**
```go
// VULNERABLE — text/template does NOT auto-escape HTML
import "text/template"

tmpl := template.Must(template.New("page").Parse(
    `<h1>Hello {{.Name}}</h1>`))
tmpl.Execute(w, data) // XSS if data.Name contains <script>

// VULNERABLE — user-controlled template string
userTemplate := r.FormValue("template")
tmpl, _ := template.New("custom").Parse(userTemplate) // SSTI
tmpl.Execute(w, data)
// Attacker: {{.SecretField}} or {{printf "%v" .}}

// VULNERABLE — html/template with user-controlled template definition
import "html/template"
tmpl, _ := htmltemplate.New("x").Parse(r.FormValue("t"))
tmpl.Execute(w, sensitiveData) // data exfiltration
```

**Secure alternatives:**
```go
// SECURE — use html/template for HTML output (auto-escapes)
import "html/template"

tmpl := template.Must(template.New("page").Parse(
    `<h1>Hello {{.Name}}</h1>`))
tmpl.Execute(w, data) // HTML-escaped automatically

// SECURE — never compile user input as template
// Pass user data as template context variables only
tmpl := template.Must(template.ParseFiles("templates/page.html"))
tmpl.Execute(w, map[string]string{"name": userInput})

// SECURE — restrict template context to safe fields
type SafeView struct {
    Name  string
    Email string
    // No sensitive fields exposed
}
```

### Phase 3: Command Injection via os/exec

**Vulnerable patterns:**
```go
// VULNERABLE — shell execution with user input
cmd := exec.Command("sh", "-c", "ping -c 1 " + userInput)
output, _ := cmd.Output() // command injection

// VULNERABLE — string concatenation in command
cmd := exec.Command("bash", "-c", fmt.Sprintf("grep %s /var/log/app.log", term))

// VULNERABLE — user-controlled executable path
cmd := exec.Command(r.FormValue("tool"), "arg1", "arg2")
cmd.Run() // attacker chooses which binary to execute

// VULNERABLE — environment variable injection
cmd := exec.Command("myapp")
cmd.Env = append(os.Environ(), "LD_PRELOAD=" + userInput)
```

**Secure alternatives:**
```go
// SECURE — pass arguments as separate array elements (no shell)
cmd := exec.Command("ping", "-c", "1", userInput)
output, _ := cmd.Output() // each argument is a separate token

// SECURE — validate input before use
if !regexp.MustCompile(`^[a-zA-Z0-9.\-]+$`).MatchString(hostname) {
    http.Error(w, "Invalid hostname", http.StatusBadRequest)
    return
}
cmd := exec.Command("ping", "-c", "1", hostname)

// SECURE — use Go libraries instead of shell commands
addrs, err := net.LookupHost(hostname) // DNS lookup in Go

// SECURE — allowlist for executable path
allowedTools := map[string]string{
    "ping": "/usr/bin/ping",
    "dig":  "/usr/bin/dig",
}
toolPath, ok := allowedTools[r.FormValue("tool")]
if !ok {
    http.Error(w, "Unknown tool", http.StatusBadRequest)
    return
}
cmd := exec.Command(toolPath, args...)
```

### Phase 4: SQL Injection via String Concatenation

**Vulnerable patterns:**
```go
// VULNERABLE — string concatenation in SQL
query := "SELECT * FROM users WHERE name = '" + username + "'"
rows, _ := db.Query(query) // SQL injection

// VULNERABLE — fmt.Sprintf in SQL
query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID)
rows, _ := db.Query(query)

// VULNERABLE — string builder for SQL
var sb strings.Builder
sb.WriteString("SELECT * FROM users WHERE role = '")
sb.WriteString(role)
sb.WriteString("'")
rows, _ := db.Query(sb.String())
```

**Secure alternatives:**
```go
// SECURE — parameterized query with placeholder
rows, err := db.Query("SELECT * FROM users WHERE name = $1", username)

// SECURE — MySQL-style placeholder
rows, err := db.Query("SELECT * FROM users WHERE name = ?", username)

// SECURE — use sqlx for named parameters
query := "SELECT * FROM users WHERE name = :name AND role = :role"
rows, err := sqlx.NamedQuery(db, query, map[string]interface{}{
    "name": username,
    "role": role,
})

// SECURE — use query builder (squirrel, goqu)
query, args, _ := sq.Select("*").From("users").
    Where(sq.Eq{"name": username}).ToSql()
rows, err := db.Query(query, args...)
```

### Phase 5: Path Traversal via filepath.Join

**Vulnerable patterns:**
```go
// VULNERABLE — filepath.Join does NOT prevent traversal
userFile := r.FormValue("file")
path := filepath.Join("/var/data", userFile)
// Attacker: file=../../etc/passwd → /etc/passwd (Join resolves ..)

data, _ := os.ReadFile(path) // reads arbitrary file

// VULNERABLE — serving user-controlled paths
http.ServeFile(w, r, filepath.Join("static", r.URL.Path))
// Attacker: GET /../../etc/passwd

// VULNERABLE — file write with user path
destPath := filepath.Join(uploadDir, r.FormValue("filename"))
os.WriteFile(destPath, content, 0644) // writes to arbitrary location
```

**Secure alternatives:**
```go
// SECURE — validate resolved path is within base directory
basePath := "/var/data"
userFile := r.FormValue("file")
absPath, err := filepath.Abs(filepath.Join(basePath, userFile))
if err != nil || !strings.HasPrefix(absPath, basePath+string(os.PathSeparator)) {
    http.Error(w, "Invalid path", http.StatusBadRequest)
    return
}
data, _ := os.ReadFile(absPath)

// SECURE — strip path separators from filename
filename := filepath.Base(r.FormValue("filename")) // removes directory components
destPath := filepath.Join(uploadDir, filename)

// SECURE — use http.FileServer with http.Dir (restricts to directory)
fs := http.FileServer(http.Dir("./static"))
http.Handle("/static/", http.StripPrefix("/static/", fs))
```

### Phase 6: Goroutine Data Races and Concurrency Issues

**Vulnerable: unsynchronized shared state**
```go
// VULNERABLE — data race on shared map
var sessions = make(map[string]*Session)

func HandleRequest(w http.ResponseWriter, r *http.Request) {
    token := r.Header.Get("Authorization")
    sessions[token] = &Session{User: "alice"} // concurrent map write = crash
}

// VULNERABLE — race on shared variable
var requestCount int
func Handler(w http.ResponseWriter, r *http.Request) {
    requestCount++ // data race — not atomic
}

// VULNERABLE — race condition in check-then-act
if _, exists := cache[key]; !exists {
    cache[key] = expensiveCompute() // another goroutine may have set it
}
```

**Secure alternatives:**
```go
// SECURE — use sync.RWMutex for map access
var (
    sessions = make(map[string]*Session)
    mu       sync.RWMutex
)
func HandleRequest(w http.ResponseWriter, r *http.Request) {
    mu.Lock()
    sessions[token] = &Session{User: "alice"}
    mu.Unlock()
}

// SECURE — use sync.Map for concurrent access
var sessions sync.Map
sessions.Store(token, &Session{User: "alice"})

// SECURE — use atomic operations for counters
var requestCount int64
atomic.AddInt64(&requestCount, 1)

// Use -race flag during testing: go test -race ./...
```

### Phase 7: unsafe Package, SSRF, and Crypto Misuse

**unsafe pointer manipulation:**
```go
// VULNERABLE — unsafe.Pointer bypasses type safety
import "unsafe"

type Secret struct { key [32]byte }
func leak(s *Secret) []byte {
    return (*[32]byte)(unsafe.Pointer(s))[:] // exposes internal memory
}

// Review ALL uses of unsafe.Pointer — each is a potential memory safety violation
```

**SSRF via net/http:**
```go
// VULNERABLE — HTTP request to user-controlled URL
resp, _ := http.Get(r.FormValue("url")) // SSRF
// Attacker: url=http://169.254.169.254/latest/meta-data/

// SECURE — validate URL before requesting
u, err := url.Parse(r.FormValue("url"))
if err != nil || (u.Scheme != "https") {
    http.Error(w, "Invalid URL", 400)
    return
}
allowedHosts := map[string]bool{"api.example.com": true}
if !allowedHosts[u.Host] {
    http.Error(w, "Host not allowed", 403)
    return
}
```

**crypto/rand vs math/rand:**
```go
// VULNERABLE — math/rand is predictable (not cryptographically secure)
import "math/rand"
token := fmt.Sprintf("%x", rand.Int63()) // predictable token

// SECURE — use crypto/rand for security-sensitive values
import "crypto/rand"
b := make([]byte, 32)
crypto_rand.Read(b)
token := hex.EncodeToString(b)
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Template Injection     | `text/template` for HTML, user templates   | `html/template`, static template files      |
| Command Injection      | `exec.Command("sh", "-c", input)`          | `exec.Command("bin", arg)`, separate args   |
| SQL Injection          | `fmt.Sprintf` in SQL query strings         | `db.Query("... $1", param)`, query builders |
| Path Traversal         | `filepath.Join(base, userInput)`           | Validate `filepath.Abs` prefix, `filepath.Base` |
| Data Races             | Unsynchronized goroutine map/var access    | `sync.Mutex`, `sync.Map`, `atomic`         |
| Unsafe Memory          | `unsafe.Pointer` type casting              | Safe type assertions, generics              |
| SSRF                   | `http.Get(userURL)`                        | URL allowlist, scheme/host validation       |
| Weak Randomness        | `math/rand` for tokens/secrets             | `crypto/rand` for all security values       |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Go's type system prevents many memory corruption bugs but `unsafe` bypasses all guarantees
- `filepath.Join` resolving `..` is by design — it is NOT a security boundary
- Data races in Go can cause crashes (concurrent map write) or subtle logic bugs
- Use `go vet`, `staticcheck`, and `gosec` to complement manual review
- Go modules with `replace` directives may pull code from unexpected sources
- CGo code inherits all C vulnerability classes — review separately
- Go 1.22+ has improved `math/rand` seeding but still not cryptographic
