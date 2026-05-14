---
name: laravel-security-review
description: >
  Review Laravel source code for security vulnerabilities including Eloquent whereRaw/DB::raw
  SQL injection, Blade {!! !!} unescaped output XSS, .env file exposure, route model
  binding abuse, Gate/Policy bypass, queue job injection, and mass assignment with
  $guarded vs $fillable misconfiguration.
  Use when reviewing Laravel source code for security vulnerabilities.
---

# Laravel Security Review

## Purpose

Systematically identify security vulnerabilities in Laravel applications by examining Eloquent
query construction, Blade template rendering, environment file handling, route model binding,
authorization gates and policies, queue job processing, and mass assignment configuration.
Laravel provides strong security defaults, but specific patterns and misconfigurations bypass
these protections.

## Prerequisites

- Access to the target Laravel source code, `composer.json`, and `.env` files
- Familiarity with Laravel MVC architecture, Eloquent ORM, and Blade templating
- Understanding of Laravel's authentication and authorization systems
- Knowledge of the Laravel version (8.x, 9.x, 10.x, 11.x) — security features evolve
- Awareness of the queue driver and job processing configuration

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all routes in `routes/web.php`, `routes/api.php`, and any custom route files
2. Map controller actions, their middleware assignments, and HTTP method constraints
3. Review `composer.json` for known vulnerable dependencies (`composer audit`)
4. Check `.env` file location, permissions, and contents for sensitive values
5. Catalog all middleware in `app/Http/Kernel.php` or `bootstrap/app.php` (Laravel 11+)
6. Search for `DB::raw()`, `whereRaw()`, `{!! !!}`, `$guarded`, `$fillable` patterns
7. Note Laravel version and PHP version — security defaults change between major releases

### Phase 2: SQL Injection via Eloquent Raw Expressions

Eloquent ORM parameterizes queries by default, but raw methods accept unescaped SQL.

**Vulnerable: DB::raw, whereRaw, selectRaw with user input**
```php
// VULNERABLE — whereRaw with string interpolation
$users = User::whereRaw("name = '$name'")->get(); // SQL injection
// Attacker: name = ' OR 1=1 --

// VULNERABLE — DB::raw in select
$products = Product::select(DB::raw("*, $userColumn as alias"))->get(); // SQLi

// VULNERABLE — orderByRaw with user input
$items = Item::orderByRaw($request->input('sort'))->get(); // SQL injection
// Attacker: sort = (SELECT password FROM users LIMIT 1)

// VULNERABLE — havingRaw with user input
$stats = Order::groupBy('status')
    ->havingRaw("COUNT(*) > {$request->input('min_count')}") // SQLi
    ->get();

// VULNERABLE — DB::statement with string concatenation
DB::statement("ALTER TABLE {$request->input('table')} ADD COLUMN test VARCHAR(255)");

// VULNERABLE — raw query via DB facade
$results = DB::select("SELECT * FROM users WHERE email = '" . $email . "'");
```

**Secure alternatives:**
```php
// SECURE — Eloquent query builder (parameterized automatically)
$users = User::where('name', $name)->get();

// SECURE — whereRaw with parameter binding
$users = User::whereRaw('name = ?', [$name])->get();

// SECURE — selectRaw with bindings
$products = Product::selectRaw('*, ? as alias', [$userColumn])->get();

// SECURE — orderByRaw with allowlist
$allowedSorts = ['name', 'price', 'created_at', 'name desc', 'price asc'];
$sort = in_array($request->input('sort'), $allowedSorts) ? $request->input('sort') : 'name';
$items = Item::orderByRaw($sort)->get();

// SECURE — DB::select with parameter binding
$results = DB::select('SELECT * FROM users WHERE email = ?', [$email]);

// SECURE — Eloquent query builder for dynamic columns
$column = in_array($request->input('column'), ['name', 'email']) ? $request->input('column') : 'name';
$users = User::orderBy($column)->get();
```

### Phase 3: Blade Template XSS via {!! !!}

Blade's `{{ }}` syntax auto-escapes output. The `{!! !!}` syntax renders raw HTML.

**Vulnerable: unescaped output with user data**
```php
{{-- VULNERABLE — {!! !!} with user input --}}
<div>{!! $user->bio !!}</div>
{{-- XSS if bio = '<script>alert(document.cookie)</script>' --}}

{{-- VULNERABLE — unescaped rich text editor output --}}
<article>{!! $post->content !!}</article>

{{-- VULNERABLE — HTML from API response --}}
<div>{!! $apiResponse['html'] !!}</div>

{{-- VULNERABLE — @php with echo --}}
@php echo $userInput; @endphp

{{-- VULNERABLE — markdown rendered without sanitization --}}
<div>{!! Str::markdown($user->description) !!}</div>
{{-- Str::markdown may not strip all dangerous HTML --}}

{{-- VULNERABLE — inline JavaScript with unescaped data --}}
<script>
    var userData = {!! json_encode($user) !!};
    // If $user contains HTML entities, they may be decoded in JS context
</script>
```

**Secure alternatives:**
```php
{{-- SECURE — use {{ }} for auto-escaped output (default) --}}
<div>{{ $user->bio }}</div>

{{-- SECURE — sanitize HTML before unescaped rendering --}}
{{-- In controller: --}}
use HTMLPurifier;
$purifier = new HTMLPurifier();
$cleanHtml = $purifier->purify($user->bio);

{{-- In blade: --}}
<div>{!! $cleanHtml !!}</div>

{{-- SECURE — strip_tags for basic sanitization --}}
<div>{!! strip_tags($user->bio, '<b><i><em><strong><a><p><br>') !!}</div>

{{-- SECURE — @js directive for JavaScript context (Laravel 9+) --}}
<script>
    var userData = @js($user);
    // Properly JSON-encoded and escaped for JS context
</script>

{{-- SECURE — use Markdown with HTML stripping --}}
<div>{!! Str::markdown($user->description, [
    'html_input' => 'strip',
    'allow_unsafe_links' => false,
]) !!}</div>
```

### Phase 4: .env File Exposure

**Vulnerable: .env accessible or secrets leaked**
```php
// VULNERABLE — .env accessible if web root is /var/www/html instead of /public
// VULNERABLE — .env committed to git (secrets in repo history)
// VULNERABLE — APP_DEBUG=true exposes credentials in stack traces
// VULNERABLE — .env.example with real secrets, config:cache with wrong env
// VULNERABLE — TELESCOPE_ENABLED=true in production (exposes all requests/queries)
```

**Secure alternatives:**
```php
// SECURE — web server serves only /public directory
// nginx: root /var/www/html/public;
// nginx: location ~ /\.env { deny all; }

// SECURE — .env in .gitignore, APP_DEBUG=false in production
// SECURE — disable Telescope or gate it to admin users
Gate::define('viewTelescope', function ($user) {
    return in_array($user->email, ['admin@example.com']);
});
```

### Phase 5: Route Model Binding Abuse

**Vulnerable: implicit binding without authorization**
```php
// VULNERABLE — route model binding without ownership check
// routes/web.php
Route::get('/invoices/{invoice}', [InvoiceController::class, 'show']);

// InvoiceController.php
public function show(Invoice $invoice) {
    return view('invoices.show', compact('invoice'));
    // Any authenticated user can view ANY invoice by ID
    // GET /invoices/1, /invoices/2, ... (IDOR)
}

// VULNERABLE — route model binding with eager loading sensitive relations
public function show(User $user) {
    $user->load('creditCards', 'socialSecurityNumber'); // loads sensitive data
    return response()->json($user); // all relations serialized to JSON
}

// VULNERABLE — custom route key without scope
// User model: public function getRouteKeyName() { return 'uuid'; }
// But the UUID is sequential/guessable → still enumerable

// VULNERABLE — soft-deleted records accessible
public function show(Invoice $invoice) {
    // By default, route model binding excludes soft-deleted
    // But if withTrashed() scope is applied globally, deleted records are accessible
}
```

**Secure alternatives:**
```php
// SECURE — authorize access in controller
public function show(Invoice $invoice) {
    $this->authorize('view', $invoice); // calls InvoicePolicy@view
    return view('invoices.show', compact('invoice'));
}

// SECURE — scope binding to parent
// routes/web.php
Route::get('/users/{user}/invoices/{invoice}', [InvoiceController::class, 'show'])
    ->scopeBindings(); // invoice must belong to user

// SECURE — control JSON serialization
// Invoice model:
protected $hidden = ['internal_notes', 'cost_price', 'supplier_id'];
// Or use API Resources:
class InvoiceResource extends JsonResource {
    public function toArray($request) {
        return [
            'id' => $this->id,
            'total' => $this->total,
            'date' => $this->created_at->format('Y-m-d'),
        ];
    }
}

// SECURE — use UUIDs that are truly random
use Illuminate\Support\Str;
$invoice->uuid = Str::uuid(); // v4 UUID — not sequential
```

### Phase 6: Gate/Policy Authorization Bypass

**Vulnerable: missing or flawed authorization**
```php
// VULNERABLE — no authorization check
public function destroy(Post $post) {
    $post->delete(); // any authenticated user can delete any post
}

// VULNERABLE — before() bypasses all checks without returning null
public function before(User $user, string $ability) {
    if ($user->is_admin) return true; // bypasses ALL policies
    // Missing: return null to fall through
}

// VULNERABLE — inverted Gate logic
Gate::define('update-post', fn(User $user, Post $post) =>
    $user->id !== $post->user_id // allows NON-owners!
);
```

**Secure alternatives:**
```php
// SECURE — explicit authorization in controller
public function destroy(Post $post) {
    $this->authorize('delete', $post); // throws 403 if unauthorized
    $post->delete();
}

// SECURE — policy with proper before() fallthrough
public function before(User $user, string $ability): ?bool {
    if ($user->is_super_admin) return true;
    return null; // fall through to specific methods
}

public function delete(User $user, Post $post): bool {
    return $user->id === $post->user_id;
}

// SECURE — resource controller with automatic policy binding
$this->authorizeResource(Post::class, 'post');
```

### Phase 7: Queue Job Injection and Mass Assignment

**Queue job injection:**
```php
// VULNERABLE — job class name from user input
$jobClass = $request->input('job_type');
dispatch(new $jobClass($request->all())); // arbitrary class instantiation

// VULNERABLE — unserialize in queue (default serializer)
// If queue driver uses database/Redis and attacker can insert jobs:
// Serialized job payload → deserialization → object injection

// VULNERABLE — job without input validation
class ProcessUpload implements ShouldQueue {
    public function handle() {
        $path = $this->filePath; // from constructor, not validated
        file_get_contents($path); // SSRF or file read if path is attacker-controlled
    }
}
```

**Mass assignment misconfiguration:**
```php
// VULNERABLE — $guarded is empty array (nothing guarded)
class User extends Model {
    protected $guarded = []; // ALL fields are mass-assignable
}
// User::create($request->all()) → sets role, is_admin, password_hash, etc.

// VULNERABLE — $fillable includes sensitive fields
class User extends Model {
    protected $fillable = ['name', 'email', 'password', 'role', 'is_admin'];
    // role and is_admin should NOT be fillable
}

// VULNERABLE — using forceFill or forceCreate
User::forceCreate($request->all()); // bypasses $fillable/$guarded entirely
$user->forceFill($request->all())->save();
```

**Secure alternatives:**
```php
// SECURE — allowlisted job types
$allowedJobs = [
    'process-image' => ProcessImageJob::class,
    'send-email' => SendEmailJob::class,
];
$jobClass = $allowedJobs[$request->input('job_type')] ?? null;
if ($jobClass) {
    dispatch(new $jobClass($validatedData));
}

// SECURE — validate job input
class ProcessUpload implements ShouldQueue {
    public function handle() {
        $path = Storage::path($this->filePath); // scoped to storage disk
        if (!Storage::exists($this->filePath)) {
            throw new \Exception('File not found');
        }
    }
}

// SECURE — strict $fillable with only safe fields
class User extends Model {
    protected $fillable = ['name', 'email', 'password'];
    // role, is_admin explicitly excluded
}

// SECURE — use validated data, not $request->all()
public function store(StoreUserRequest $request) {
    User::create($request->validated()); // only validated fields
}

// SECURE — separate admin update method
public function adminUpdate(AdminUpdateRequest $request, User $user) {
    $user->fill($request->validated());
    $user->role = $request->validated('role'); // explicit
    $user->save();
}
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| SQL Injection          | `whereRaw("col = '$input'")`, `DB::raw()`  | Eloquent `where()`, raw with `?` bindings  |
| XSS                    | `{!! $userInput !!}` in Blade              | `{{ }}` auto-escaping, HTMLPurifier         |
| .env Exposure          | Web root includes .env, DEBUG=true in prod | Serve /public only, APP_DEBUG=false         |
| IDOR via Binding       | Route model binding without authorization  | Policy `authorize()`, scoped bindings       |
| Authorization Bypass   | Missing Gate/Policy, inverted logic        | `$this->authorize()`, resource controllers  |
| Queue Injection        | User-controlled job class, unvalidated input | Job allowlist, input validation           |
| Mass Assignment        | `$guarded = []`, `forceFill($request->all())` | Strict `$fillable`, `$request->validated()`|

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Laravel's Eloquent ORM is safe by default — focus on `*Raw()` methods and `DB::raw()`
- Blade `{{ }}` auto-escaping prevents most XSS — focus on `{!! !!}` usage
- `.env` file exposure is a web server configuration issue, not just a Laravel issue
- Route model binding convenience trades off against authorization — always add policy checks
- Mass assignment protection depends on both `$fillable`/`$guarded` and what data reaches `create()`/`fill()`
- Queue job serialization uses PHP serialize by default — same risks as `unserialize()`
- `composer audit` should complement source code review for dependency vulnerabilities
