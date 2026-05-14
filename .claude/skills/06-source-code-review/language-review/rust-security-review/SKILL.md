---
name: rust-security-review
description: >
  Review Rust source code for security vulnerabilities including unsafe blocks, raw pointer
  dereference, FFI boundary issues, race conditions with interior mutability (RefCell/Mutex),
  SQL string building, panic vs error handling, and memory leaks via Rc cycles.
  Use when reviewing Rust source code for security vulnerabilities.
---

# Rust Security Review

## Purpose

Systematically identify security vulnerabilities in Rust codebases by examining unsafe code
blocks, raw pointer manipulation, Foreign Function Interface boundaries, interior mutability
race conditions, database query construction, error handling patterns, and reference-counting
memory leaks. Rust's ownership system prevents many memory bugs, but unsafe code, logic
errors, and third-party crate usage introduce real security risks.

## Prerequisites

- Access to the target Rust source code and `Cargo.toml` / `Cargo.lock`
- Familiarity with Rust's ownership, borrowing, and lifetime system
- Understanding of `unsafe` semantics and what guarantees it suspends
- Knowledge of the Rust edition (2018, 2021, 2024) and compiler version
- Awareness of crate dependency tree for known vulnerabilities (`cargo audit`)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all entry points: HTTP handlers (Actix/Axum/Rocket), CLI arguments (clap), message handlers
2. Map data flow from request extractors and deserialization to processing logic
3. Run `cargo audit` to identify known CVEs in dependencies
4. Search for all `unsafe` blocks, `unsafe impl`, and `unsafe fn` declarations
5. Catalog all `extern "C"` and FFI function declarations
6. Check for `#[allow(unsafe_code)]` or `#![forbid(unsafe_code)]` crate-level attributes
7. Review `build.rs` for code generation or external command execution

### Phase 2: Unsafe Blocks and Raw Pointer Dereference

Every `unsafe` block is a potential source of memory corruption, use-after-free, or undefined behavior.

**Vulnerable: unjustified or incorrect unsafe usage**
```rust
// VULNERABLE — dereferencing raw pointer from user-controlled offset
unsafe fn read_at_offset(base: *const u8, offset: usize) -> u8 {
    *base.add(offset) // out-of-bounds read if offset unchecked
}

// VULNERABLE — transmute between incompatible types
let user_input: u64 = parse_input();
let ptr: *mut SensitiveData = unsafe { std::mem::transmute(user_input) };
// Attacker controls pointer address

// VULNERABLE — unsafe impl Send/Sync on non-thread-safe type
struct MyWrapper(*mut c_void);
unsafe impl Send for MyWrapper {} // may cause data races
unsafe impl Sync for MyWrapper {} // if underlying data isn't thread-safe

// VULNERABLE — creating reference from raw pointer without validity check
let data: &str = unsafe { &*raw_ptr }; // UB if ptr is null/dangling/unaligned

// VULNERABLE — slice::from_raw_parts with unchecked length
let slice = unsafe { std::slice::from_raw_parts(ptr, user_length) };
// Out-of-bounds read if user_length exceeds allocation
```

**Secure alternatives:**
```rust
// SECURE — validate bounds before unsafe access
fn read_at_offset(data: &[u8], offset: usize) -> Option<u8> {
    data.get(offset).copied() // bounds-checked, no unsafe needed
}

// SECURE — use safe abstractions instead of transmute
let value = u64::from_le_bytes(bytes.try_into()?);

// SECURE — minimize unsafe scope and document invariants
/// SAFETY: `ptr` must be non-null, aligned, and point to initialized `MyStruct`.
/// The referenced data must live for the lifetime `'a`.
unsafe fn deref_checked<'a>(ptr: *const MyStruct) -> &'a MyStruct {
    assert!(!ptr.is_null());
    &*ptr
}

// SECURE — use #![forbid(unsafe_code)] for pure-safe crates
#![forbid(unsafe_code)]
```

### Phase 3: FFI Boundary Issues

**Vulnerable: unvalidated data crossing FFI boundary**
```rust
// VULNERABLE — passing Rust string to C without null terminator
extern "C" {
    fn c_process(s: *const c_char);
}
let input = "user data";
unsafe { c_process(input.as_ptr() as *const c_char); } // missing NUL terminator

// VULNERABLE — trusting C function return values
extern "C" {
    fn c_get_buffer(len: *mut usize) -> *mut u8;
}
let ptr = unsafe { c_get_buffer(&mut len) };
let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
// ptr could be null, len could be wrong

// VULNERABLE — C callback with Rust closure (lifetime issues)
extern "C" {
    fn register_callback(cb: extern "C" fn(*mut c_void), data: *mut c_void);
}
// If data is freed before callback fires → use-after-free

// VULNERABLE — C library modifying Rust-owned memory
let mut buffer = vec![0u8; 1024];
unsafe { c_fill_buffer(buffer.as_mut_ptr(), buffer.len()); }
// C code may write beyond buffer.len()
```

**Secure alternatives:**
```rust
// SECURE — use CString for C-compatible strings
let c_string = CString::new(input).expect("CString::new failed");
unsafe { c_process(c_string.as_ptr()); }

// SECURE — validate all FFI return values
let ptr = unsafe { c_get_buffer(&mut len) };
if ptr.is_null() { return Err(Error::NullPointer); }
if len > MAX_BUFFER_SIZE { return Err(Error::BufferOverflow); }
let slice = unsafe { std::slice::from_raw_parts(ptr, len) };

// SECURE — use Pin for data passed to C callbacks (prevent moves)
let data = Box::pin(MyCallbackData { /* ... */ });
unsafe { register_callback(my_callback, &*data as *const _ as *mut c_void); }
```

### Phase 4: Interior Mutability and Race Conditions

**Vulnerable: misuse of RefCell, Cell, and Mutex**
```rust
// VULNERABLE — RefCell panic in multithreaded context (compile error, but Rc<RefCell> in
// single-threaded code can panic at runtime)
let data = Rc::new(RefCell::new(vec![1, 2, 3]));
let borrow1 = data.borrow_mut();
let borrow2 = data.borrow(); // PANIC: already mutably borrowed

// VULNERABLE — Mutex poisoning ignored
let lock = mutex.lock().unwrap(); // panics if another thread panicked while holding lock
// In security context, panic may leave data in inconsistent state

// VULNERABLE — TOCTOU with Mutex
let guard = mutex.lock().unwrap();
if guard.balance >= amount {
    drop(guard); // lock released!
    // Another thread modifies balance here
    let mut guard = mutex.lock().unwrap();
    guard.balance -= amount; // double-spend possible
}

// VULNERABLE — RwLock starvation / priority inversion
// Writer starved by readers → denial of service
```

**Secure alternatives:**
```rust
// SECURE — keep RefCell borrows short-lived
{
    let mut data = cell.borrow_mut();
    data.push(4);
} // borrow dropped here
let data = cell.borrow(); // safe now

// SECURE — handle Mutex poisoning
let guard = mutex.lock().unwrap_or_else(|poisoned| {
    log::warn!("Mutex was poisoned, recovering");
    poisoned.into_inner()
});

// SECURE — hold lock for entire check-then-act
let mut guard = mutex.lock().unwrap();
if guard.balance >= amount {
    guard.balance -= amount; // atomic check-and-modify under single lock
}

// SECURE — use atomic types for simple values
use std::sync::atomic::{AtomicU64, Ordering};
let counter = AtomicU64::new(0);
counter.fetch_add(1, Ordering::SeqCst);
```

### Phase 5: SQL String Building and Injection

**Vulnerable: string concatenation in SQL**
```rust
// VULNERABLE — format! macro in SQL query
let query = format!("SELECT * FROM users WHERE name = '{}'", username);
sqlx::query(&query).fetch_all(&pool).await?;

// VULNERABLE — string concatenation
let query = String::from("SELECT * FROM users WHERE id = ") + &user_id;
client.query(&query, &[]).await?;

// VULNERABLE — building WHERE clause dynamically
let mut query = String::from("SELECT * FROM products WHERE 1=1");
if let Some(cat) = category {
    query.push_str(&format!(" AND category = '{}'", cat)); // SQLi
}
```

**Secure alternatives:**
```rust
// SECURE — parameterized queries with sqlx
let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE name = $1")
    .bind(&username)
    .fetch_one(&pool)
    .await?;

// SECURE — tokio-postgres parameterized query
let rows = client.query(
    "SELECT * FROM users WHERE name = $1",
    &[&username],
).await?;

// SECURE — diesel ORM (compile-time query safety)
use crate::schema::users::dsl::*;
let results = users.filter(name.eq(&username))
    .load::<User>(&mut conn)?;

// SECURE — dynamic query building with sea-query
use sea_query::{Query, Expr, PostgresQueryBuilder};
let mut query = Query::select();
query.from(Users::Table).column(Users::Name);
if let Some(cat) = category {
    query.and_where(Expr::col(Products::Category).eq(cat));
}
let (sql, values) = query.build(PostgresQueryBuilder);
```

### Phase 6: Panic vs Error Handling

**Vulnerable: panics in library/server code**
```rust
// VULNERABLE — unwrap on user input (panic = denial of service)
let id: i32 = request.param("id").unwrap().parse().unwrap();

// VULNERABLE — index without bounds check
let item = items[user_index]; // panic if out of bounds

// VULNERABLE — panic in async handler crashes task/thread
async fn handler(req: Request) -> Response {
    let data = serde_json::from_str::<Config>(&req.body()).unwrap(); // panic on bad JSON
}

// VULNERABLE — expect with sensitive info in message
let key = env::var("SECRET_KEY").expect("SECRET_KEY not set"); // logs var name
```

**Secure alternatives:**
```rust
// SECURE — propagate errors with ?
let id: i32 = request.param("id")
    .ok_or(AppError::MissingParam("id"))?
    .parse()
    .map_err(|_| AppError::InvalidParam("id"))?;

// SECURE — bounds-checked access
let item = items.get(user_index).ok_or(AppError::NotFound)?;

// SECURE — proper error handling in async handlers
async fn handler(req: Request) -> Result<Response, AppError> {
    let data: Config = serde_json::from_str(&req.body())
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    Ok(Response::json(&data))
}

// SECURE — use catch_unwind at boundaries if needed
let result = std::panic::catch_unwind(|| {
    potentially_panicking_code()
});
```

### Phase 7: Memory Leaks via Rc Cycles and Resource Exhaustion

**Vulnerable: reference counting cycles**
```rust
// VULNERABLE — Rc cycle prevents deallocation (memory leak)
use std::cell::RefCell;
use std::rc::Rc;

struct Node {
    next: Option<Rc<RefCell<Node>>>,
}

let a = Rc::new(RefCell::new(Node { next: None }));
let b = Rc::new(RefCell::new(Node { next: Some(Rc::clone(&a)) }));
a.borrow_mut().next = Some(Rc::clone(&b)); // cycle: a → b → a
// Neither a nor b will ever be dropped — memory leak

// VULNERABLE — unbounded Vec growth from user input
let mut data = Vec::new();
loop {
    let chunk = read_from_network()?;
    data.extend_from_slice(&chunk); // no size limit — OOM
}
```

**Secure alternatives:**
```rust
// SECURE — use Weak references to break cycles
use std::rc::Weak;

struct Node {
    next: Option<Rc<RefCell<Node>>>,
    parent: Option<Weak<RefCell<Node>>>, // Weak breaks the cycle
}

// SECURE — bounded buffers
let mut data = Vec::new();
const MAX_SIZE: usize = 10 * 1024 * 1024; // 10 MB limit
loop {
    let chunk = read_from_network()?;
    if data.len() + chunk.len() > MAX_SIZE {
        return Err(Error::PayloadTooLarge);
    }
    data.extend_from_slice(&chunk);
}

// SECURE — use Arc<Mutex<T>> with Weak for shared ownership in async
let shared = Arc::new(Mutex::new(resource));
let weak_ref = Arc::downgrade(&shared);
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Memory Corruption      | `unsafe` raw pointer dereference           | Safe abstractions, bounds checking          |
| FFI Boundary           | Unvalidated C return values, missing NUL   | `CString`, null checks, length validation   |
| Race Conditions        | TOCTOU with Mutex, `unsafe impl Send/Sync` | Hold lock for full operation, atomic types  |
| SQL Injection          | `format!()` in SQL queries                 | Parameterized queries, Diesel ORM           |
| Denial of Service      | `unwrap()` on user input, index panic      | `?` operator, `.get()`, error propagation   |
| Memory Leaks           | `Rc` cycles, unbounded buffers             | `Weak` references, size limits              |
| Unsafe Transmute       | `std::mem::transmute` type coercion        | Safe conversion traits, `TryFrom`           |
| Weak Randomness        | `rand::thread_rng()` misuse               | Verify `OsRng` or `ChaCha20Rng` for crypto |

## Constraints

- This skill covers static source code analysis only — not runtime testing or fuzzing
- Rust's safe code is memory-safe by construction — focus review effort on `unsafe` blocks
- `cargo audit` catches known CVEs but not logic vulnerabilities in dependencies
- FFI code inherits all vulnerability classes of the foreign language (usually C)
- `#[no_mangle]` and `extern "C"` functions are callable from outside Rust — review as public API
- Miri can detect some undefined behavior in unsafe code but does not cover all cases
- Panics in library code cause denial of service — treat every `unwrap()` as a potential DoS
- Async Rust has unique issues: `Send` bounds, task cancellation, and executor-specific behavior
