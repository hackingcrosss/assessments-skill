---
name: express-security-review
description: >
  Review Express.js source code for security vulnerabilities including middleware ordering
  issues (auth before routes), body-parser prototype pollution, helmet misconfiguration,
  CORS middleware gaps, session middleware options, path traversal in static serving, and
  rate limiting implementation.
  Use when reviewing Express.js source code for security vulnerabilities.
---

# Express.js Security Review

## Purpose

Systematically identify security vulnerabilities in Express.js applications by examining
middleware pipeline ordering, request body parsing, security header configuration, cross-origin
resource sharing policies, session management, static file serving, and rate limiting. Express's
minimalist design means security features are opt-in — missing middleware equals missing protection.

## Prerequisites

- Access to the target Express.js source code and `package.json`
- Familiarity with Express middleware pipeline and routing
- Understanding of HTTP security headers and their purpose
- Knowledge of the Express version (4.x vs 5.x) and middleware versions
- Awareness of common Express middleware packages (helmet, cors, express-session, etc.)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify the main application file (app.js, server.js, index.js) and middleware registration order
2. Map all route handlers and their HTTP methods
3. Review `package.json` for known vulnerable dependencies (especially middleware packages)
4. Check for Express version — 4.x vs 5.x have different default behaviors
5. Identify all `app.use()`, `router.use()` registrations and their ordering
6. Search for `app.set('trust proxy', ...)` configuration
7. Note environment-dependent configuration (`NODE_ENV` checks)

### Phase 2: Middleware Ordering Issues

Express processes middleware in registration order. Incorrect ordering creates security gaps.

**Vulnerable: auth after routes / missing auth middleware**
```javascript
// VULNERABLE — routes registered before auth middleware
app.get('/api/admin/users', adminController.listUsers); // no auth!
app.get('/api/admin/settings', adminController.getSettings); // no auth!

// Auth middleware registered AFTER admin routes — never executes for them
app.use('/api', authMiddleware);

// VULNERABLE — error handler before routes
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message }); // catches nothing
});
app.get('/api/data', dataController.getData);

// VULNERABLE — body parser after routes that need it
app.post('/api/login', authController.login); // req.body is undefined
app.use(express.json()); // too late!

// VULNERABLE — CORS middleware after some routes
app.get('/api/public', publicController.getData); // no CORS headers
app.use(cors()); // only applies to routes below this line
```

**Secure alternatives:**
```javascript
// SECURE — correct middleware ordering
// 1. Security headers first
app.use(helmet());

// 2. CORS configuration
app.use(cors(corsOptions));

// 3. Body parsing
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false }));

// 4. Session/auth middleware
app.use(session(sessionConfig));
app.use(passport.initialize());

// 5. Rate limiting
app.use(rateLimit(rateLimitConfig));

// 6. Routes
app.use('/api/public', publicRoutes);  // no auth needed
app.use('/api', authMiddleware, protectedRoutes); // auth required

// 7. Error handler last
app.use(errorHandler);
```

### Phase 3: Body Parser Prototype Pollution

**Vulnerable: body-parser and JSON parsing issues**
```javascript
// VULNERABLE — express.json() parses __proto__ by default
app.use(express.json());
// Attacker sends: {"__proto__": {"isAdmin": true}}
// Object.prototype polluted if merged naively

app.post('/api/settings', (req, res) => {
  const defaults = {};
  Object.assign(defaults, req.body); // prototype pollution
  // defaults.__proto__.isAdmin is now true for ALL objects
});

// VULNERABLE — qs library (used by express.urlencoded) allows nested objects
app.use(express.urlencoded({ extended: true }));
// Attacker: user[__proto__][isAdmin]=true
// Creates nested object with __proto__ key

// VULNERABLE — no body size limit
app.use(express.json()); // default limit is 100kb, but may be overridden
app.use(express.json({ limit: '50mb' })); // allows large payloads — DoS risk

// VULNERABLE — custom JSON reviver with eval
app.use(express.json({
  reviver: (key, value) => {
    if (key === 'fn') return eval(value); // code execution
    return value;
  }
}));
```

**Secure alternatives:**
```javascript
// SECURE — set reasonable body size limits
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' })); // simple parser

// SECURE — sanitize parsed body to remove __proto__
function sanitizeBody(req, res, next) {
  if (req.body) {
    req.body = JSON.parse(JSON.stringify(req.body)); // strips __proto__
  }
  next();
}
app.use(express.json({ limit: '10kb' }));
app.use(sanitizeBody);

// SECURE — use libraries that prevent prototype pollution
// hpp (HTTP Parameter Pollution) middleware
const hpp = require('hpp');
app.use(hpp());

// SECURE — freeze Object.prototype as defense in depth
// (may break some libraries)
```

### Phase 4: Helmet Misconfiguration

**Vulnerable: missing or misconfigured security headers**
```javascript
// VULNERABLE — no helmet at all (missing CSP, HSTS, X-Frame-Options)
const app = express();

// VULNERABLE — overly permissive CSP
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'", '*'],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"], // XSS possible
    }
  },
  hsts: false,       // no Strict-Transport-Security
  frameguard: false,  // clickjacking possible
}));
```

**Secure alternatives:**
```javascript
// SECURE — helmet with strict CSP
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
    }
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
}));
```

### Phase 5: CORS Middleware Gaps

**Vulnerable: overly permissive CORS**
```javascript
// VULNERABLE — allow all origins
app.use(cors()); // Access-Control-Allow-Origin: * for all routes

// VULNERABLE — reflect origin without validation
app.use(cors({
  origin: (origin, callback) => {
    callback(null, true); // reflects any origin — equivalent to wildcard with credentials
  },
  credentials: true, // allows cookies — combined with reflected origin = CSRF bypass
}));

// VULNERABLE — regex that matches unintended origins
app.use(cors({
  origin: /example\.com/, // matches evil-example.com too
  credentials: true,
}));

// VULNERABLE — CORS only on preflight, not actual request
app.options('*', cors()); // only handles OPTIONS
// Actual requests don't get CORS headers — inconsistent
```

**Secure alternatives:**
```javascript
// SECURE — explicit origin allowlist
const allowedOrigins = [
  'https://app.example.com',
  'https://admin.example.com',
];

app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (curl, server-to-server)
    // or requests from allowed origins
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400, // cache preflight for 24 hours
}));

// SECURE — strict regex anchoring
app.use(cors({
  origin: /^https:\/\/([a-z]+\.)?example\.com$/, // anchored regex
  credentials: true,
}));
```

### Phase 6: Session Middleware Options

**Vulnerable: insecure session configuration**
```javascript
// VULNERABLE — weak hardcoded secret, MemoryStore (leaks memory), no cookie flags
app.use(session({
  secret: 'keyboard cat',
  resave: true,
  saveUninitialized: true,
  // Missing: secure, httpOnly, sameSite cookie flags
}));

// VULNERABLE — trust proxy trusts ALL proxies (X-Forwarded-For spoofing)
app.set('trust proxy', true);
```

**Secure alternatives:**
```javascript
app.set('trust proxy', 1); // trust first proxy only

app.use(session({
  store: new RedisStore({ client: redisClient }), // persistent store
  secret: process.env.SESSION_SECRET,
  name: '__session',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true, httpOnly: true, sameSite: 'strict', maxAge: 3600000
  }
}));

// SECURE — rotate session on login
req.session.regenerate((err) => { req.session.userId = user.id; });
```

### Phase 7: Path Traversal in Static Serving and Rate Limiting

**Path traversal in static file serving:**
```javascript
// VULNERABLE — express.static with symlinks
app.use('/files', express.static('/var/data', { dotfiles: 'allow' }));
// Attacker: GET /files/../../etc/passwd (if symlinks resolve outside root)

// VULNERABLE — user-controlled path in sendFile
app.get('/download', (req, res) => {
  res.sendFile(req.query.file); // path traversal if absolute path
  // Attacker: ?file=/etc/passwd
});

// VULNERABLE — path join without sanitization
app.get('/static/:filename', (req, res) => {
  const filepath = path.join(__dirname, 'uploads', req.params.filename);
  res.sendFile(filepath); // ../ in filename traverses out
});
```

**Secure static serving:**
```javascript
// SECURE — express.static with restricted options
app.use('/static', express.static(path.join(__dirname, 'public'), {
  dotfiles: 'deny',
  index: false,
  redirect: false,
}));

// SECURE — sendFile with root option
app.get('/download', (req, res) => {
  const filename = path.basename(req.query.file); // strip directory components
  res.sendFile(filename, { root: path.join(__dirname, 'downloads') });
});

// SECURE — validate path does not traverse
const safePath = path.resolve(baseDir, userInput);
if (!safePath.startsWith(path.resolve(baseDir) + path.sep)) {
  return res.status(400).json({ error: 'Invalid path' });
}
```

**Rate limiting:**
```javascript
// VULNERABLE — no rate limiting at all
// All endpoints accessible at unlimited request rate

// VULNERABLE — rate limiting only on login
app.use('/api/login', rateLimit({ windowMs: 60000, max: 5 }));
// But /api/data, /api/admin have no limits — DoS possible

// SECURE — tiered rate limiting
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5, // strict limit for auth endpoints
  message: { error: 'Too many attempts, try again later' },
});

app.use(generalLimiter);
app.use('/api/auth', authLimiter);
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Middleware Ordering     | Auth after routes, body parser after handlers | Security → parsing → auth → routes → errors |
| Prototype Pollution    | `Object.assign(defaults, req.body)`        | JSON re-parse, sanitize body, hpp           |
| Missing Headers        | No helmet or permissive CSP                | `helmet()` defaults, strict CSP directives  |
| CORS Misconfiguration  | `cors()` with no origin, reflected origin  | Explicit origin allowlist, anchored regex   |
| Session Insecurity     | Hardcoded secret, MemoryStore, no flags    | Env secret, Redis store, secure cookie flags|
| Path Traversal         | `res.sendFile(req.query.file)`             | `path.basename()`, root option, prefix check|
| No Rate Limiting       | Unlimited requests to all endpoints        | Tiered limits (general + auth-specific)     |

## Constraints

- This skill covers static source code analysis only — not runtime HTTP testing
- Express middleware order is critical — a single misplaced `app.use()` can void security
- Express 5.x has different default behaviors — check version-specific documentation
- `trust proxy` setting affects how Express determines client IP — misconfiguration enables spoofing
- Rate limiting with in-memory stores does not work across multiple server instances
- CORS `credentials: true` with wildcard origin is rejected by browsers but check server config
- Static file serving security depends on OS-level symlink and permission settings
- Third-party middleware may have its own vulnerabilities — audit each package
