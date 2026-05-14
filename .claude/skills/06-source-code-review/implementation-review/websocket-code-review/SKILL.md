---
name: websocket-code-review
description: >
  Review WebSocket implementation source code for security vulnerabilities including
  origin checking, authentication on upgrade, per-message authorization, input
  validation, rate limiting, and CSWSH prevention. Use when reviewing WebSocket
  implementation source code.
---

# WebSocket Implementation Source Code Review

## Purpose

Systematically review WebSocket server implementation code to identify missing origin validation, authentication bypass on upgrade, insufficient per-message authorization, input validation gaps, and Cross-Site WebSocket Hijacking (CSWSH) vulnerabilities that enable unauthorized real-time data access or manipulation.

## Prerequisites

- Access to application source code (WebSocket server, handlers, middleware)
- Understanding of the WebSocket protocol (HTTP upgrade, frames, opcodes)
- Knowledge of the target WebSocket library (ws, socket.io, Spring WebSocket, channels)
- Familiarity with the application's authentication mechanism and session handling

## Core Workflow

### Phase 1: Identify WebSocket Endpoints and Libraries

Locate all WebSocket-related code:

- WebSocket server initialization and configuration
- Upgrade request handlers
- Message event handlers (onmessage, on('message'))
- Connection lifecycle handlers (onopen, onclose, onerror)
- Room/channel subscription logic
- Broadcasting and pub/sub implementations

Search for: `WebSocket`, `ws`, `socket.io`, `wss`, `upgrade`, `onmessage`, `on('connection')`, `@MessageMapping`, `channels`, `ASGI`, `consumer`.

### Phase 2: Origin Header Validation Review

Examine origin checking during the WebSocket handshake:

**Vulnerable: No origin validation**
```javascript
// VULNERABLE - accepts connections from any origin
const wss = new WebSocket.Server({ port: 8080 });
wss.on('connection', (ws, req) => {
  // No origin check - any website can connect via CSWSH
  ws.on('message', handleMessage);
});
```

**Vulnerable: Regex-based origin check with flaws**
```javascript
// VULNERABLE - weak regex origin check
const wss = new WebSocket.Server({
  verifyClient: (info) => {
    return /example\.com/.test(info.origin);
    // Matches: evil-example.com, example.com.attacker.com
  }
});
```

**Secure: Strict origin allowlist**
```javascript
// SECURE - exact origin match from allowlist
const ALLOWED_ORIGINS = new Set([
  'https://app.example.com',
  'https://admin.example.com'
]);

const wss = new WebSocket.Server({
  verifyClient: (info) => {
    return ALLOWED_ORIGINS.has(info.origin);
  }
});
```

### Phase 3: Authentication on Connection Upgrade

Review how authentication is performed during the WebSocket handshake:

**Vulnerable: No authentication on upgrade**
```javascript
// VULNERABLE - WebSocket connection without any auth
const wss = new WebSocket.Server({ server: httpServer });
wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    // Processing messages from unauthenticated clients
    handleCommand(JSON.parse(data));
  });
});
```

**Vulnerable: Auth deferred to first message**
```javascript
// VULNERABLE - connection accepted before auth, race condition
wss.on('connection', (ws) => {
  ws.isAuthenticated = false;
  ws.on('message', (data) => {
    const msg = JSON.parse(data);
    if (msg.type === 'auth') {
      ws.isAuthenticated = verifyToken(msg.token);
    } else if (ws.isAuthenticated) {
      handleMessage(msg);
    }
    // Race: messages before auth completes may be queued/processed
  });
});
```

**Secure: Authentication during upgrade handshake**
```javascript
// SECURE - authenticate during HTTP upgrade before WebSocket
const wss = new WebSocket.Server({
  verifyClient: async (info, done) => {
    try {
      const token = parseCookie(info.req.headers.cookie)?.session_token;
      if (!token) return done(false, 401, 'Unauthorized');
      const user = await validateSession(token);
      if (!user) return done(false, 401, 'Unauthorized');
      info.req.user = user;  // Attach user to request
      done(true);
    } catch (e) {
      done(false, 500, 'Internal error');
    }
  }
});

wss.on('connection', (ws, req) => {
  ws.userId = req.user.id;  // User already authenticated
  ws.on('message', (data) => handleMessage(ws, data));
});
```

### Phase 4: Per-Message Authorization Review

Examine authorization checks on individual WebSocket messages:

**Vulnerable: Connection-level auth only, no per-message checks**
```javascript
// VULNERABLE - user authenticated but actions not authorized
wss.on('connection', (ws, req) => {
  ws.on('message', (data) => {
    const msg = JSON.parse(data);
    switch (msg.action) {
      case 'get_user_data':
        // No check if req.user can access msg.userId
        sendUserData(ws, msg.userId);  // IDOR via WebSocket
        break;
      case 'admin_command':
        // No check if req.user is admin
        executeAdminCommand(msg.command);
        break;
    }
  });
});
```

**Secure: Per-message authorization**
```javascript
// SECURE - authorize each action
wss.on('connection', (ws, req) => {
  ws.on('message', (data) => {
    const msg = JSON.parse(data);
    switch (msg.action) {
      case 'get_user_data':
        if (msg.userId !== req.user.id && !req.user.isAdmin) {
          ws.send(JSON.stringify({ error: 'Forbidden' }));
          return;
        }
        sendUserData(ws, msg.userId);
        break;
      case 'admin_command':
        if (!req.user.isAdmin) {
          ws.send(JSON.stringify({ error: 'Forbidden' }));
          return;
        }
        executeAdminCommand(msg.command);
        break;
    }
  });
});
```

### Phase 5: Input Validation on WebSocket Messages

Review how incoming WebSocket message data is validated:

**Vulnerable: No input validation or sanitization**
```javascript
// VULNERABLE - raw message data used directly
ws.on('message', (data) => {
  const msg = JSON.parse(data);
  // SQL injection via WebSocket message
  db.query(`SELECT * FROM messages WHERE room = '${msg.room}'`);
  // Command injection
  exec(`notify-send "${msg.notification}"`);
});
```

**Vulnerable: No message size limit**
```javascript
// VULNERABLE - no limit on message size, DoS possible
const wss = new WebSocket.Server({ server: httpServer });
// Default maxPayload in 'ws' library is 100MB
// No application-level size validation either
```

**Secure: Schema validation and size limits**
```javascript
// SECURE - validate message schema and sanitize inputs
const Ajv = require('ajv');
const ajv = new Ajv();

const messageSchema = {
  type: 'object',
  properties: {
    action: { type: 'string', enum: ['chat', 'join', 'leave'] },
    room: { type: 'string', pattern: '^[a-zA-Z0-9_-]{1,64}$' },
    content: { type: 'string', maxLength: 2000 }
  },
  required: ['action'],
  additionalProperties: false
};
const validate = ajv.compile(messageSchema);

const wss = new WebSocket.Server({
  server: httpServer,
  maxPayload: 65536  // 64KB max message size
});

ws.on('message', (data) => {
  let msg;
  try {
    msg = JSON.parse(data);
  } catch (e) {
    ws.send(JSON.stringify({ error: 'Invalid JSON' }));
    return;
  }
  if (!validate(msg)) {
    ws.send(JSON.stringify({ error: 'Invalid message format' }));
    return;
  }
  handleValidatedMessage(ws, msg);
});
```

### Phase 6: Rate Limiting and Connection Management

Examine rate limiting and connection state management:

**Vulnerable: No rate limiting on messages**
```javascript
// VULNERABLE - unlimited message rate, DoS via message flood
ws.on('message', (data) => {
  broadcast(data);  // Every message broadcasted, no rate limit
});
```

**Secure: Per-connection rate limiting**
```javascript
// SECURE - rate limit per connection
const rateLimit = new Map();

ws.on('message', (data) => {
  const now = Date.now();
  const userLimit = rateLimit.get(ws.userId) || { count: 0, resetAt: now + 60000 };

  if (now > userLimit.resetAt) {
    userLimit.count = 0;
    userLimit.resetAt = now + 60000;
  }
  userLimit.count++;
  rateLimit.set(ws.userId, userLimit);

  if (userLimit.count > 100) {  // 100 messages per minute
    ws.send(JSON.stringify({ error: 'Rate limit exceeded' }));
    return;
  }
  handleMessage(ws, data);
});
```

Verify connection cleanup on disconnect (remove rate limit entries, subscriptions, and active connection references) and implement heartbeat/ping to detect and terminate dead connections.

### Phase 7: Cross-Site WebSocket Hijacking (CSWSH) Prevention

Review CSWSH prevention mechanisms:

**Vulnerable: Cookie-based auth without CSRF protection**
```javascript
// VULNERABLE - session cookie sent automatically on upgrade
const wss = new WebSocket.Server({
  verifyClient: (info) => {
    const session = parseCookie(info.req.headers.cookie);
    return !!session;  // Session cookie auto-sent by browser from any origin
    // No origin check = CSWSH
  }
});
// Attacker page: new WebSocket('wss://victim.com/ws')
// Browser sends victim's cookies automatically
```

**Secure: CSWSH prevention with origin + token**
```javascript
// SECURE - origin validation AND per-connection token
const wss = new WebSocket.Server({
  verifyClient: (info, done) => {
    // Check origin
    if (!ALLOWED_ORIGINS.has(info.origin)) {
      return done(false, 403, 'Forbidden origin');
    }
    // Require explicit token (not auto-sent like cookies)
    const url = new URL(info.req.url, 'wss://localhost');
    const ticket = url.searchParams.get('ticket');
    if (!ticket || !validateOneTimeTicket(ticket)) {
      return done(false, 401, 'Invalid ticket');
    }
    done(true);
  }
});
```

## Quick Reference

| Finding | Severity | Pattern |
|---------|----------|---------|
| No origin validation | Critical | Missing `verifyClient` or origin check |
| No authentication on upgrade | Critical | WebSocket connection without auth |
| Cookie auth without CSWSH protection | Critical | Cookie-only auth + no origin check |
| No per-message authorization | High | Action dispatch without permission check |
| No input validation on messages | High | `JSON.parse(data)` used directly without schema validation |
| No message size limit | Medium | Missing `maxPayload` configuration |
| No rate limiting | Medium | Unlimited message processing rate |
| Auth deferred to first message | Medium | Authentication after connection accepted |
| Missing connection cleanup | Low | No resource cleanup on disconnect |
| No heartbeat/ping mechanism | Low | Dead connections not detected |

## Constraints

- Origin header checking is necessary but not sufficient -- combine with authentication tokens
- WebSocket connections bypass same-origin policy restrictions that protect HTTP requests
- Browser-sent cookies are automatically included in WebSocket upgrade requests
- Per-message authorization is required because connection-level auth does not cover individual actions
- All WebSocket input must be validated the same as HTTP input (SQL injection, XSS, etc.)
- Rate limiting must be per-connection and per-user to prevent resource exhaustion
- WebSocket libraries have different default max payload sizes -- verify the configured limit
