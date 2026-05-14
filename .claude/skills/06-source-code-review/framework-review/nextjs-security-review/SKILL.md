---
name: nextjs-security-review
description: >
  Review Next.js source code for security vulnerabilities including getServerSideProps data
  exposure, API route authentication gaps, middleware bypass via _next paths,
  dangerouslySetInnerHTML XSS, server actions injection, ISR cache poisoning, and
  environment variable leakage to client bundles.
  Use when reviewing Next.js source code for security vulnerabilities.
---

# Next.js Security Review

## Purpose

Systematically identify security vulnerabilities in Next.js applications by examining
server-side data fetching, API route handlers, middleware configuration, HTML rendering,
server actions, incremental static regeneration caching, and environment variable handling.
Next.js blurs the server/client boundary, creating unique risks where server-side secrets
can inadvertently leak to the client.

## Prerequisites

- Access to the target Next.js source code and `package.json`
- Familiarity with Next.js App Router and/or Pages Router architecture
- Understanding of the server/client component boundary in React Server Components
- Knowledge of the Next.js version (12, 13, 14, 15) — significant architectural changes
- Awareness of deployment platform (Vercel, self-hosted, Docker)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all page routes, API routes, and server actions
2. Map data flow from `getServerSideProps`, `getStaticProps`, and server components to client
3. Search for all `dangerouslySetInnerHTML` usage across components
4. Review `next.config.js` for security headers, rewrites, redirects, and middleware config
5. Catalog all API routes in `pages/api/` or `app/api/` and check authentication
6. Check `.env`, `.env.local`, `.env.production` for secret management
7. Note Next.js version and whether using App Router (13+) or Pages Router

### Phase 2: getServerSideProps / Server Component Data Exposure

**Vulnerable: leaking server-side data to client**
```typescript
// VULNERABLE — passing all database fields to client (Pages Router)
export async function getServerSideProps(context) {
  const user = await db.users.findOne({ id: context.params.id });
  return {
    props: { user } // sends ALL user fields including password_hash, internal_id
  };
}

// VULNERABLE — API keys in server props
export async function getServerSideProps() {
  const data = await fetch('https://api.example.com/data', {
    headers: { Authorization: `Bearer ${process.env.API_SECRET}` }
  });
  const json = await data.json();
  return {
    props: {
      data: json,
      apiKey: process.env.API_SECRET // accidentally included in props
    }
  };
}

// VULNERABLE — Server Component passing secrets to Client Component (App Router)
// app/page.tsx (Server Component)
async function Page() {
  const config = {
    dbUrl: process.env.DATABASE_URL, // server-only
    apiKey: process.env.API_KEY,     // server-only
  };
  return <ClientComponent config={config} />; // serialized to client!
}
```

**Secure alternatives:**
```typescript
// SECURE — select only needed fields
export async function getServerSideProps(context) {
  const user = await db.users.findOne({
    where: { id: context.params.id },
    select: { name: true, email: true, bio: true } // explicit fields only
  });
  return { props: { user } };
}

// SECURE — keep server data on the server (App Router)
// app/page.tsx (Server Component)
async function Page() {
  const data = await fetchDataWithServerKey(); // key stays on server
  return <ClientComponent publicData={data.publicFields} />;
}

// SECURE — use 'server-only' package to prevent client import
// lib/db.ts
import 'server-only'; // build error if imported in client component
export async function getUser(id) { /* ... */ }
```

### Phase 3: API Route Authentication Gaps

**Vulnerable: unprotected API routes**
```typescript
// VULNERABLE — API route with no authentication (Pages Router)
// pages/api/users/delete.ts
export default async function handler(req, res) {
  const { userId } = req.body;
  await db.users.delete({ where: { id: userId } }); // no auth check!
  res.json({ success: true });
}

// VULNERABLE — partial auth (checks session but not authorization)
export default async function handler(req, res) {
  const session = await getSession(req);
  if (!session) return res.status(401).end();
  // Missing: does session.user have permission to delete this user?
  await db.users.delete({ where: { id: req.body.userId } });
  res.json({ success: true });
}

// VULNERABLE — GET API route with state-changing operation
// pages/api/approve/[id].ts
export default async function handler(req, res) {
  // GET request can be triggered by <img src="/api/approve/123">
  await db.orders.update({ where: { id: req.query.id }, data: { status: 'approved' } });
  res.json({ success: true });
}

// VULNERABLE — App Router route handler without auth
// app/api/admin/route.ts
export async function GET(request) {
  const data = await db.admin.findMany();
  return Response.json(data); // no auth!
}
```

**Secure alternatives:**
```typescript
// SECURE — authentication and authorization
export default async function handler(req, res) {
  if (req.method !== 'DELETE') return res.status(405).end();

  const session = await getSession(req);
  if (!session) return res.status(401).end();

  const targetUser = await db.users.findOne({ where: { id: req.body.userId } });
  if (session.user.role !== 'admin' && session.user.id !== targetUser.id) {
    return res.status(403).end();
  }

  await db.users.delete({ where: { id: req.body.userId } });
  res.json({ success: true });
}

// SECURE — App Router with middleware auth
// middleware.ts
export function middleware(request) {
  if (request.nextUrl.pathname.startsWith('/api/admin')) {
    const token = request.headers.get('Authorization');
    if (!verifyAdminToken(token)) {
      return new Response('Unauthorized', { status: 401 });
    }
  }
}
```

### Phase 4: Middleware Bypass via _next Paths

**Vulnerable: middleware that can be bypassed**
```typescript
// VULNERABLE — narrow matcher misses /_next/data paths (SSR page data)
export const config = { matcher: ['/dashboard/:path*', '/api/:path*'] };
// /_next/data/BUILD_ID/admin.json bypasses this matcher

// VULNERABLE — page path check does not cover data request paths
export function middleware(request) {
  if (request.nextUrl.pathname.startsWith('/admin')) {
    return checkAuth(request); // does NOT protect /_next/data/.../admin.json
  }
}
```

**Secure alternatives:**
```typescript
// SECURE — broad matcher covering everything except static assets
export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|public/).*)'],
};

// SECURE — extract page path from _next/data requests
export function middleware(request) {
  const path = request.nextUrl.pathname;
  let pagePath = path;
  if (path.startsWith('/_next/data/')) {
    pagePath = path.replace(/^\/_next\/data\/[^/]+/, '').replace(/\.json$/, '');
  }
  if (pagePath.startsWith('/admin')) return checkAuth(request);
}
```

### Phase 5: Server Actions Injection

**Vulnerable: server actions with insufficient validation**
```typescript
// VULNERABLE — server action without input validation (mass assignment)
'use server';
async function updateProfile(formData: FormData) {
  const name = formData.get('name') as string;
  const role = formData.get('role') as string; // attacker adds hidden field
  await db.users.update({ where: { id: currentUser.id }, data: { name, role } });
}

// VULNERABLE — server action without auth check
'use server';
async function deletePost(postId: string) {
  await db.posts.delete({ where: { id: postId } }); // no auth!
}
```

**Secure alternatives:**
```typescript
// SECURE — Zod validation + auth check in server action
'use server';
import { z } from 'zod';
const updateSchema = z.object({ name: z.string().min(1).max(100) }); // no role field

async function updateProfile(formData: FormData) {
  const session = await getServerSession();
  if (!session) throw new Error('Unauthorized');
  const data = updateSchema.parse({ name: formData.get('name') });
  await db.users.update({ where: { id: session.user.id }, data });
}

// SECURE — authorization check before mutation
async function deletePost(postId: string) {
  const session = await getServerSession();
  if (!session) throw new Error('Unauthorized');
  const post = await db.posts.findUnique({ where: { id: postId } });
  if (post.authorId !== session.user.id) throw new Error('Forbidden');
  await db.posts.delete({ where: { id: postId } });
}
```

### Phase 6: ISR Cache Poisoning

**Vulnerable: cached pages with tainted data**
```typescript
// VULNERABLE — on-demand ISR without validation
// pages/api/revalidate.ts
export default async function handler(req, res) {
  await res.revalidate(req.query.path); // anyone can trigger revalidation
  return res.json({ revalidated: true });
}

// VULNERABLE — Host header injection in ISR data fetching
export async function getServerSideProps({ req }) {
  const data = await fetch(`https://${req.headers.host}/api/data`);
  // Attacker sends Host: evil.com → fetches from evil.com, poisons cache
}
```

**Secure alternatives:**
```typescript
// SECURE — validate revalidation requests with secret token
export default async function handler(req, res) {
  if (req.query.secret !== process.env.REVALIDATION_SECRET) {
    return res.status(401).json({ message: 'Invalid token' });
  }
  await res.revalidate(req.query.path);
  return res.json({ revalidated: true });
}

// SECURE — use hardcoded base URL, not Host header
const BASE_URL = process.env.NEXT_PUBLIC_BASE_URL;
const data = await fetch(`${BASE_URL}/api/data`);
```

### Phase 7: Environment Variable Leakage

**Vulnerable: server secrets exposed to client**
```typescript
// VULNERABLE — NEXT_PUBLIC_ prefix exposes to client bundle
NEXT_PUBLIC_API_SECRET=sk_live_abc123  // .env — ends up in client JS

// VULNERABLE — publicRuntimeConfig exposes server values
module.exports = {
  publicRuntimeConfig: { apiSecret: process.env.API_SECRET } // in __NEXT_DATA__
};

// VULNERABLE — next.config.js env field inlines into ALL bundles
module.exports = { env: { API_KEY: process.env.API_KEY } };
```

**Secure alternatives:**
```typescript
// SECURE — no NEXT_PUBLIC_ prefix for secrets
NEXT_PUBLIC_API_URL=https://api.example.com  // public URL — safe
API_SECRET=sk_live_abc123                     // no prefix — server only

// SECURE — use 'server-only' to prevent client import
import 'server-only';
export const config = { apiSecret: process.env.API_SECRET };

// SECURE — access env only in server components / API routes
export async function GET() {
  const data = await fetch('https://api.example.com', {
    headers: { Authorization: `Bearer ${process.env.API_SECRET}` }
  });
  return Response.json(await data.json());
}
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| Data Exposure          | All DB fields in getServerSideProps props  | Select specific fields, 'server-only'       |
| API Auth Gaps          | API routes without session/role checks     | Auth + authz on every handler               |
| Middleware Bypass      | Narrow matcher, missing _next/data paths   | Broad matcher, page path extraction         |
| Server Action Inject   | No input validation, mass assignment       | Zod validation, explicit field allowlist     |
| ISR Cache Poisoning    | Unprotected revalidation endpoint          | Secret token, path allowlist                |
| Env Variable Leak      | `NEXT_PUBLIC_` with secrets, `env` config  | No prefix for secrets, 'server-only'        |
| XSS                    | `dangerouslySetInnerHTML` with user data   | DOMPurify, text rendering                   |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Next.js App Router and Pages Router have fundamentally different security patterns
- Server Components cannot use hooks or browser APIs — but their data can leak to client components
- `_next/data` paths are a known middleware bypass vector — always test
- Environment variables with `NEXT_PUBLIC_` prefix are embedded in the client bundle at build time
- Server actions include built-in CSRF protection, but custom form handlers may not
- ISR and SSG pages are served from cache — cache poisoning persists until next revalidation
- Deployment platform affects available security features (Vercel Edge vs self-hosted)
