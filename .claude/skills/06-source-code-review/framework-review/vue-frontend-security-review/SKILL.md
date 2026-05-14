---
name: vue-frontend-security-review
description: >
  Review Vue.js frontend source code for security vulnerabilities including v-html
  directive XSS, template compilation with user input, SSR hydration mismatch exploitation,
  Vuex state exposure, router guard bypass, dynamic component injection, and scoped slot
  abuse patterns.
  Use when reviewing Vue.js frontend source code for security vulnerabilities.
---

# Vue.js Frontend Security Review

## Purpose

Systematically identify security vulnerabilities in Vue.js applications by examining HTML
rendering directives, template compilation, server-side rendering hydration, state management,
client-side routing guards, dynamic component loading, and slot-based injection patterns.
Vue's template system escapes interpolation by default but provides explicit mechanisms to
render raw HTML.

## Prerequisites

- Access to the target Vue.js source code and `package.json`
- Familiarity with Vue component system (Options API and Composition API)
- Understanding of Vue's reactivity system and template compilation
- Knowledge of Vue version (2.x vs 3.x) — significant API and security differences
- Awareness of build toolchain (Vue CLI, Vite, Nuxt.js)

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all components that render user-controlled data from route params, forms, or APIs
2. Map data flow from `$route.params`, `$route.query`, form `v-model`, and API responses to templates
3. Search all `.vue` files for `v-html` directive usage
4. Review `vue.config.js` / `vite.config.js` for build configuration and environment variables
5. Catalog all route guards (beforeEach, beforeEnter) and their enforcement logic
6. Check for `Vue.compile()` or `new Function()` usage in the codebase
7. Note Vue version — Vue 2 and Vue 3 have different sanitization and compilation behavior

### Phase 2: v-html Directive XSS

Vue's `v-html` directive renders raw HTML without sanitization, similar to React's `dangerouslySetInnerHTML`.

**Vulnerable: v-html with user input**
```vue
<!-- VULNERABLE — user input rendered as raw HTML -->
<template>
  <div v-html="userComment"></div>
  <!-- If userComment = '<img src=x onerror=alert(document.cookie)>', XSS fires -->
</template>

<!-- VULNERABLE — markdown rendered without sanitization -->
<div v-html="marked(userContent)"></div>
<!-- marked does not sanitize — passes through script tags -->

<!-- VULNERABLE — server HTML or rich text editor output -->
<div v-html="serverHtml"></div>
<div v-html="editorOutput"></div>
```

**Secure alternatives:**
```vue
<!-- SECURE — use text interpolation (auto-escaped) -->
<template>
  <div>{{ userComment }}</div>
</template>

<!-- SECURE — sanitize before v-html -->
<template>
  <div v-html="sanitizedHtml"></div>
</template>
<script>
import DOMPurify from 'dompurify';
export default {
  computed: {
    sanitizedHtml() {
      return DOMPurify.sanitize(this.userComment, {
        ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p', 'br'],
        ALLOWED_ATTR: ['href', 'title']
      });
    }
  }
}
</script>
```

### Phase 3: Template Compilation with User Input

**Vulnerable: runtime template compilation from user data**
```javascript
// VULNERABLE — Vue.compile with user-controlled template string (Vue 2)
import Vue from 'vue';
const userTemplate = getUserInput();
const compiled = Vue.compile(`<div>${userTemplate}</div>`);
// Attacker: {{ constructor.constructor('alert(1)')() }}

// VULNERABLE — render function from user input
new Vue({
  template: userControlledString, // template injection
  data() { return { secret: 'hidden_value' }; }
});
// Attacker template: {{ secret }} — leaks component data

// VULNERABLE — component with dynamic template option
export default {
  template: `<div>${this.$route.query.content}</div>`, // SSTI
}

// VULNERABLE — using full build with compiler in production
// vue.config.js
module.exports = {
  runtimeCompiler: true // enables Vue.compile() at runtime
};
// Increases attack surface if any user input reaches template compilation
```

**Secure alternatives:**
```javascript
// SECURE — use runtime-only build (no template compiler)
// vue.config.js
module.exports = {
  runtimeCompiler: false // default — only pre-compiled templates
};

// SECURE — render function with explicit vnode creation
import { h } from 'vue';
export default {
  setup(props) {
    return () => h('div', {}, [props.userContent]); // text node, not HTML
  }
};

// SECURE — pass user data as props, not template strings
const DynamicContent = {
  props: ['content'],
  template: '<div>{{ content }}</div>' // static template, dynamic data
};

// SECURE — use v-if/v-else for conditional rendering
<template>
  <component :is="allowedComponent" :data="userData" />
</template>
```

### Phase 4: SSR Hydration Mismatch Exploitation

**Vulnerable: hydration mismatches that expose server data**
```javascript
// VULNERABLE — window.__NUXT__ exposes server state
// Nuxt serializes asyncData to window.__NUXT__ — visible in page source
export default {
  async asyncData() {
    const secretConfig = await fetchConfig(); // API keys, internal URLs
    return { secretConfig }; // serialized to HTML
  }
}

// VULNERABLE — CDN caches user-specific SSR pages
// If CDN caches page with user A's data, user B sees it

// VULNERABLE — error messages with stack traces in SSR state
return { error: e.message }; // may contain DB info, file paths
```

**Secure alternatives:**
```javascript
// SECURE — only public data in SSR state
export default {
  async asyncData() {
    return { publicData: await fetchPublicContent() };
  }
}

// SECURE — fetch sensitive data client-side only
async mounted() {
  this.userData = await fetchUserData(); // not in SSR state or page source
}

// SECURE — generic error messages and private cache headers
catch (e) { return { error: 'An error occurred.' }; }
res.setHeader('Cache-Control', 'private, no-store');
```

### Phase 5: Vuex/Pinia State Exposure

**Vulnerable: sensitive data in client-side store**
```javascript
// VULNERABLE — API keys in Vuex store (bundled into client JS)
const store = new Vuex.Store({
  state: { apiKey: process.env.VUE_APP_API_KEY, user: null }
});
// All store state is visible in Vue DevTools

// VULNERABLE — persisted store with auth tokens
const store = new Vuex.Store({
  plugins: [createPersistedState()], // writes to localStorage — accessible via XSS
  state: { authToken: '' }
});
```

**Secure alternatives:**
```javascript
// SECURE — store only public/UI data; use httpOnly cookies for auth tokens
const store = new Vuex.Store({
  state: { user: { name: '', email: '' }, ui: { theme: 'dark' } }
});

// SECURE — selective persistence (exclude sensitive fields)
plugins: [createPersistedState({ paths: ['ui.theme', 'ui.language'] })],

// SECURE — disable strict mode and logger in production
strict: process.env.NODE_ENV !== 'production',
```

### Phase 6: Router Guard Bypass

**Vulnerable: client-side only authorization**
```javascript
// VULNERABLE — guard relies on client-side state only
router.beforeEach((to, from, next) => {
  const isAdmin = store.state.user?.role === 'admin'; // client-side check only
  if (to.meta.requiresAdmin && !isAdmin) {
    next('/unauthorized');
  } else {
    next();
  }
  // Attacker modifies store state via DevTools → bypasses guard
});

// VULNERABLE — guard does not check nested routes
const routes = [{
  path: '/admin',
  component: AdminLayout,
  beforeEnter: authGuard, // only checks /admin, not children
  children: [
    { path: 'users', component: UserManagement }, // no guard!
    { path: 'settings', component: AdminSettings }, // no guard!
  ]
}];

// VULNERABLE — async guard race condition
router.beforeEach(async (to, from, next) => {
  const user = await checkAuth(); // slow network
  // Navigation may have already proceeded during await
  if (!user) next('/login');
  else next();
});
```

**Secure alternatives:**
```javascript
// SECURE — server-side authorization as primary control
// Client guards are UX only — server MUST verify on every API call
router.beforeEach(async (to, from, next) => {
  if (to.meta.requiresAuth) {
    try {
      await api.verifySession(); // server validates session
      next();
    } catch {
      next('/login');
    }
  } else {
    next();
  }
});

// SECURE — apply guards to parent route (inherits to children)
const routes = [{
  path: '/admin',
  component: AdminLayout,
  meta: { requiresAdmin: true }, // checked by global beforeEach
  children: [
    { path: 'users', component: UserManagement },
    { path: 'settings', component: AdminSettings },
  ]
}];

// SECURE — navigation guards in Vue 3 with proper async handling
router.beforeEach(async (to) => {
  if (to.meta.requiresAuth && !await isAuthenticated()) {
    return { name: 'Login' }; // Vue 3 style — returns route instead of next()
  }
});
```

### Phase 7: Dynamic Component Injection and Scoped Slot Abuse

**Dynamic component injection:**
```vue
<!-- VULNERABLE — user controls component name -->
<component :is="$route.query.widget" />
<!-- Attacker: ?widget=script → renders <script> tag in Vue 2 -->
```

**Scoped slot abuse:**
```vue
<!-- VULNERABLE — scoped slot exposes internal secrets -->
<data-provider v-slot="{ internalData, apiKey }">
  <div>{{ apiKey }}</div> <!-- third-party component leaks via slot props -->
</data-provider>
```

**Secure alternatives:**
```vue
<!-- SECURE — allowlist component names -->
<component :is="safeComponent" />
<script>
const ALLOWED = { chart: ChartWidget, table: TableWidget, text: TextWidget };
export default {
  computed: {
    safeComponent() { return ALLOWED[this.$route.query.widget] || TextWidget; }
  }
}
</script>

<!-- SECURE — slot props contain only safe, public data -->
<data-provider v-slot="{ displayName, publicStats }">
  <div>{{ displayName }}: {{ publicStats }}</div>
</data-provider>
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| XSS via v-html        | `v-html="userInput"`                       | Text interpolation `{{ }}`, DOMPurify       |
| Template Injection     | `Vue.compile(userString)`, `runtimeCompiler` | Runtime-only build, render functions       |
| SSR Data Leak          | Secrets in asyncData/window.__NUXT__       | Client-side fetch for sensitive data        |
| State Exposure         | API keys in Vuex, persisted auth tokens    | httpOnly cookies, selective persistence     |
| Guard Bypass           | Client-side role checks, missing child guards | Server-side auth, parent meta inheritance |
| Component Injection    | `<component :is="userInput">`              | Component name allowlist                    |
| Slot Data Leak         | Scoped slots exposing internal secrets     | Public-only slot props                      |

## Constraints

- This skill covers static source code analysis only — not runtime browser testing
- Vue's text interpolation `{{ }}` is safe by default — focus on `v-html` and template compilation
- Vue 2 and Vue 3 have different component resolution and sanitization behavior
- Nuxt.js SSR adds additional attack surface via `asyncData` and server middleware
- Client-side router guards are UX convenience only — always enforce authorization server-side
- Vue DevTools exposes all component state — never store secrets in reactive data
- Build configuration (VUE_APP_* env vars) determines what gets bundled into client code
- Third-party Vue plugins and components may use `v-html` internally — audit each
