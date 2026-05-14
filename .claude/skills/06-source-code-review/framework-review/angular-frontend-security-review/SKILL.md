---
name: angular-frontend-security-review
description: >
  Review Angular frontend source code for security vulnerabilities including
  bypassSecurityTrustHtml/Url/Script DomSanitizer bypass, innerHTML binding, template
  injection via user input, zone.js timing issues, HTTP interceptor gaps, and XSRF
  token handling misconfiguration.
  Use when reviewing Angular frontend source code for security vulnerabilities.
---

# Angular Frontend Security Review

## Purpose

Systematically identify security vulnerabilities in Angular applications by examining
DomSanitizer bypass usage, property binding patterns, template compilation, zone.js
behavior, HTTP client configuration, and cross-site request forgery protection. Angular
has strong built-in security defaults, but specific bypass patterns introduce real risks.

## Prerequisites

- Access to the target Angular source code and `package.json` / `angular.json`
- Familiarity with Angular component architecture, modules, and dependency injection
- Understanding of Angular's built-in sanitization and DomSanitizer service
- Knowledge of Angular version in use (significant security changes between major versions)
- Awareness of the HTTP interceptor chain and guard configuration

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all components that render user-controlled data from route params, forms, or API responses
2. Map data flow from `ActivatedRoute`, `FormControl`, `HttpClient` responses to template bindings
3. Search for all `DomSanitizer` injections and `bypassSecurityTrust*` calls
4. Review `angular.json` for build configuration, source map settings, and budget warnings
5. Catalog all HTTP interceptors and their ordering in the providers array
6. Check route guards (`CanActivate`, `CanLoad`) for authentication/authorization enforcement
7. Review `app.module.ts` and lazy-loaded modules for security-relevant imports

### Phase 2: DomSanitizer Bypass (bypassSecurityTrust*)

Angular sanitizes values bound to DOM properties by default. The `bypassSecurityTrust*` methods
explicitly disable this protection.

**Vulnerable: bypassing sanitization with user data**
```typescript
// VULNERABLE — bypassing HTML sanitization with user input
@Component({ template: '<div [innerHTML]="trustedHtml"></div>' })
export class CommentComponent {
  trustedHtml: SafeHtml;

  constructor(private sanitizer: DomSanitizer) {}

  ngOnInit() {
    // User input directly marked as trusted — XSS
    this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(this.userComment);
  }
}

// VULNERABLE — bypassing URL sanitization
const url = this.sanitizer.bypassSecurityTrustUrl(userProvidedUrl);
// Allows javascript:alert(1) in href bindings

// VULNERABLE — bypassing resource URL
const resourceUrl = this.sanitizer.bypassSecurityTrustResourceUrl(userUrl);
// Allows loading attacker-controlled scripts/iframes

// VULNERABLE — bypassing script sanitization
const script = this.sanitizer.bypassSecurityTrustScript(userCode);

// VULNERABLE — pipe that bypasses sanitization globally
@Pipe({ name: 'safeHtml' })
export class SafeHtmlPipe implements PipeTransform {
  constructor(private sanitizer: DomSanitizer) {}
  transform(value: string): SafeHtml {
    return this.sanitizer.bypassSecurityTrustHtml(value); // XSS for all uses
  }
}
// Used as: <div [innerHTML]="userInput | safeHtml"></div>
```

**Secure alternatives:**
```typescript
// SECURE — let Angular's default sanitization work
@Component({ template: '<div [innerHTML]="userComment"></div>' })
export class CommentComponent {
  userComment: string; // Angular auto-sanitizes innerHTML binding
}

// SECURE — if bypass is needed, sanitize first with DOMPurify
import DOMPurify from 'dompurify';
const clean = DOMPurify.sanitize(userComment);
this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(clean);

// SECURE — validate URLs before bypassing
const parsed = new URL(userUrl);
if (['https:', 'http:'].includes(parsed.protocol)) {
  this.safeUrl = this.sanitizer.bypassSecurityTrustUrl(userUrl);
}

// SECURE — use text interpolation (auto-escaped)
@Component({ template: '<div>{{ userComment }}</div>' })
```

### Phase 3: innerHTML Binding and Property Injection

**Vulnerable: innerHTML with unsanitized content**
```typescript
// VULNERABLE — innerHTML with server content that embeds user data
@Component({
  template: '<div [innerHTML]="htmlContent"></div>'
})
export class PageComponent {
  htmlContent: string;

  async ngOnInit() {
    // Server may return HTML containing unsanitized user data
    this.htmlContent = await this.api.getPageContent(this.pageId);
  }
}

// VULNERABLE — outerHTML manipulation via ElementRef
@Component({ template: '<div #target></div>' })
export class DangerousComponent {
  @ViewChild('target') target: ElementRef;

  ngAfterViewInit() {
    // Direct DOM manipulation bypasses Angular sanitization
    this.target.nativeElement.outerHTML = this.userData;
  }
}

// VULNERABLE — Renderer2 with user data
this.renderer.setProperty(element, 'innerHTML', userInput);
```

**Secure alternatives:**
```typescript
// SECURE — Angular sanitizes [innerHTML] by default
// But ensure server-side content is also sanitized before sending

// SECURE — use Angular's built-in text interpolation
@Component({ template: '<div>{{ content }}</div>' })

// SECURE — use DomSanitizer.sanitize() explicitly for known HTML
const sanitized = this.sanitizer.sanitize(SecurityContext.HTML, rawHtml);

// SECURE — avoid direct DOM manipulation
// Use Angular bindings instead of ElementRef.nativeElement
```

### Phase 4: Template Injection via User Input

**Vulnerable: dynamic template compilation with user data**
```typescript
// VULNERABLE — dynamic component compilation with user template (Angular < 13)
@Component({ template: '' })
export class DynamicComponent {
  compileTemplate(userTemplate: string) {
    const component = Component({ template: userTemplate })(class {});
    const module = NgModule({ declarations: [component] })(class {});
    // User controls the template — can access component context
  }
}

// VULNERABLE — JIT compiler in production
// angular.json: "aot": false
// JIT mode allows template compilation at runtime — increases attack surface

// VULNERABLE — interpolation in attribute context
@Component({
  template: `<a href="{{ userUrl }}">Link</a>`
  // While Angular sanitizes href, template syntax errors
  // or version-specific bugs may bypass protection
})
```

**Secure alternatives:**
```typescript
// SECURE — use AOT compilation (default since Angular 9)
// angular.json: "aot": true
// AOT compiles templates at build time — no runtime template injection

// SECURE — use ng-container with ngSwitch for dynamic content
@Component({
  template: `
    <ng-container [ngSwitch]="contentType">
      <app-text *ngSwitchCase="'text'" [data]="content"></app-text>
      <app-image *ngSwitchCase="'image'" [data]="content"></app-image>
      <app-default *ngSwitchDefault [data]="content"></app-default>
    </ng-container>
  `
})

// SECURE — use ComponentFactoryResolver with predefined components
const factories = new Map([
  ['text', TextComponentFactory],
  ['image', ImageComponentFactory],
]);
```

### Phase 5: Zone.js Timing Issues and Change Detection

**Vulnerable: security checks affected by zone.js timing**
```typescript
// VULNERABLE — secret data loaded before auth check completes
async ngOnInit() {
  this.secretData = await this.api.getSecret(); // loaded immediately
  this.isAuthorized = await this.auth.checkAccess(); // checked later
  // Brief window where secretData is in DOM before auth resolves
}

// VULNERABLE — security state changes outside zone (no change detection)
this.ngZone.runOutsideAngular(() => {
  this.userRole = fetchedRole; // UI shows stale authorization state
});
```

**Secure alternatives:**
```typescript
// SECURE — load data only after authorization succeeds
async ngOnInit() {
  this.isAuthorized = await this.auth.checkAccess();
  if (this.isAuthorized) this.secretData = await this.api.getSecret();
}

// SECURE — use route guards (block navigation before component loads)
{ path: 'secret', component: SecretComponent, canActivate: [AuthGuard] }

// SECURE — security state changes inside zone
this.ngZone.run(() => { this.userRole = fetchedRole; });
```

### Phase 6: HTTP Interceptor Gaps

**Vulnerable: interceptor chain misconfiguration**
```typescript
// VULNERABLE — auth interceptor only covers /api/ (misses /internal/, /admin/)
intercept(req: HttpRequest<any>, next: HttpHandler) {
  if (req.url.startsWith('/api/')) { // narrow match
    req = req.clone({ setHeaders: { Authorization: `Bearer ${this.token}` } });
  }
  return next.handle(req);
}

// VULNERABLE — error interceptor swallows 401/403
catchError(err => {
  console.error(err);
  return of(new HttpResponse({ body: {} })); // silently succeeds on auth failure
})
```

**Secure alternatives:**
```typescript
// SECURE — default-add auth; only skip for public URLs
private publicUrls = ['/api/public/', '/assets/'];
intercept(req: HttpRequest<any>, next: HttpHandler) {
  const isPublic = this.publicUrls.some(url => req.url.startsWith(url));
  if (!isPublic && this.authService.token) {
    req = req.clone({ setHeaders: { Authorization: `Bearer ${this.authService.token}` } });
  }
  return next.handle(req);
}

// SECURE — propagate errors, handle 401 with redirect
catchError(err => {
  if (err.status === 401) { this.authService.logout(); this.router.navigate(['/login']); }
  return throwError(() => err);
})
```

### Phase 7: XSRF Token Handling

**Vulnerable: misconfigured CSRF protection**
```typescript
// VULNERABLE — XSRF module not imported
// Missing: HttpClientXsrfModule in imports

// VULNERABLE — custom header name mismatch with server
HttpClientModule,
HttpClientXsrfModule.withOptions({
  cookieName: 'XSRF-TOKEN',    // must match server's cookie name
  headerName: 'X-WRONG-HEADER', // server expects X-XSRF-TOKEN — mismatch!
})

// VULNERABLE — XSRF skipped for state-changing requests
this.http.post('/api/transfer', data); // if interceptor doesn't add XSRF token

// VULNERABLE — absolute URLs bypass Angular's XSRF interceptor
this.http.post('https://api.example.com/transfer', data);
// Angular's built-in XSRF interceptor only adds tokens to relative URLs
```

**Secure alternatives:**
```typescript
// SECURE — configure XSRF module with correct names
imports: [
  HttpClientModule,
  HttpClientXsrfModule.withOptions({
    cookieName: 'XSRF-TOKEN',
    headerName: 'X-XSRF-TOKEN',
  }),
]

// SECURE — custom interceptor for absolute URLs
@Injectable()
export class XsrfInterceptor implements HttpInterceptor {
  constructor(private tokenService: HttpXsrfTokenExtractor) {}

  intercept(req: HttpRequest<any>, next: HttpHandler) {
    const token = this.tokenService.getToken();
    if (token && !req.headers.has('X-XSRF-TOKEN')) {
      req = req.clone({ setHeaders: { 'X-XSRF-TOKEN': token } });
    }
    return next.handle(req);
  }
}

// SECURE — ensure SameSite cookie attribute on server side
// Set-Cookie: XSRF-TOKEN=abc; SameSite=Strict; Secure
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                                | Secure Alternative                          |
|------------------------|--------------------------------------------------|---------------------------------------------|
| XSS via Bypass         | `bypassSecurityTrustHtml(userInput)`             | Default sanitization, DOMPurify then bypass |
| innerHTML XSS          | `[innerHTML]` with unsanitized server content    | Text interpolation, explicit sanitize()     |
| Template Injection     | Dynamic `Component({ template: userInput })`     | AOT compilation, predefined components      |
| DOM Manipulation       | `ElementRef.nativeElement.outerHTML = input`      | Angular bindings, Renderer2 with safe values|
| Zone.js Timing         | Loading data before auth check completes         | Route guards, sequential async/await        |
| Interceptor Gaps       | Auth interceptor only covers some URLs           | Default-deny, public URL allowlist          |
| XSRF Misconfiguration  | Missing module or header name mismatch           | Correct withOptions(), custom interceptor   |

## Constraints

- This skill covers static source code analysis only — not runtime browser testing
- Angular's built-in sanitization is strong — most XSS requires explicit bypass calls
- AOT compilation (default since Angular 9) eliminates runtime template injection
- DomSanitizer bypass methods are the primary Angular-specific XSS vector
- Angular Universal (SSR) has additional concerns similar to Next.js
- Ivy renderer (Angular 9+) has different sanitization internals than View Engine
- Third-party Angular libraries may use bypassSecurityTrust* internally — audit each
- Angular CLI version affects build security defaults (source maps, optimization)
