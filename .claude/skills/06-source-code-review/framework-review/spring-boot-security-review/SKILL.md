---
name: spring-boot-security-review
description: >
  Review Spring Boot source code for security vulnerabilities including SpEL injection,
  Actuator endpoint exposure, @RequestParam/@PathVariable binding issues, Thymeleaf SSTI
  via th:utext, CORS configuration, CSRF token handling, Spring Security filter chain
  ordering, and JPA injection patterns.
  Use when reviewing Spring Boot source code for security vulnerabilities.
---

# Spring Boot Security Review

## Purpose

Systematically identify security vulnerabilities in Spring Boot applications by examining
expression language evaluation, management endpoint exposure, request parameter binding,
template rendering, cross-origin configuration, CSRF protection, security filter pipeline,
and JPA/Hibernate query construction. Spring Boot's auto-configuration provides sensible
defaults, but misconfigurations and explicit overrides introduce serious risks.

## Prerequisites

- Access to the target Spring Boot source code and `pom.xml` / `build.gradle`
- Familiarity with Spring MVC, Spring Security, and Spring Data JPA
- Understanding of Spring Boot auto-configuration and properties system
- Knowledge of the Spring Boot version and its bundled dependency versions
- Awareness of `application.properties` / `application.yml` configuration files

## Core Workflow

### Phase 1: Inventory and Attack Surface Mapping

1. Identify all `@RestController`, `@Controller`, `@RequestMapping` endpoints
2. Map data flow from `@RequestParam`, `@PathVariable`, `@RequestBody` to processing logic
3. Review `pom.xml`/`build.gradle` for Spring Boot version and known CVEs (Log4Shell, Spring4Shell)
4. Check `application.properties`/`application.yml` for security settings
5. Catalog Spring Security configuration classes (`@EnableWebSecurity`, `SecurityFilterChain`)
6. Search for Actuator endpoints and their exposure settings
7. Note profile-specific configurations (`application-prod.yml`, `application-dev.yml`)

### Phase 2: Spring Expression Language (SpEL) Injection

SpEL is extremely powerful and can execute arbitrary Java code when evaluated with user input.

**Vulnerable: SpEL evaluation of user input**
```java
// VULNERABLE — SpEL expression from user input
@GetMapping("/search")
public String search(@RequestParam String query) {
    ExpressionParser parser = new SpelExpressionParser();
    Expression exp = parser.parseExpression(query); // RCE
    return exp.getValue().toString();
    // Attacker: ?query=T(java.lang.Runtime).getRuntime().exec('id')
}

// VULNERABLE — @Value with externalized SpEL
// If application.properties is modifiable:
// app.greeting=#{T(java.lang.Runtime).getRuntime().exec('id')}
@Value("#{${app.greeting}}")
private String greeting;

// VULNERABLE — Spring Data @Query with SpEL
@Query("SELECT u FROM User u WHERE u.name = ?#{#name}")
// Normally safe, but custom SpEL functions may introduce risk

// VULNERABLE — Thymeleaf preprocessing with SpEL
// th:text="__${userInput}__" — preprocessed expressions evaluate user input
// Attacker: ${T(java.lang.Runtime).getRuntime().exec('id')}

// VULNERABLE — Spring Cloud Function routing
// X-Spring-Cloud-Function-Routing-Expression header evaluated as SpEL (CVE-2022-22963)
```

**Secure alternatives:**
```java
// SECURE — use SimpleEvaluationContext (restricts type references and constructors)
ExpressionParser parser = new SpelExpressionParser();
SimpleEvaluationContext context = SimpleEvaluationContext
    .forReadOnlyDataBinding()
    .build();
Expression exp = parser.parseExpression(userInput);
Object result = exp.getValue(context); // no T(), no Runtime access

// SECURE — never evaluate user input as SpEL
// Use switch/case or lookup maps instead
Map<String, Supplier<String>> operations = Map.of(
    "greeting", () -> "Hello",
    "farewell", () -> "Goodbye"
);
String result = operations.getOrDefault(query, () -> "Unknown").get();

// SECURE — use parameterized queries instead of SpEL in @Query
@Query("SELECT u FROM User u WHERE u.name = :name")
List<User> findByName(@Param("name") String name);
```

### Phase 3: Actuator Endpoint Exposure

**Vulnerable: management endpoints accessible without authentication**
```yaml
# VULNERABLE — all actuator endpoints exposed (env, heapdump, beans, jolokia)
management:
  endpoints:
    web:
      exposure:
        include: "*"  # /actuator/heapdump leaks passwords from JVM heap
  endpoint:
    env:
      show-values: ALWAYS  # shows secrets in environment variables
```

```java
// VULNERABLE — Actuator endpoints not in Spring Security rules
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/api/**").authenticated()
    // /actuator/** not mentioned — defaults to permitAll
);
```

**Secure alternatives:**
```yaml
# SECURE — expose only health/info, separate management port
management:
  endpoints:
    web:
      exposure:
        include: "health,info"
  endpoint:
    env:
      show-values: NEVER
  server:
    port: 9090
```

```java
// SECURE — protect actuator with Spring Security
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/actuator/health").permitAll()
    .requestMatchers("/actuator/**").hasRole("ADMIN")
    .requestMatchers("/api/**").authenticated()
    .anyRequest().denyAll()
);
```

### Phase 4: Request Parameter Binding Issues

**Vulnerable: mass assignment via @ModelAttribute**
```java
// VULNERABLE — binding all request params to entity
@PostMapping("/users/update")
public String updateUser(@ModelAttribute User user) {
    userRepository.save(user); // binds all params including 'role', 'isAdmin'
    return "redirect:/users";
    // Attacker sends: role=ADMIN&isAdmin=true
}

// VULNERABLE — @RequestBody binds all JSON fields
@PostMapping("/register")
public ResponseEntity<User> register(@RequestBody User user) {
    userRepository.save(user); // all fields from JSON body bound
}

// VULNERABLE — Spring4Shell pattern (CVE-2022-22965)
// Class.module.classLoader manipulation via parameter binding
// GET /user?class.module.classLoader.resources.context.parent.pipeline.first.pattern=...
```

**Secure alternatives:**
```java
// SECURE — use DTO with only allowed fields
public class UserUpdateDTO {
    private String name;
    private String email;
    // No role, isAdmin, or other privileged fields
}

@PostMapping("/users/update")
public String updateUser(@Valid @RequestBody UserUpdateDTO dto, Principal principal) {
    User user = userRepository.findById(principal.getName());
    user.setName(dto.getName());
    user.setEmail(dto.getEmail());
    userRepository.save(user);
    return "redirect:/users";
}

// SECURE — use @InitBinder to restrict binding
@InitBinder
public void initBinder(WebDataBinder binder) {
    binder.setDisallowedFields("id", "role", "isAdmin", "class.*");
}

// SECURE — use Jackson @JsonIgnoreProperties
@JsonIgnoreProperties(ignoreUnknown = true)
public class UserDTO {
    private String name;
    private String email;
}
```

### Phase 5: Thymeleaf Server-Side Template Injection

**Vulnerable: user input in Thymeleaf template expressions**
```java
// VULNERABLE — th:utext renders unescaped HTML
// template.html: <div th:utext="${userComment}"></div>
// XSS if userComment contains <script>alert(1)</script>

// VULNERABLE — view name from user input
@GetMapping("/page")
public String viewPage(@RequestParam String name) {
    return name; // Thymeleaf resolves this as template name
    // Attacker: ?name=__${T(java.lang.Runtime).getRuntime().exec('id')}__::.x
    // SpEL in template name is evaluated (Thymeleaf preprocessing)
}

// VULNERABLE — fragment expression with user input
@GetMapping("/fragment")
public String fragment(@RequestParam String section) {
    return "page :: " + section; // fragment selector injection
    // Attacker: ?section=${T(java.lang.Runtime).getRuntime().exec('id')}
}

// VULNERABLE — redirect with user input in template expression
@GetMapping("/redirect")
public String redirect(@RequestParam String url) {
    return "redirect:" + url; // open redirect
}
```

**Secure alternatives:**
```java
// SECURE — use th:text for auto-escaped output
// template.html: <div th:text="${userComment}"></div>

// SECURE — validate view name against allowlist
private static final Set<String> ALLOWED_VIEWS = Set.of("home", "about", "contact");

@GetMapping("/page")
public String viewPage(@RequestParam String name) {
    if (!ALLOWED_VIEWS.contains(name)) {
        return "error/404";
    }
    return name;
}

// SECURE — return ModelAndView instead of string
@GetMapping("/page")
public ModelAndView viewPage() {
    return new ModelAndView("staticTemplate"); // hardcoded template name
}

// SECURE — validate redirect URLs
@GetMapping("/redirect")
public String redirect(@RequestParam String url) {
    URI uri = URI.create(url);
    if (uri.getHost() != null) {
        return "redirect:/"; // block absolute URLs
    }
    return "redirect:" + url; // only relative paths
}
```

### Phase 6: CORS and CSRF Configuration

**CORS misconfiguration:**
```java
// VULNERABLE — allow all origins with credentials
registry.addMapping("/**").allowedOrigins("*").allowCredentials(true);

// VULNERABLE — @CrossOrigin on controller without restriction
@CrossOrigin @RestController
public class ApiController { /* ... */ }
```

**CSRF misconfiguration:**
```java
// VULNERABLE — CSRF disabled globally or for all APIs
http.csrf(csrf -> csrf.disable());
http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/**")); // all API unprotected
```

**Secure alternatives:**
```java
// SECURE — strict CORS
registry.addMapping("/api/**")
    .allowedOrigins("https://app.example.com")
    .allowedMethods("GET", "POST", "PUT", "DELETE")
    .allowCredentials(true);

// SECURE — CSRF with cookie token for SPAs
http.csrf(csrf -> csrf
    .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));

// SECURE — disable CSRF only for stateless token-authenticated APIs
http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/public/**"))
    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
```

### Phase 7: Spring Security Filter Chain and JPA Injection

**Security filter chain issues:**
```java
// VULNERABLE — permissive security rules
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
        .anyRequest().permitAll() // everything is public!
    );
    return http.build();
}

// VULNERABLE — order matters — first match wins
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/**").permitAll() // matches everything first!
    .requestMatchers("/admin/**").hasRole("ADMIN") // never reached
);

// VULNERABLE — multiple SecurityFilterChain beans without @Order
@Bean
public SecurityFilterChain apiChain(HttpSecurity http) { /* ... */ }
@Bean
public SecurityFilterChain webChain(HttpSecurity http) { /* ... */ }
// Without @Order, processing order is undefined
```

**JPA/Hibernate injection:**
```java
// VULNERABLE — JPQL string concatenation
@Repository
public class UserRepository {
    @PersistenceContext
    private EntityManager em;

    public List<User> search(String name) {
        return em.createQuery(
            "SELECT u FROM User u WHERE u.name = '" + name + "'"  // JPQL injection
        ).getResultList();
    }
}

// VULNERABLE — native query with string concatenation
@Query(value = "SELECT * FROM users WHERE name = '" + "#name" + "'", nativeQuery = true)
List<User> findByName(@Param("name") String name);

// VULNERABLE — Criteria API with user input in literal
CriteriaBuilder cb = em.getCriteriaBuilder();
Predicate p = cb.like(root.get("name"), "%" + userInput + "%");
// Criteria API escapes by default, but check custom implementations
```

**Secure alternatives:**
```java
// SECURE — specific-to-general rule ordering
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .requestMatchers("/api/**").authenticated()
    .requestMatchers("/public/**").permitAll()
    .anyRequest().denyAll() // deny by default
);

// SECURE — explicit @Order for multiple chains
@Bean @Order(1)
public SecurityFilterChain apiChain(HttpSecurity http) { /* ... */ }
@Bean @Order(2)
public SecurityFilterChain webChain(HttpSecurity http) { /* ... */ }

// SECURE — parameterized JPQL
return em.createQuery("SELECT u FROM User u WHERE u.name = :name", User.class)
    .setParameter("name", name)
    .getResultList();

// SECURE — Spring Data JPA method naming (auto-parameterized)
List<User> findByNameContaining(String name);
```

## Quick Reference

| Vulnerability Class     | Dangerous Pattern                          | Secure Alternative                          |
|------------------------|--------------------------------------------|---------------------------------------------|
| SpEL Injection         | `parser.parseExpression(userInput)`        | `SimpleEvaluationContext`, explicit logic    |
| Actuator Exposure      | `include: "*"` on application port         | Health/info only, separate port, auth       |
| Mass Assignment        | `@ModelAttribute Entity`, no DTO           | DTOs with explicit fields, `@InitBinder`    |
| Thymeleaf SSTI         | `th:utext`, view name from user input      | `th:text`, view name allowlist              |
| CORS Misconfiguration  | `allowedOrigins("*")` + credentials        | Explicit origin allowlist                   |
| CSRF Disabled          | `csrf.disable()` with session auth         | CSRF token repository, stateless for APIs   |
| Filter Chain Order     | `permitAll()` before specific rules        | Specific-to-general ordering, denyAll default|
| JPA Injection          | String concatenation in JPQL/native query  | `:param` with setParameter, derived queries |

## Constraints

- This skill covers static source code analysis only — not runtime testing
- Spring Boot auto-configuration can silently enable/disable security features — check effective config
- Actuator endpoints are one of the most common Spring Boot exposures — always check
- SpEL injection requires the full build context to assess — check all property sources
- Thymeleaf SSTI via view name resolution was patched in Thymeleaf 3.0.12+ but legacy apps remain vulnerable
- Spring Security rule ordering is critical — first matching rule wins
- Spring Data JPA derived queries (findBy*) are safe; focus on @Query with string concatenation
- Profile-specific properties may override production security settings — check all profiles
