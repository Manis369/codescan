# Language Pack: Java / Kotlin / JVM (Spring, Jakarta EE, Micronaut, Quarkus, legacy servlet stacks)

> Loaded by Phase 1 (recon) when the repo contains `pom.xml`, `build.gradle*`,
> `settings.gradle*`, `mvnw`/`gradlew`, or a meaningful share of `.java` /
> `.kt` / `.groovy` / `.jsp` files. Trace agents read it as reference material.
> It lists **where to look** and **what is usually safe**; it never replaces
> the gates in `phase2_shared.md`. Every claim must still be backed by code you
> read (`file:line`). If the repo contradicts this pack, the repo wins.

## 1. Detection & scope

- Multi-module builds: read the root `pom.xml` `<modules>` or
  `settings.gradle` `include(...)` to enumerate modules. Classify: modules with
  `spring-boot-starter-web`/`webflux`, `jakarta.servlet`, JAX-RS, Micronaut
  `@Controller`, Quarkus `quarkus-resteasy*` → web entry points; modules with
  Kafka/JMS/RabbitMQ listeners or `@Scheduled` → consumers; `main(String[])`
  with picocli/args4j → CLI; libraries → shared code.
- Framework version matters: Spring Security 5 vs 6 (`WebSecurityConfigurerAdapter`
  vs `SecurityFilterChain`, `antMatchers` vs `requestMatchers`), Jackson
  default typing, Log4j 2 < 2.17 (JNDI lookups), Struts 2, `javax.*` vs `jakarta.*`.

## 2. Exclusions (in addition to Operating Principle #5)

Exclude: `**/src/test/**`, `**/src/it/**`, `**/src/integrationTest/**`,
`**/*Test.java`, `**/*Tests.java`, `**/*IT.java`, `**/*Spec.groovy`,
`**/target/**`, `**/build/**`, `**/.gradle/**`, `**/generated-sources/**`,
`**/generated/**`, OpenAPI/WSDL/protobuf generated packages
(`**/openapi/**/model/**` when produced by a generator plugin), `**/*.class`.

**Do audit** (security-relevant config): `application*.properties|yml`
(non-test profiles), `bootstrap*.yml`, `web.xml` (`<security-constraint>`,
`<filter-mapping>`, `<session-config>`), `struts.xml`, Spring Security
configuration classes, `logback*.xml`/`log4j2*.xml` (lookups, appenders that
ship logs externally), `server.xml`/`context.xml` if checked in.

## 3. Entry points & input sources

| Kind | Where to look | Inputs |
|---|---|---|
| Spring MVC | `@RestController`, `@Controller`, `@RequestMapping`, `@{Get,Post,Put,Patch,Delete}Mapping` | `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@ModelAttribute` (**and un-annotated POJO params — bound from request params**), `MultipartFile`, `HttpServletRequest` getters, `@MatrixVariable` |
| Spring WebFlux | `RouterFunction`/`route(...)`, `ServerRequest` | `pathVariable`, `queryParam`, `bodyToMono`, headers |
| JAX-RS / Jakarta REST | `@Path`, `@GET/@POST/...` | `@QueryParam`, `@PathParam`, `@FormParam`, `@HeaderParam`, `@CookieParam`, `@BeanParam`, entity params |
| Servlets / filters | `extends HttpServlet` (`doGet/doPost/service`), `@WebServlet`, `Filter.doFilter`, `OncePerRequestFilter`, `HandlerInterceptor.preHandle` | `getParameter*`, `getHeader*`, `getCookies`, `getInputStream`, `getRequestURI`/`getPathInfo`/`getServletPath`, `getQueryString` |
| Legacy MVC | Struts 2 `ActionSupport` (every setter is bound — OGNL), Struts 1 `ActionForm`, JSF managed beans (`@ManagedBean`, `@Named` + EL), Spring Web Flow, JSP scriptlets `<% %>` | bound properties, `${param.x}` in JSP |
| GraphQL | `@QueryMapping`/`@MutationMapping`/`@SchemaMapping` (Spring GraphQL), `GraphQLQueryResolver` | arguments |
| gRPC | classes extending `*ImplBase` | request message fields, `Metadata` |
| Messaging | `@KafkaListener`, `@JmsListener`, `@RabbitListener`, `@SqsListener`, `@StreamListener`/functional `Consumer<>` beans, `MessageListener.onMessage` | payload, headers |
| WebSocket | `@MessageMapping` (STOMP), `@ServerEndpoint` `@OnMessage`, `WebSocketHandler` | message payloads |
| Scheduled / batch | `@Scheduled`, Quartz `Job.execute`, Spring Batch readers | store-backed inputs (second-order) |
| CLI | `public static void main(String[] args)`, picocli `@Option`/`@Parameters` | args |
| Infrastructure endpoints | Spring Boot Actuator (`management.endpoints.web.exposure.include`, especially `*`, `env`, `heapdump`, `jolokia`, `gateway`, `loggers`, `shutdown`, `threaddump`, `httpexchanges`), `management.server.port`, H2 console (`spring.h2.console.enabled`), Swagger UI, JMX/RMI ports, Hazelcast/Ignite/Akka remoting, Jolokia | verify exposure + auth *in code/config* |

**Data binding trap (sibling input rule):** an un-annotated or
`@ModelAttribute` POJO parameter binds every setter (nested paths like
`user.role`, `address.owner.id` too). `@RequestBody` with Jackson binds every
property unless `@JsonIgnore`/`@JsonProperty(access = READ_ONLY)`/DTO
separation. `@InitBinder` with `setAllowedFields`/`setDisallowedFields`
restricts it — read it. Enumerate all bound fields.

**Forwarded headers:** `server.forward-headers-strategy=native|framework`,
`ForwardedHeaderFilter`, Tomcat `RemoteIpValve` with a permissive
`internalProxies` → `request.getRemoteAddr()`, scheme, host become
attacker-controlled. `request.getRequestURL()`/`Host` header used for links
(password reset poisoning).

## 4. Authentication / authorization evidence (Threat Model fields)

- *App-layer auth enforcement*: Spring Security `SecurityFilterChain` with
  `authorizeHttpRequests(...)` rules — read rule order (first match wins),
  `permitAll()` patterns, `anyRequest().authenticated()` presence,
  matcher semantics (`requestMatchers("/admin")` vs `"/admin/**"`; Spring 5
  `antMatchers` vs `mvcMatchers` trailing-slash/suffix differences), and
  `web.ignoring()` (bypasses the whole chain). JAX-RS: `@RolesAllowed`,
  `ContainerRequestFilter`. Servlet: `web.xml` `<security-constraint>` —
  check every `<http-method>` (omitting methods leaves others unprotected).
- *Caller identity binding*: `oauth2ResourceServer().jwt()` with a
  `JwtDecoder` that validates signature (JWK set / issuer URI) — check custom
  `JwtDecoder`s, `NimbusJwtDecoder` validators, issuer/audience validators;
  `jjwt` `Jwts.parser().setSigningKey(...).parseClaimsJws(...)` (vs
  `parseClaimsJwt`/`parse` = unsigned!), `java-jwt` `JWT.require(alg).build().verify`
  (vs `JWT.decode` = no verification); SAML/OIDC client config; mTLS
  (`server.ssl.client-auth=need`, not `want`).
- *Per-resource authorization*: `@PreAuthorize("@authz.canRead(#id, authentication)")`,
  `@PostAuthorize`, `@PostFilter`, ACL services, repository queries filtered
  by the principal (`findByIdAndOwnerId(id, principal.getId())`), Hibernate
  `@Filter` keyed on tenant from the security context.
- **Not evidence**: `@Secured`/`hasRole` alone for resource ownership;
  `@PreAuthorize` on an interface method when proxies are not in play
  (self-invocation bypasses Spring AOP); method security not enabled
  (`@EnableMethodSecurity`/`@EnableGlobalMethodSecurity` absent → annotations
  are ignored); principals built from unverified headers in a custom filter.

## 5. Sink reference (adapt to what you find)

### INJ
- **SQL / JPQL / HQL**: `Statement.execute*(String)` with concatenation,
  `Connection.prepareStatement(concat)` (preparing a concatenated string is
  still injectable), `JdbcTemplate.query/update/queryForList(concat)`,
  `NamedParameterJdbcTemplate` with concatenated SQL,
  `EntityManager.createQuery/createNativeQuery(concat)`,
  `Session.createQuery/createSQLQuery(concat)`, Spring Data `@Query` with
  SpEL `?#{...}` on untrusted input, `CriteriaBuilder` with
  `cb.literal`/expression strings, MyBatis `${}` (unsafe) vs `#{}` (safe),
  jOOQ `DSL.field/condition(String)` and `.plainSQL`, dynamic `ORDER BY`
  columns, R2DBC `DatabaseClient.sql(concat)`.
- **OS command**: `Runtime.getRuntime().exec(String)` (tokenized, no shell —
  injection only if `sh -c`/`cmd /c` or argument injection),
  `ProcessBuilder(...)` with `bash -c`, Apache Commons Exec `CommandLine.parse`.
- **Path traversal**: `new File(base, user)`, `Paths.get/Path.of(base, user)`,
  `base.resolve(user)` (absolute `user` replaces `base`), `Files.*`,
  `FileInputStream/FileOutputStream`, `ResourceLoader.getResource(user)`
  (`file:`/`classpath:`/`url:` prefixes), `ServletContext.getResource(AsStream)`,
  `MultipartFile.getOriginalFilename()` / `transferTo`, `ZipInputStream`/
  `ZipFile` entry names (Zip Slip), Spring `ResourceHttpRequestHandler`
  custom locations. Safe pattern: `normalize()` + `toRealPath()` +
  `startsWith(baseRealPath)`.
- **SSRF / URL**: `new URL(user).openConnection/openStream`, `RestTemplate`,
  `WebClient`, `HttpClient` (java.net.http), Apache/OkHttp clients, Feign
  clients with `@RequestLine`/URL params, `UriComponentsBuilder.fromHttpUrl(user)`,
  `ImageIO.read(URL)`, XML/XSLT `document()` resolution, JDBC URLs from
  input (H2/`jdbc:` driver attacks).
- **XSS**: Thymeleaf `th:utext`, `[(${...})]` (unescaped inline) vs safe
  `th:text`/`[[${...}]]`; JSP `<%= %>`, `${...}` EL in JSP (NOT escaped unless
  `<c:out>`/`fn:escapeXml`), `<c:out escapeXml="false">`; FreeMarker with
  `?no_esc` or auto-escaping disabled; Velocity (no auto-escape by default);
  `@ResponseBody String` returned with `text/html`; `response.getWriter().write`.
- **Open redirect**: `"redirect:" + user`, `response.sendRedirect(user)`,
  `RedirectView(user)`, `ResponseEntity.status(FOUND).location(URI.create(user))`,
  Spring Security `SavedRequestAwareAuthenticationSuccessHandler` with
  `targetUrlParameter`.
- **XXE**: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`,
  `TransformerFactory`, `SchemaFactory`, `Validator`, `XMLReader`,
  `SAXBuilder` (JDOM), `SAXReader` (dom4j), `Unmarshaller` (JAXB) on raw
  streams — vulnerable unless `disallow-doctype-decl` (or external
  entities/DTD loading disabled, `ACCESS_EXTERNAL_DTD/SCHEMA = ""`). Jackson
  `XmlMapper` is safe by default (StAX with DTD support disabled in recent
  versions — verify version).
- **Expression / template injection (CWE-917/CWE-94/CWE-1336)**: SpEL
  `SpelExpressionParser.parseExpression(user)` evaluated with
  `StandardEvaluationContext` (`SimpleEvaluationContext` is restricted), OGNL
  (Struts), MVEL, JEXL, EL `ELProcessor.eval`, `ScriptEngineManager`
  (Nashorn/Graal JS) `eval(user)`, Groovy `GroovyShell.evaluate`,
  FreeMarker/Velocity/Thymeleaf templates **from** user input, Thymeleaf
  view-name injection (`return "user/" + lang;` with `__${...}__`
  preprocessing), `@Value("#{...}")` built from input.
- **LDAP**: `DirContext.search(base, "(uid=" + user + ")", ...)`,
  `LdapTemplate.search` with string filters (use `LdapQueryBuilder`/
  `EqualsFilter`/`LdapEncoder.filterEncode`).
- **JNDI / log lookup**: `InitialContext.lookup(user)` (CWE-74/502),
  Log4j 2 < 2.15 message lookups `${jndi:...}` on logged user input
  (Log4Shell) — check the resolved log4j-core version.
- **Unsafe reflection (CWE-470)**: `Class.forName(user)`,
  `ClassLoader.loadClass(user)`, `Method.invoke` on user-chosen names,
  `BeanUtils.setProperty(bean, userName, value)` (class.classLoader chains).
- **Header / response splitting**: `response.setHeader/addHeader(user)` —
  modern containers reject CR/LF; check container version before reporting.

### NAV
- **Mass assignment (CWE-915)**: JPA `@Entity` bound directly as
  `@RequestBody`/`@ModelAttribute` then `repository.save(entity)`;
  `BeanUtils.copyProperties(dto, entity)` / MapStruct / ModelMapper copying
  privileged fields (`role`, `admin`, `tenantId`, `ownerId`, `balance`,
  `status`, `approved`); Struts 2 setters on actions.
- **IDOR (CWE-639)**: `repository.findById(id)` / `getReferenceById(id)` /
  `em.find(Entity.class, id)` with `id` from the request and no owner/tenant
  check or `@PostAuthorize`.
- **CSRF (CWE-352)**: Spring Security enables CSRF by default — look for
  `csrf().disable()` / `csrf(AbstractHttpConfigurer::disable)` /
  `ignoringRequestMatchers(...)` on cookie/session-authenticated apps;
  state-changing `@GetMapping`; `CookieCsrfTokenRepository.withHttpOnlyFalse()`
  is fine when used intentionally with SPAs. Non-Spring stacks: no CSRF
  protection unless a filter is present.
- **CORS**: `@CrossOrigin(origins = "*")` with credentials,
  `allowedOriginPatterns("*")` + `allowCredentials(true)`, origin reflection
  in custom `CorsConfigurationSource`.
- **Auth bypass**: matcher/path-normalization mismatches (`/admin;jsessionid=x`,
  `/admin/..;/`, `/ADMIN`, `/admin.json` suffix pattern matching in older
  Spring MVC), `permitAll()` on overly broad patterns, missing
  `anyRequest()`, `@PreAuthorize` on private/self-invoked methods, filters
  that `return` without `chain.doFilter` only on some branches, JWT parsing
  without signature verification (see §4), `HttpServletRequestWrapper`
  overriding `getRemoteUser`/`getUserPrincipal` from headers.
- **Session**: no session fixation protection
  (`sessionFixation().none()`), session cookie without `Secure`/`HttpOnly`
  (`server.servlet.session.cookie.*`), remember-me with weak keys.

### LOG
- **Insecure deserialization (CWE-502)**: `ObjectInputStream.readObject`
  (and wrappers: `SerializationUtils.deserialize`, Spring
  `HttpInvoker`, RMI, JMS `ObjectMessage.getObject`), `XMLDecoder`,
  XStream (`fromXML` without allow-list `allowTypes`/`addPermission`),
  Jackson polymorphic typing (`enableDefaultTyping`/`activateDefaultTyping`
  with a laissez-faire `PolymorphicTypeValidator`, `@JsonTypeInfo(use = Id.CLASS)`
  on `Object`/broad base types), Fastjson `autoType`, SnakeYAML
  `new Yaml().load(user)` (< 2.0 default constructor allows arbitrary types;
  `SafeConstructor` is safe), Kryo without registration, Hessian/Burlap,
  `ObjectInputFilter` absent on JDK 9+ when deserialization is required.
- **Crypto**: `MessageDigest.getInstance("MD5"|"SHA-1")` for passwords,
  `Cipher.getInstance("DES"|"DESede"|"AES")` (bare `"AES"` = ECB),
  `"AES/ECB/..."`, static IVs, `new Random()`/`Math.random()` for tokens
  (use `SecureRandom`), PBKDF2 with low iterations, `NoOpPasswordEncoder`,
  `StandardPasswordEncoder`, trust-all `X509TrustManager`
  (`checkServerTrusted` empty), `HostnameVerifier` returning `true`,
  `SSLContext.getInstance("SSL"|"TLSv1")`, JWT `HS256` keys from short
  literals, `alg: none` acceptance.
- **Race / TOCTOU**: `@Async`, `CompletableFuture.runAsync/supplyAsync`,
  `ExecutorService.submit`, singleton beans with mutable instance fields
  holding request data (Spring beans are singletons by default → cross-user
  leak), check-then-act on balances without `@Version`/locking/transaction
  isolation, `@Transactional` on private/self-invoked methods (no proxy →
  no transaction).
- **Resource exhaustion**: `Pattern.compile(user)` / catastrophic regexes on
  input (ReDoS), unbounded `Pageable` size (`spring.data.web.pageable.max-page-size`),
  `multipart.max-file-size=-1`, XML entity expansion with
  `FEATURE_SECURE_PROCESSING` off, unbounded `readAllBytes` on request streams,
  zip bombs.
- **Error / info disclosure**: `server.error.include-stacktrace=always`,
  `include-message=always`, actuator `env`/`configprops` exposed,
  `e.printStackTrace()` to response writer.

### Absent controls & client-held state (Phase 2b §10–§11)
- **Brute force / credential stuffing (CWE-307):** Spring Security has no
  lockout or rate limiting by default. For every authentication path
  (`AuthenticationManager.authenticate`, custom `/login`/`/auth` controllers,
  OTP/reset endpoints) look for a lockout (`UserDetails.isAccountNonLocked`
  backed by a failure counter, `AuthenticationFailureBadCredentialsEvent`
  listener), Bucket4j / Resilience4j `RateLimiter`, or a filter keyed by
  account+IP. Absence in the audited code → candidate.
- **Client-held state:** cookies (`@CookieValue`), hidden form fields bound
  to `@ModelAttribute`, `ObjectInputStream`/`XMLDecoder`/JAXB/Jackson
  deserialization of request data, JWTs parsed without verification
  (`parseClaimsJwt`, `JWT.decode`) — if a read-back value (role, userId,
  price, approval) drives a decision without a verified signature/HMAC or a
  server-side lookup, it is attacker-controlled.
- **Output paths:** every template that renders the value — `th:utext`,
  `[(${...})]`, JSP `${...}` without `<c:out>`, FreeMarker `?no_esc`,
  `@ResponseBody` HTML strings — and project helpers that build HTML (read
  their bodies).
- **Components:** `pom.xml`/Gradle versions, `src/main/resources/static/**`
  and `webjars` → Phase 1 Step 5 inventory (SCA: osv-scanner / OWASP
  Dependency-Check; retire.js for client libraries).
- **Security-critical libraries** (record name@version for any SAFE verdict
  that relies on them): encoders/sanitizers — OWASP Java Encoder, OWASP Java
  HTML Sanitizer, jsoup `Safelist`, AntiSamy, ESAPI; parsers/serializers —
  Jackson, XStream, SnakeYAML, Xerces/JAXB implementations; auth/crypto —
  Spring Security, jjwt, java-jwt, Nimbus JOSE, BouncyCastle; logging —
  Log4j 2. The JDK version is a component too (end-of-life JDKs no longer
  receive security fixes).
- **Security logging:** SLF4J calls (or their absence) in authentication
  failure handlers, `AccessDeniedHandler`, admin endpoints and payment flows.

## 6. Framework defaults & false-positive traps (verify, then credit)

- `PreparedStatement` with `?` placeholders, JPA named/positional parameters
  (`:id`, `?1`), Spring Data derived queries (`findByEmail`), MyBatis `#{}`,
  jOOQ DSL with bind values → parameterized. Not SQLi.
- Thymeleaf `th:text` / `[[...]]`, JSF `h:outputText` (escape=true default),
  FreeMarker with `output_format`/auto-escaping (2.3.24+ for `.ftlh`) →
  HTML-escaped.
- Spring Security CSRF is ON by default; only report CSRF when you cite the
  disable/ignore line AND the endpoint relies on cookie/session auth.
- `Runtime.exec(String[])` / `ProcessBuilder(List)` without a shell →
  no shell metacharacter injection (argument injection still possible).
- Jackson without default typing and without `@JsonTypeInfo(use=CLASS)` →
  not CWE-502.
- Modern Tomcat/Jetty/Undertow reject CR/LF in headers.
- `@Valid` + Bean Validation constrain shape, not authorization.

## 7. Grep starters (ripgrep regex; adapt and extend)

```
@(RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|Path|GET|POST|PUT|DELETE|WebServlet|KafkaListener|JmsListener|RabbitListener|MessageMapping|Scheduled)\b
@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam)\b
\b(createQuery|createNativeQuery|createSQLQuery|prepareStatement|executeQuery|executeUpdate|jdbcTemplate\.|\$\{)\b
\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\b
\b(ObjectInputStream|readObject|XMLDecoder|XStream|enableDefaultTyping|activateDefaultTyping|JsonTypeInfo|new Yaml\(|SerializationUtils\.deserialize)\b
\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder)\b
\b(SpelExpressionParser|parseExpression|StandardEvaluationContext|ScriptEngineManager|GroovyShell|InitialContext|lookup\()\b
th:utext|\[\(\$\{|<%=|escapeXml="false"|\?no_esc
\b(sendRedirect|"redirect:"|RedirectView)\b
\b(new File\(|Paths\.get|Path\.of|\.resolve\(|getOriginalFilename|ZipInputStream|getResource\()\b
\b(csrf\(\)\.disable|AbstractHttpConfigurer::disable|permitAll|web\.ignoring|allowedOriginPatterns|@CrossOrigin)\b
\b(MessageDigest\.getInstance|Cipher\.getInstance|new Random\(|Math\.random|NoOpPasswordEncoder|X509TrustManager|HostnameVerifier|parseClaimsJwt|JWT\.decode)\b
management\.endpoints\.web\.exposure\.include|spring\.h2\.console\.enabled|include-stacktrace
```

## 8. Exploit tests (Phase 3b)

**File contract (downstream tooling depends on it):** each test is ONE
top-level file `${CODESCAN_DIR}/exploit_tests/test_vuln_NNN_<short_desc>.java`
(Kotlin: `.kt`). Build scaffolding lives in
`${CODESCAN_DIR}/exploit_tests/_harness/java/` and compiles the top-level
files — never put test sources in sub-directories, and never add files under
the target's `src/`.

- Harness build (`_harness/java/pom.xml` or `build.gradle`): JUnit 5
  (+ `spring-boot-starter-test` / RestAssured when needed), the target module
  as a dependency (install it to the local repo, or add its compiled classes
  `target/classes` / `build/classes/java/main` and its runtime classpath).
  Point the test sources at the top-level files:
  Maven `<testSourceDirectory>../..</testSourceDirectory>` + Surefire
  `<includes><include>**/test_vuln_*.java</include></includes>`;
  Gradle `sourceSets { test { java { srcDir '../..'; include 'test_vuln_*.java' } } }`.
- Inside each file: a package-private class
  `class test_vuln_001_sql_injection { @Test void exploit() { ... } }` in the
  default package (legal Java; keeps file/class/ID aligned).
- Web endpoints: Spring `@WebMvcTest` + `MockMvc` (import the real
  `SecurityFilterChain` with `@Import`) or `@SpringBootTest` +
  `TestRestTemplate`; JAX-RS: call the resource class directly or RestAssured
  against an embedded server. For pure library sinks (SpEL, XML parsers,
  deserializers, path joins) call the vulnerable method directly — fastest
  and most deterministic.
- Assert the attacker's goal (Phase 3b): other tenant's rows returned,
  `Location` off-origin, file content outside the base dir, a harmless marker
  expression evaluated by SpEL/OGNL, deserializer instantiated an
  attacker-chosen type, etc.
- Run (Bash mode): `mvn -q -f ${CODESCAN_DIR}/exploit_tests/_harness/java test`
  or `gradle -p ${CODESCAN_DIR}/exploit_tests/_harness/java test`. Read-only
  mode: write the files, do not run them, and say so in the report.

## 9. Dependency install (Bash mode only)

Maven: `./mvnw -q -B dependency:resolve` (or `mvn`); Gradle:
`./gradlew --no-daemon dependencies`. **Warning:** both execute build logic
from the repo (plugins, Gradle build scripts, wrapper downloads) — trusted
code only. SCA: `osv-scanner` on `pom.xml`/`gradle.lockfile`, or OWASP
Dependency-Check.
