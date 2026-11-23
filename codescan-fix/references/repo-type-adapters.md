# Repo-Type Adapters

**Referenced by:** REQ-CWE-004, REQ-CWE-005. Consumed by the executor's
Phase 2 (Plan) — the executor detects the target repo's primary language
and injects the matching adapter section into the worker prompt.

Each adapter names the language-specific commands, dependency conventions, and
framework specifics needed for a worker to operate without guessing.
Discrimination-test shape follows `references/test-quality-rubric.md` R1-R5 —
no per-language scaffold needed. When adding a new language, add a section here
plus routing in `scripts/language-detect.py`.

**Repository conventions win.** Every adapter below is a *default*. Before
applying one, read the target repo's own build files, test layout, lint config,
and any `CONTRIBUTING`/`docs/` guidance. If the repo already uses a different
test framework, logger, or secret store, follow the repo — never introduce a
second framework for the same concern in a security fix.

---

## C# / .NET

**Detection signals:** `*.sln`, `*.csproj`, `*.vbproj`, `global.json`,
`Directory.Build.props`, `packages.config`; predominant `.cs` / `.cshtml` /
`.razor` files.

**Test command:** `dotnet test <solution-or-test-project> --nologo`
- Detect the framework from the test project's package references:
  xUnit (`xunit`), NUnit (`NUnit`), or MSTest (`MSTest.TestFramework`). Use the
  one already present; xUnit is the default only for brand-new test projects.
- Integration tests for ASP.NET Core: `Microsoft.AspNetCore.Mvc.Testing`
  (`WebApplicationFactory<TEntryPoint>`) + `HttpClient`.
- Test naming: `<Class>Tests.cs` in a sibling `*.Tests` project
  (e.g. `src/Orders.Api` → `tests/Orders.Api.Tests`).

**Dependency management:**
- `dotnet add <project> package <Id> --version <exact>`; never floating
  versions (`*`, `1.*`).
- If the repo uses Central Package Management (`Directory.Packages.props`),
  add/upgrade versions there, not in the `.csproj`.
- Respect `packages.lock.json` (`RestorePackagesWithLockFile`) — regenerate it
  with `dotnet restore --force-evaluate` after a change.
- Legacy .NET Framework (`packages.config`, `web.config`-only apps): use
  `nuget restore` + `msbuild`; do not migrate the project format in a fix.

**Framework specifics:**
- ASP.NET Core: attribute routing on `[ApiController]`s or Minimal APIs;
  authorization via `[Authorize(Policy = ...)]` / `RequireAuthorization()` and
  `IAuthorizationService` resource-based checks — never ad-hoc role-string
  comparisons.
- Data access: EF Core LINQ or parameterized `FromSql($"...")` /
  `SqlParameter`; never `FromSqlRaw` / `ExecuteSqlRaw` with concatenation.
- Anti-forgery: `[ValidateAntiForgeryToken]` / `AutoValidateAntiforgeryToken`
  for cookie-authenticated form posts.
- Logging: `ILogger<T>` with message templates (structured), never
  `Console.WriteLine` or string-interpolated log messages.
- Secrets: `IConfiguration` backed by Azure Key Vault / the organization's
  secret store (`AddAzureKeyVault`, user-secrets only in Development).
- Serialization: `System.Text.Json`; with Newtonsoft keep
  `TypeNameHandling.None`.

---

## Go

**Detection signals:** `go.mod` at repo root; predominant `.go` files.

**Test command:** `go test ./... -race`
- `-race` is mandatory; concurrency findings depend on it.
- Test file naming: `*_test.go` in same package as source.

**Dependency management:** `go mod tidy` after every dep change.
- Reject wildcards in `go.mod`. Pin to specific versions.
- Vendoring only if repo already uses `vendor/`; do not introduce.

**Framework specifics:**
- Standard `net/http` + `context` is idiomatic.
- Auth: use the JWT/OIDC validation library the repo already depends on;
  otherwise a maintained library (e.g. `github.com/golang-jwt/jwt/v5`,
  `github.com/coreos/go-oidc`) — never hand-rolled signature checks.
- API: if the repo generates handlers from OpenAPI, change the spec and
  regenerate rather than hand-editing generated code.
- Logging: `slog` (Go 1.21+) or the repo's structured logger — not
  `fmt.Println`.

---

## Java / Kotlin (JVM)

**Detection signals:** `pom.xml`, `build.gradle`, `build.gradle.kts`,
`settings.gradle*`, `mvnw`/`gradlew`; predominant `.java` / `.kt` files.

**Test command:** `./mvnw -q test` / `mvn -q test` (Maven) or
`./gradlew test` (Gradle). Prefer the wrapper when it exists.
- Run a single test: `mvn -q -Dtest=ClassName#method test` or
  `./gradlew test --tests 'ClassName.method'`.
- JUnit 5 preferred over JUnit 4 for new tests (follow the repo if it is on 4).
- Mockito for mocking; Spring: `@WebMvcTest` + `MockMvc` for controller
  slices, `@SpringBootTest` only when the full context is needed.
- Test file naming: `<Class>Test.java` under `src/test/java/` (same package).

**Dependency management:**
- Maven: `<version>` must not be a `LATEST` / `RELEASE` alias or a range;
  manage versions in `<dependencyManagement>` / the parent BOM.
- Gradle: prefer version catalogs (`gradle/libs.versions.toml`); keep
  dependency locking / verification metadata in sync if the repo uses them.

**Framework specifics:**
- Spring Boot idioms: `@RestController`, `@Service`, constructor injection.
- Auth: Spring Security (`SecurityFilterChain`, method security
  `@PreAuthorize`) over custom servlet filters.
- Data access: JPA/Hibernate with bound parameters (`:name` / `?1`),
  `JdbcTemplate` with `?` placeholders — never string-built JPQL/SQL.
- XML: disable DTDs/external entities on every parser factory you touch.
- Logging: SLF4J with a Logback/Log4j2 backend. Never `System.out.println`.
- Secrets: `@Value`/`@ConfigurationProperties` resolved from the
  organization's secret store (Azure Key Vault / Vault / KMS integrations),
  never literals in `application*.properties|yml`.

---

## TypeScript / JavaScript

**Detection signals:** `package.json`, `tsconfig.json`; predominant `.ts` /
`.tsx` / `.js` / `.jsx` files.

**Test command:** Detect from `package.json` scripts:
- `npm test`, `pnpm test`, or `yarn test`.
- Use the runner already configured (Vitest, Jest, Mocha); for new suites
  in a repo with none, prefer Vitest.
- E2E: use the repo's existing E2E tool (Playwright/Cypress) if present.

**Dependency management:**
- Use the repo's package manager (do not switch npm↔pnpm↔yarn).
- Pin exact versions for direct security deps (`^` for indirect).
- Never introduce `--legacy-peer-deps` as a workaround.

**Framework specifics:**
- React 18+: Function components, hooks, no class components in new code.
- Routing: follow the router already in use.
- CSS: follow the repo's styling system; do not introduce a second one.
- Logging: use the configured logger (`pino`, `winston`, OTel) rather than
  `console.log` in server code.

---

## Python

**Detection signals:** `pyproject.toml`, `Pipfile`, `setup.py`, or
`requirements.txt`; predominant `.py` files.

**Test command:** `pytest -x` (fail fast on first regression).
- `pipenv run pytest` / `poetry run pytest` / `uv run pytest` when the repo
  uses that tool.
- `pytest --tb=short` to keep tracebacks scoped.
- Keep the repo's configured coverage threshold green; do not lower it.

**Dependency management:**
- Follow the repo's existing manager (pip + requirements, Pipenv, Poetry, uv).
- Never mix `requirements.txt` and `Pipfile`/`poetry.lock` for the same deps.
- Every new dep must resolve on the project's configured package index.

**Framework specifics:**
- Web: FastAPI, Flask, or Django; no bare `http.server` for production.
- Auth: `PyJWT` / `authlib` for JWT validation (with explicit `algorithms=`).
- Logging: stdlib `logging` module with structured formatter, never
  `print()`.
- Secrets: the organization's secret store client (Azure Key Vault
  `SecretClient`, `boto3` KMS/Secrets Manager, `hvac`) — never literals.

---
