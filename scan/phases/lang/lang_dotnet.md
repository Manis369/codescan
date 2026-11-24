# Language Pack: C# / .NET (ASP.NET Core, ASP.NET MVC/Web API, WCF, Blazor, workers)

> Loaded by Phase 1 (recon) when the repo contains `*.sln`, `*.csproj`,
> `*.vbproj`, `global.json`, `packages.config`, or a meaningful share of `.cs`
> / `.vb` / `.cshtml` / `.razor` / `.aspx` files. Trace agents read it as
> reference material. It lists **where to look** and **what is usually safe**;
> it never replaces the gates in `phase2_shared.md`. Every claim you make must
> still be backed by code you read (`file:line`). If something in the repo
> contradicts this pack, the repo wins.

## 1. Detection & scope

- Solution layout: read the `.sln` to enumerate projects; classify each
  `.csproj` by SDK/`OutputType`:
  `Microsoft.NET.Sdk.Web` → web host (entry points); `Microsoft.NET.Sdk.Worker` /
  `BackgroundService` → queue/cron consumer; `OutputType=Exe` → CLI;
  class library → shared code (trace into it, it has no entry points itself);
  `*.Tests` / `IsTestProject=true` → **excluded**.
- .NET Framework (legacy) signals: `packages.config`, `Global.asax`,
  `web.config` with `<system.web>`, `App_Start/RouteConfig.cs`, `*.aspx`,
  `*.svc`. Treat these as first-class — they lack many ASP.NET Core defaults.
- Target framework (`<TargetFramework>`) matters: e.g. `BinaryFormatter`
  throws by default on .NET 8+, but not on .NET Framework / .NET Core 3.1.

## 2. Exclusions (in addition to Operating Principle #5)

Exclude: `**/bin/**`, `**/obj/**`, `**/packages/**`, `**/*.Tests/**`,
`**/*.UnitTests/**`, `**/*.IntegrationTests/**`, `**/*Tests.cs`,
`**/*.Designer.cs`, `**/*.g.cs`, `**/*.g.i.cs`, `**/*.AssemblyInfo.cs`,
`**/Migrations/*.cs` (EF-generated — but DO read hand-written raw SQL inside
`migrationBuilder.Sql(...)` if it takes runtime input), `**/wwwroot/lib/**`,
`**/Reference.cs` (service references), `**/Properties/launchSettings.json`.

**Do audit** (security-relevant config, see Operating Principle #5 exception):
`Program.cs`, `Startup.cs`, `appsettings*.json` (non-Development),
`web.config` (`<authentication>`, `<authorization>`, `<customErrors>`,
`<httpCookies>`, `<machineKey>`, `<pages validateRequest>`, `debug="true"`),
`IServiceCollection`/middleware registration extensions.

## 3. Entry points & input sources

| Kind | Where to look | Inputs |
|---|---|---|
| MVC / Web API controllers | classes deriving `ControllerBase`/`Controller`/`ApiController`, `[ApiController]`, `[Route]`, `[Http{Get,Post,Put,Patch,Delete}]` | action parameters (implicit binding!), `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]`, `[FromHeader]`, `IFormFile`, `Request.Query/Form/Headers/Cookies/Body`, `Request.Path`, `Request.Host` |
| Minimal APIs | `app.Map{Get,Post,Put,Delete,Patch,Methods}`, `MapGroup` | lambda parameters, `HttpContext`, `HttpRequest` |
| Razor Pages | `*.cshtml.cs` with `PageModel`, `On{Get,Post}[Async]` handlers | `[BindProperty]` (incl. `SupportsGet = true`), handler params |
| Blazor Server / SignalR | `@page` components, `[Parameter]`/`[SupplyParameterFromQuery]`, `Hub` methods | component params, hub method args (every public Hub method is an RPC endpoint) |
| gRPC | classes deriving `*.XxxBase` generated from `.proto`, `MapGrpcService<>` | request message fields, `ServerCallContext.RequestHeaders` |
| Middleware / filters | `app.Use(...)`, `IMiddleware`, `InvokeAsync(HttpContext)`, `IActionFilter`, `IAsyncAuthorizationFilter`, `IExceptionFilter`, `IStartupFilter` | anything read from `HttpContext.Request` — these are independent entry points when they short-circuit (`Response.Redirect`, `WriteAsync`) |
| Workers / consumers | `BackgroundService.ExecuteAsync`, `IHostedService`, Azure Functions `[Function]`/`[FunctionName]` with `[HttpTrigger]`/`[QueueTrigger]`/`[ServiceBusTrigger]`/`[EventHubTrigger]`/`[BlobTrigger]`, MassTransit `IConsumer<T>`, NServiceBus `IHandleMessages<T>`, Kafka `IConsumer<,>.Consume`, `ServiceBusProcessor.ProcessMessageAsync` | message body/properties, blob name/content |
| Legacy ASP.NET | `System.Web.Mvc.Controller`, `ApiController` (Web API 2), `IHttpHandler.ProcessRequest`, `*.ashx`, `*.aspx` code-behind (`Page_Load`, control events), WCF `[ServiceContract]`/`[OperationContract]` (`*.svc`) | `Request.QueryString`, `Request.Form`, `Request["x"]`, `Request.Params`, `Request.ServerVariables`, ViewState, control `.Text` values |
| CLI | `static Main(string[] args)`, `System.CommandLine` `Option<>`/`Argument<>`, `CommandLineParser` verbs | args |
| Infrastructure endpoints | `MapHealthChecks`, `UseDeveloperExceptionPage`, `UseSwagger`/`UseSwaggerUI`, `MapHangfireDashboard`, `UseElmah`, `MapMetrics`/Prometheus, `UseDirectoryBrowser`, `MapReverseProxy` (YARP) | verify each is gated by environment *in code* and/or `RequireAuthorization()` |

**Implicit binding trap (sibling input rule):** a complex action parameter
(`public IActionResult Update(UserDto dto)`) binds **every public settable
property** of the DTO — and of nested types — from body/form/query/route.
Enumerate them all; each is an input. `[Bind("A,B")]`, `[BindNever]`,
`[JsonIgnore]`, and `init`-only/`private set` restrict binding — read them.

**Forwarded headers / identity promotion:** `UseForwardedHeaders` with
`ForwardedHeadersOptions.KnownProxies/KnownNetworks` cleared or
`ForwardLimit = null` makes `HttpContext.Connection.RemoteIpAddress`,
`Request.Scheme` and `Request.Host` attacker-controlled. Record them as inputs.
`Request.Host` is always attacker-controlled unless `AllowedHosts` (not `*`)
or host filtering is configured — matters for password-reset/callback links.

## 4. Authentication / authorization evidence (Threat Model fields)

Credit **only** code you can cite:

- *App-layer auth enforcement*: `app.UseAuthentication()` + `app.UseAuthorization()`
  **in the right order and before** `MapControllers`/endpoints, AND one of:
  global `AuthorizeFilter` / `RequireAuthorization()` on the endpoint group /
  `FallbackPolicy` set to `RequireAuthenticatedUser()`; or `[Authorize]` on the
  controller/action. `[AllowAnonymous]` overrides `[Authorize]` (including at
  action level under a controller-level `[Authorize]`) — check every action.
- *Caller identity binding*: `AddJwtBearer` with `TokenValidationParameters`
  — verify `ValidateIssuer`, `ValidateAudience`, `ValidateLifetime`,
  `ValidateIssuerSigningKey` are not `false`, `RequireSignedTokens` is not
  `false`, no `SignatureValidator` that skips validation, `ValidAlgorithms` not
  allowing `none`. `AddMicrosoftIdentityWebApi` (Entra ID), `AddOpenIdConnect`,
  cookie auth (`AddCookie`), certificate auth (`AddCertificate` — check
  `RevocationMode`, `AllowedCertificateTypes`, custom validation event),
  Windows/Negotiate. A custom `AuthenticationHandler<T>` is identity binding
  only if `HandleAuthenticateAsync` actually verifies a secret/signature.
- *Per-resource authorization*: `IAuthorizationService.AuthorizeAsync(User, resource, policy)`,
  `AuthorizationHandler<TRequirement, TResource>`, query predicates that
  filter by the bound user (`.Where(o => o.OwnerId == User.GetUserId())`),
  EF Core global query filters (`HasQueryFilter`) keyed on tenant — verify the
  tenant value comes from the verified principal, not from a header/route.
- **Not evidence**: `[Authorize(Roles = "...")]` alone (role ≠ resource
  ownership); `User.Identity.IsAuthenticated` checks after the sink;
  `X-User-Id`/`X-Tenant-Id` headers read into a claims principal by custom
  middleware without signature verification.

## 5. Sink reference (adapt to what you find)

### INJ
- **SQL**: `SqlCommand(string)` / `.CommandText = ` with concatenation or
  interpolation; `ExecuteSqlRaw`, `FromSqlRaw`, `SqlQueryRaw` with
  concatenated/interpolated strings (note: `FromSqlRaw($"...")` is **NOT**
  parameterized — only `FromSql`/`FromSqlInterpolated`/`ExecuteSql(Interpolated)`
  with a `FormattableString` are); Dapper `Query/Execute` with concatenated SQL
  (parameters object is safe); `OracleCommand`, `NpgsqlCommand`,
  `MySqlCommand`; dynamic `ORDER BY`/column names (cannot be parameterized —
  needs allow-list); `System.Linq.Dynamic.Core` string expressions (code
  injection, CWE-94).
- **OS command**: `Process.Start(fileName, arguments)`,
  `ProcessStartInfo{FileName, Arguments}` — especially `FileName = "cmd.exe"`/
  `"/bin/sh"` with `/c`/`-c` + user data; `ArgumentList` is safer but still
  allows option injection (CWE-88). PowerShell `PowerShell.Create().AddScript(...)`.
- **Path traversal**: `File.*`/`Directory.*`/`FileStream`/`StreamReader`,
  `PhysicalFile(...)`, `File(...)`/`PhysicalFileResult`, `IFileProvider`,
  `Path.Combine(base, user)` — **`Path.Combine` discards `base` when the second
  argument is rooted** (`C:\x`, `\\server\share`, `/etc`) — and
  `Path.GetFullPath` without a `StartsWith(baseFullPath + separator)` check;
  `IFormFile.FileName` used in a path; `ZipArchive`/`ZipFile.ExtractToDirectory`
  entry names (Zip Slip, CWE-22).
- **SSRF / URL**: `HttpClient.Get/Post/SendAsync`, `IHttpClientFactory`
  clients, `WebRequest.Create`, `RestSharp`/`Flurl`; `new Uri(baseUri, user)`
  (absolute `user` replaces the host); YARP/proxy destinations; also
  `XmlUrlResolver`/`XmlDocument.Load(url)`.
- **XSS**: Razor auto-encodes `@expr` — sinks are `@Html.Raw(...)`,
  `new HtmlString(...)`/`MarkupString` (Blazor), `IHtmlContent` built from
  strings, `Content(userString, "text/html")`, `Response.WriteAsync` with
  `text/html`, `TagBuilder.InnerHtml.AppendHtml`, writing user data into
  `<script>` blocks or `on*=`/`href` attributes (encoding context mismatch),
  WebForms `<%= %>` (unencoded; `<%: %>` encodes), `Literal.Text`,
  `Label.Text`, `Response.Write`.
- **Open redirect**: `Redirect(url)`, `RedirectPermanent`, `Response.Redirect`,
  `LocalRedirect` is safe (throws on non-local), `Url.IsLocalUrl` guard —
  check for `//evil` and `/\evil` handling when custom checks are used;
  `returnUrl` in login flows.
- **XXE**: `XmlDocument` with `XmlResolver` set (default null only on .NET
  Framework ≥4.5.2 / .NET Core), `XmlTextReader` (legacy default resolves
  DTDs), `XmlReaderSettings{DtdProcessing = Parse, XmlResolver = ...}`,
  `XPathDocument`, `XslCompiledTransform` with `XsltSettings.TrustedXslt` /
  `EnableScript` (code execution). XPath injection: `SelectNodes`/
  `SelectSingleNode`/`XPathNavigator.Evaluate` with concatenation.
- **LDAP**: `DirectorySearcher.Filter = "...(" + user + ")"`,
  `DirectoryEntry` paths, `System.DirectoryServices.Protocols.SearchRequest`.
- **Template / code eval**: Razor runtime compilation of user templates
  (`RazorLight`, `RazorEngine.Compile`), `CSharpScript.EvaluateAsync`,
  `Roslyn` compilation of user strings, Scriban/Fluid/Handlebars.Net with
  user-supplied templates, `Activator.CreateInstance(Type.GetType(user))`
  (unsafe reflection, CWE-470).
- **File upload**: `IFormFile` saved with `FileName`/extension from the
  client; content-type trust; saving under `wwwroot` (served → stored XSS /
  web shell on IIS with `.aspx`/`.config`).
- **Log injection / forging**: `ILogger.LogInformation($"...{user}...")`
  with CR/LF in plaintext sinks (CWE-117) — usually Low; only report when the
  log is consumed by a security decision.
- **Header injection**: `Response.Headers[...] = user` (Kestrel rejects CR/LF;
  legacy `HttpResponse.AddHeader` on old frameworks may not).

### NAV
- **Mass assignment (CWE-915)**: binding EF entities directly
  (`public IActionResult Edit(User user) { _db.Update(user); }`),
  `TryUpdateModelAsync(entity)` without an include-list,
  `_db.Entry(entity).CurrentValues.SetValues(dto)`, AutoMapper `Map(dto, entity)`
  where `dto` has properties like `IsAdmin`, `Role`, `TenantId`, `OwnerId`,
  `Balance`, `Status`, `ApprovedBy`.
- **IDOR (CWE-639)**: `_db.Orders.Find(id)` / `FirstOrDefault(o => o.Id == id)`
  with `id` from the route and no owner/tenant predicate or resource-based
  authorization.
- **CSRF (CWE-352)**: cookie-authenticated, state-changing endpoints
  without anti-forgery. ASP.NET Core MVC: `[ValidateAntiForgeryToken]` /
  `AutoValidateAntiforgeryTokenAttribute` filter; Razor Pages validate by
  default (unless `[IgnoreAntiforgeryToken]` or
  `options.Conventions.ConfigureFilter(new IgnoreAntiforgeryTokenAttribute())`);
  `[ApiController]` does **not** validate anti-forgery — safe only if auth is
  bearer-token (not cookies) or SameSite=Strict + no CORS credentials.
  Minimal APIs validate only for form-bound parameters (.NET 8+ with
  `UseAntiforgery`). Legacy MVC: `[ValidateAntiForgeryToken]` per action.
- **CORS**: `AllowAnyOrigin()` with `AllowCredentials()` (throws in modern
  ASP.NET Core) or `SetIsOriginAllowed(_ => true)` + `AllowCredentials()`
  (works and is dangerous), origin reflection.
- **Auth bypass**: `[AllowAnonymous]` on sensitive actions, policies whose
  handler calls `context.Succeed` unconditionally, missing `UseAuthorization`
  ordering, `FallbackPolicy` absent with endpoints lacking `[Authorize]`,
  JWT validation flags disabled, `HttpContext.User` populated from
  unverified headers, path-based auth checks bypassed by
  case/encoding/trailing-slash variants (`/Admin` vs `/admin/` vs `/%61dmin`).
- **Session/cookie**: `CookieOptions{HttpOnly=false, Secure=false,
  SameSite=None}` on auth cookies; `CookieAuthenticationOptions.Cookie`
  settings; `SlidingExpiration` + very long `ExpireTimeSpan` on privileged apps.

### LOG
- **Insecure deserialization (CWE-502)**: `BinaryFormatter`,
  `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`,
  `ObjectStateFormatter`, `JavaScriptSerializer` with a `SimpleTypeResolver`,
  `DataContractSerializer`/`DataContractJsonSerializer` with attacker-chosen
  known types/`DataContractResolver`, Json.NET `TypeNameHandling` other than
  `None` (incl. `Auto`/`Objects` on `object`/abstract-typed members) or a
  permissive `SerializationBinder`, `fastJSON`, `YamlDotNet` with type tags
  enabled, `XmlSerializer(Type.GetType(user))`, ViewState without MAC
  (`enableViewStateMac="false"`) or with a leaked/static `<machineKey>`.
- **Crypto**: `MD5`/`SHA1` for passwords or signatures, `DES`/`TripleDES`/
  `RC2`, `CipherMode.ECB`, static IV, `new Random()` for tokens/OTPs/password
  reset (use `RandomNumberGenerator`), `Rfc2898DeriveBytes` with low iteration
  count or SHA1, `RSA` with PKCS#1 v1.5 for new encryption, hard-coded keys,
  `ServicePointManager.ServerCertificateValidationCallback = (...) => true`,
  `HttpClientHandler.ServerCertificateCustomValidationCallback = ... => true`
  / `DangerousAcceptAnyServerCertificateValidator`, `SslProtocols.Tls`/`Tls11`,
  `CheckCertificateRevocationList = false` for mTLS identity, JWT
  `SymmetricSecurityKey` from a short/static string.
- **Data Protection**: `AddDataProtection()` with keys persisted to a shared
  location without encryption (`ProtectKeysWith*`) in multi-instance
  deployments; `SetApplicationName` collisions.
- **Race / TOCTOU**: `Task.Run`/`_ = SomethingAsync()` fire-and-forget,
  `async void` handlers, `Parallel.ForEach`, check-then-act on balances or
  quotas without a transaction/`RowVersion`/optimistic concurrency token,
  `static` mutable state in controllers/singletons holding per-request data
  (cross-user data leak), scoped services captured by singletons.
- **Resource exhaustion**: regex on user input without timeout
  (`new Regex(p)` without `matchTimeout`; ReDoS, CWE-1333);
  `[RequestSizeLimit]`/`[DisableRequestSizeLimit]`, `MaxRequestBodySize = null`;
  unbounded `Take`/page size from query; `JsonSerializerOptions.MaxDepth`
  raised; `XmlReaderSettings.MaxCharactersFromEntities = 0` with DTDs.
- **Error disclosure**: `UseDeveloperExceptionPage()` outside an
  `IsDevelopment()` guard, `customErrors mode="Off"`, returning
  `ex.ToString()`/stack traces in `ProblemDetails`, `IncludeErrorDetails` in
  gRPC/SignalR (`EnableDetailedErrors = true`).

### Absent controls & client-held state (Phase 2b §10–§11)
- **Brute force / credential stuffing (CWE-307):** for every action that
  checks a password, OTP or reset token, look for
  `SignInManager.PasswordSignInAsync(..., lockoutOnFailure: true)` with
  `LockoutOptions` enabled, `[EnableRateLimiting]`/`RequireRateLimiting` with
  `AddRateLimiter` partitioned by user/IP (not by a client-chosen header),
  or an equivalent counter. Hand-rolled login (`SELECT ... WHERE user=@u AND
  pass=@p`, `CheckPassword`) almost never has one — absence is a candidate.
- **Client-held state:** `Request.Cookies[...]`, hidden fields
  (`[BindProperty]` on values the page emitted), `ViewState`, `TempData` with
  the cookie provider, `XmlSerializer`/`DataContractSerializer`/
  `JsonSerializer.Deserialize<T>` of request bodies or cookies — if a
  deserialized/read-back value (role, IsAdmin, UserId, Price) drives an
  authorization or business decision without `IDataProtector.Unprotect`,
  HMAC or a server-side lookup, it is attacker-controlled even though the
  type is fixed.
- **Output paths:** for each value rendered in a view, check every view and
  partial — `@Html.Raw`, `HtmlString`, `@Html.Raw(Json.Serialize(...))`
  inside `<script>`, `Content(..., "text/html")`, string-built HTML in
  controllers or helpers. One `@value` rendering being encoded proves nothing
  about the others. For project helpers that build HTML (`Render*()`,
  `Format*()`, `*Html*` extension methods), read the body.
- **Components:** `wwwroot/lib/**` (LibMan `libman.json`, Bower), bundled
  `*.min.js` in `wwwroot/js`, `PackageReference`/`packages.config` versions
  → Phase 1 Step 5 inventory (SCA: osv-scanner / `dotnet list package
  --vulnerable`; retire.js for client libraries).
- **Security-critical libraries** (record name@version for any SAFE verdict
  that relies on them): encoders/sanitizers — `System.Text.Encodings.Web`
  (ships with the runtime), `HtmlSanitizer`, the legacy `AntiXssLibrary` /
  `Microsoft.Security.Application`, `HtmlAgilityPack`-based cleaners, custom
  wrappers around them; parsers/serializers — `Newtonsoft.Json`,
  `YamlDotNet`, `System.Xml`; auth/crypto —
  `System.IdentityModel.Tokens.Jwt`, `Microsoft.IdentityModel.*`,
  `BouncyCastle`. The runtime itself (`<TargetFramework>`) is a component:
  `netcoreapp2.x/3.x`, `net5.0`, `net7.0` and .NET Framework < 4.6.2 no
  longer receive security fixes.
- **Security logging:** `ILogger` calls (or their absence) in login failure,
  `AuthorizationHandler` failure, `[Authorize(Roles="Admin")]` actions and
  money-moving actions.

## 6. Framework defaults & false-positive traps (verify, then credit)

- Razor `@value`, Blazor `@value`, tag helpers → HTML-encoded. Not XSS unless
  the value lands in a JS/URL/CSS context or goes through `Html.Raw`.
- EF Core LINQ (`Where(x => x.Name == name)`), `FromSql($"...{x}")`,
  `FromSqlInterpolated`, `ExecuteSql($"...")`, Dapper parameter objects,
  `SqlParameter` → parameterized. Not SQLi. (`FromSqlRaw` + interpolation IS.)
- `LocalRedirect`, `RedirectToAction`, `RedirectToPage` → not open redirect.
- `System.Text.Json` has no polymorphic type-name deserialization unless
  `[JsonDerivedType]`/`TypeInfoResolver` allow-lists it → not CWE-502.
- Kestrel rejects CR/LF in header values → header injection usually not
  exploitable on ASP.NET Core.
- `[ApiController]` returns 400 on model validation failure **only** for the
  attributes present — `[Required]`/`[StringLength]` constrain shape, not
  authorization (shape validators are not evidence; see Phase 1 anti-patterns).
- `AntiXssEncoder`/`HtmlEncoder.Default.Encode` → correct for HTML body and
  quoted attributes only.
- `Path.GetFileName(userName)` strips directories → traversal-safe for the
  file-name component (but check the directory part separately).

## 7. Grep starters (ripgrep regex; adapt and extend)

```
\[(Http(Get|Post|Put|Patch|Delete)|Route|ApiController|Authorize|AllowAnonymous|FromBody|FromQuery|FromRoute|FromForm|FromHeader|BindProperty)\b
\bMap(Get|Post|Put|Delete|Patch|Methods|Group|Grpc|Hub|Controllers|RazorPages|HealthChecks|ReverseProxy)\b
\b(FromSqlRaw|ExecuteSqlRaw|SqlQueryRaw|SqlCommand|CommandText|OracleCommand|NpgsqlCommand)\b
\b(Process\.Start|ProcessStartInfo|AddScript)\b
\b(Html\.Raw|HtmlString|MarkupString|AppendHtml)\b
\b(Redirect|RedirectPermanent|Response\.Redirect)\s*\(
\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|TypeNameHandling|SimpleTypeResolver)\b
\b(XmlDocument|XmlTextReader|XmlReaderSettings|DtdProcessing|XslCompiledTransform|XmlResolver)\b
\b(DirectorySearcher|SearchRequest)\b|\.Filter\s*=
\b(Path\.Combine|File\.(Read|Write|Open|Delete|Copy|Move)|PhysicalFile|ExtractToDirectory)\b
\b(MD5|SHA1|DES|TripleDES|RC2|CipherMode\.ECB|new Random\(|ServerCertificate(Custom)?ValidationCallback|DangerousAcceptAnyServerCertificateValidator)\b
\b(UseDeveloperExceptionPage|AllowAnyOrigin|SetIsOriginAllowed|AllowCredentials|IgnoreAntiforgeryToken|ValidateIssuer\s*=\s*false|ValidateAudience\s*=\s*false|RequireSignedTokens\s*=\s*false)\b
```

## 8. Exploit tests (Phase 3b)

**File contract (downstream tooling depends on it):** each test is ONE
top-level file `${CODESCAN_DIR}/exploit_tests/test_vuln_NNN_<short_desc>.cs`
(e.g. `test_vuln_001_sql_injection.cs`). Build scaffolding lives in
`${CODESCAN_DIR}/exploit_tests/_harness/dotnet/` and pulls the top-level
files in — never put test sources in sub-directories, and never add files to
the target solution.

- Harness project `_harness/dotnet/CodeScan.Exploits.csproj`: an xUnit test
  project (`Microsoft.NET.Test.Sdk`, `xunit`, `xunit.runner.visualstudio`,
  plus `Microsoft.AspNetCore.Mvc.Testing` / `Microsoft.EntityFrameworkCore.Sqlite`
  when needed) with `<Compile Include="../../test_vuln_*.cs" />` and a
  `<ProjectReference Include="<absolute path to the target .csproj>" />`.
- Inside each file: `public class test_vuln_001_sql_injection { [Fact] public async Task Exploit() { ... } }`
  (lower-case class names are legal C#; they keep the file/class/ID aligned).
- Web endpoints: `WebApplicationFactory<Program>` (needs
  `public partial class Program {}` in the target for top-level statements;
  if absent, test the service/repository class directly or construct the
  controller with a `ControllerContext`). Use the SQLite in-memory provider
  for SQL injection tests (the EF in-memory provider does not execute SQL).
- Assert the attacker's goal (Phase 3b "What Succeeds Means"): rows from
  another tenant returned, file outside the root read, redirect `Location`
  header off-origin, type instantiated by the deserializer, etc.
- Run (Bash mode): `dotnet test ${CODESCAN_DIR}/exploit_tests/_harness/dotnet --nologo`.
  Read-only mode: write the files, do not run them, and say so in the report.

## 9. Dependency install (Bash mode only)

`dotnet restore <sln>` (SDK-style) or `nuget restore <sln>` (legacy
`packages.config`). **Warning:** restore/build evaluates MSBuild targets from
the repo (`Directory.Build.props/targets`, custom `<Target>`s) — that is code
execution. Only run it for trusted code (the Bash-enabled mode prompt already
says this). SCA: `dotnet list <sln> package --vulnerable --include-transitive`.
