# Language Pack: Go (net/http, Gin, Echo, Fiber, chi, gRPC)

> Loaded by Phase 1 when the repo contains `go.mod` or a meaningful share of
> `.go` files. Reference material only — the gates in `phase2_shared.md`
> decide. Cite `file:line`; the repo wins over this pack.

## 1. Detection & scope
Each `package main` under `cmd/*` (or root) is a deployable; `internal/` and
`pkg/` are shared code. Frameworks: `net/http`, Gin, Echo, Fiber, chi,
gorilla/mux, gRPC (`Register*Server`), cobra/urfave-cli, Lambda
(`lambda.Start`).

## 2. Exclusions
`**/*_test.go`, `**/testdata/**`, `**/vendor/**`, `**/*.pb.go`,
`**/*_gen.go`, `**/zz_generated*.go`, `**/mocks/**`.

## 3. Entry points & inputs
`http.HandleFunc`/`mux.Handle`, `r.GET/POST`, `e.GET`, `app.Get`;
inputs: `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header.Get`,
`r.Cookie`, `r.Body` (json.Decoder — all exported fields bind), `mux.Vars`,
`c.Param/Query/PostForm/ShouldBind*`, `c.Bind`; gRPC request fields +
`metadata.FromIncomingContext`; cobra flags; Kafka/SQS consumers.
Infra: `net/http/pprof` import (registers `/debug/pprof` on
DefaultServeMux!), `expvar`, metrics ports, health ports.

## 4. Auth evidence
Middleware wrapping the router/group (`r.Use(auth)` before routes, chi
`Group`), gRPC unary/stream interceptors. Identity: `jwt.Parse` with a key
func that checks `token.Method` and returns the real key
(`jwt.ParseUnverified` = none), OIDC `Verifier.Verify`, mTLS with
`ClientAuth: tls.RequireAndVerifyClientCert`.

## 5. Sinks
- **INJ**: `db.Query/Exec/QueryRow(fmt.Sprintf(...))` or `+` (placeholders
  `$1`/`?` are safe), `gorm` `.Raw/.Exec/.Where(string)` with concatenation,
  `exec.Command("sh", "-c", ...)`, `os.Open/ReadFile/Create` with
  `filepath.Join(base, user)` (Join cleans `..` but absolute/escape still
  possible without a prefix check; Go 1.24 `os.Root` is safe), `http.Get(user)`
  / `http.NewRequest` (SSRF), `template.HTML(user)` / `text/template` for
  HTML (no escaping), `http.Redirect(w, r, user, ...)`, `encoding/xml` is
  XXE-safe but beware `xml.Decoder` entity maps; `ldap.NewSearchRequest`
  filters; `archive/zip`/`tar` entry names.
- **NAV**: struct binding of privileged fields (`json:"role"`), IDOR on
  `id` path params, CORS `AllowOrigins: ["*"]` + credentials, missing CSRF on
  cookie auth (`gorilla/csrf` absent).
- **LOG**: `encoding/gob` of untrusted input with interfaces, `yaml.v2`
  `Unmarshal` into `interface{}` is fine (no gadgets) but resource limits
  matter; `math/rand` for tokens (use `crypto/rand`), `md5`/`sha1` for
  passwords, `InsecureSkipVerify: true`, `MinVersion` < TLS1.2, goroutine
  races on shared maps (`go func()` + map writes without mutex),
  `http.Server` without timeouts (Slowloris), unbounded `io.ReadAll(r.Body)`
  without `http.MaxBytesReader`, `regexp` is RE2 (no ReDoS).

### Absent controls & client-held state
Login/OTP handlers without `golang.org/x/time/rate`, `tollbooth`,
`httprate` or a lockout counter → CWE-307 candidate. Cookies decoded without
`securecookie`/HMAC, `jwt.ParseUnverified`, or `gob`/`json` bodies whose
role/price/user fields are trusted → candidate.

## 6. Defaults / FP traps
`html/template` contextually escapes; `database/sql` placeholders are
parameterized; `encoding/json` cannot instantiate arbitrary types;
`filepath.Clean` + `strings.HasPrefix(clean, base+sep)` is a correct guard.

## 7. Grep starters
```
\b(HandleFunc|Handle|\.GET|\.POST|\.PUT|\.DELETE|\.Group|Register\w+Server)\(
\br\.(URL\.Query|FormValue|PostForm|Header\.Get|Cookie|Body)\b|\bc\.(Param|Query|PostForm|ShouldBind\w*|Bind)\(
\b(Query|Exec|QueryRow|Raw|Where)\(\s*fmt\.Sprintf|\+\s*\w+\s*\+
\bexec\.Command\(|"sh",\s*"-c"
\b(template\.HTML|text/template|http\.Redirect|InsecureSkipVerify|math/rand|ParseUnverified|net/http/pprof)\b
```

## 8. Exploit tests
One top-level file per finding,
`${CODESCAN_DIR}/exploit_tests/test_vuln_NNN_<desc>_test.go`; scaffolding
(`go.mod` with a `replace` directive pointing at the target) in
`${CODESCAN_DIR}/exploit_tests/_harness/go/`, which copies or symlinks the
top-level files before `go test`; `httptest.NewRecorder`/`NewServer`.

## 9. Dependency install (Bash mode)
`go mod download` (no code execution; `go generate`/`go build` with cgo can
run tools — avoid). SCA: `govulncheck ./...`, `osv-scanner`.
