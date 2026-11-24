# Language Pack: JavaScript / TypeScript (Node.js servers, SPAs, serverless)

> Loaded by Phase 1 when the repo contains `package.json`, `tsconfig.json`,
> or a meaningful share of `.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs`/`.vue`/
> `.svelte` files. Reference material only — the gates in `phase2_shared.md`
> decide. Cite `file:line`; the repo wins over this pack.

## 1. Detection & scope
- Server frameworks: Express, Koa, Fastify, Hapi, NestJS (`@Controller`),
  Next.js (API routes `pages/api/**`, route handlers `app/**/route.ts`,
  Server Actions `"use server"`), Remix loaders/actions, Nuxt server routes,
  serverless handlers (`exports.handler`).
- Front-end: React, Angular, Vue, Svelte — client-side sinks (DOM XSS, open
  redirect, token storage) are in scope when the bundle ships to users.
- Monorepos (Nx, Turborepo, Lerna, pnpm workspaces): map `apps/*` to
  deployables and `libs/*`/`packages/*` to shared code serving them.

## 2. Exclusions
`**/node_modules/**`, `**/dist/**`, `**/build/**`, `**/.next/**`,
`**/coverage/**`, `**/*.test.*`, `**/*.spec.*`, `**/__tests__/**`,
`**/__mocks__/**`, `**/e2e/**`, `**/cypress/**`, `**/playwright/**`,
`**/*.d.ts`, `**/*.min.js`, `**/*.stories.*`. **Audit**: server bootstrap
(`app.js`/`main.ts`/`server.ts`), `next.config.*` (headers, rewrites),
proxy/CORS/helmet/session setup.

## 3. Entry points & inputs
| Kind | Where | Inputs |
|---|---|---|
| Express/Koa/Fastify | `app.get/post/use`, `router.*`, `fastify.route` | `req.params/query/body/headers/cookies/files`, `ctx.request.*`, `request.*` |
| NestJS | `@Controller` + `@Get/@Post/...` | `@Param`, `@Query`, `@Body` (DTO fields — all bound unless `whitelist: true`), `@Headers`, `@Req` |
| Next.js / Remix | API routes, route handlers, Server Actions, loaders/actions, middleware.ts | `req.query/body`, `searchParams`, `params`, `FormData`, cookies/headers |
| GraphQL | resolvers (Apollo, Nest, Mercurius) | args, context |
| WebSocket | `ws`/`socket.io` `on('message'|event)` | payloads |
| Client | `location.*`, `URLSearchParams`, `postMessage` handlers, `document.referrer`, `window.name`, route params, HTTP interceptor error bodies | DOM-sourced values |
| Infra | `/metrics`, `/debug`, GraphQL introspection/playground in prod, `express.static` roots | exposure |

## 4. Auth evidence
Enforcement: auth middleware mounted before routes (`app.use(auth)` order),
Nest `@UseGuards`/global `APP_GUARD`, Next.js `middleware.ts` matcher
coverage (check `config.matcher` excludes). Identity: `jwt.verify(token,
key, { algorithms })` (NOT `jwt.decode`), passport strategies, session
stores, OIDC libs. Per-resource: queries scoped by `req.user.id`/tenant,
CASL/ability checks, Nest guards reading the resource.

## 5. Sinks
- **INJ**: SQL template strings / concatenation into `query`/`raw`
  (`knex.raw`, `sequelize.query`, `prisma.$queryRawUnsafe`,
  `$executeRawUnsafe` — `$queryRaw` tagged template is safe), Mongo
  operator injection (`find(req.body)`, `$where`, `$regex` from input),
  `child_process.exec/execSync` / `spawn` with `shell: true`, `fs.*` with
  `path.join(base, user)` (no containment check), `res.sendFile` without
  `root`, `fetch/axios/got/http.request` with user URLs, `innerHTML`,
  `outerHTML`, `insertAdjacentHTML`, `document.write`,
  `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]` + `bypassSecurityTrust*`
  (Angular), `{@html}` (Svelte), `res.send(userString)` with html type,
  `res.redirect(user)`, `window.location = user`, `window.open(user)`,
  `<a href={user}>` (`javascript:`), `eval`, `new Function`, `vm.run*`,
  `setTimeout(string)`, template engines with user templates
  (`ejs.render(user)`, `pug.compile(user)`, `handlebars.compile(user)`),
  `xml2js`/`libxmljs` with `noent: true`, LDAP filter strings.
- **NAV**: `Model.create(req.body)` / `Object.assign(entity, req.body)`
  (mass assignment), IDOR via `findById(req.params.id)`, `csurf`-less cookie
  sessions, `cors({ origin: true, credentials: true })` or reflected origin,
  JWT `algorithms` missing/`none`, auth middleware mounted after routes.
- **LOG**: prototype pollution (`merge`, `lodash.set/merge/defaultsDeep`,
  `__proto__`/`constructor.prototype` keys from JSON), `node-serialize`,
  `funcster`, `js-yaml.load` (<4 unsafe), `Math.random()` for tokens,
  `crypto.createHash('md5'|'sha1')` for passwords, `rejectUnauthorized: false`,
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, ReDoS regexes on input, unbounded
  `body-parser` limits, tokens in `localStorage`/`sessionStorage`.

### Absent controls & client-held state
Login/OTP routes without `express-rate-limit`/`rate-limiter-flexible`/
`@nestjs/throttler` or a lockout counter → CWE-307 candidate. Unsigned
cookies, `localStorage` values echoed to the server, `jwt.decode` results,
or hidden fields driving role/price/user decisions → candidate. Vendored
libraries in `public/**/lib` or bundled `*.min.js` → Phase 1 Step 5.
Security-critical libraries (cite name@version for SAFE verdicts relying on
them): DOMPurify, sanitize-html, xss, jQuery (`.html()`), Handlebars/EJS/Pug,
jsonwebtoken/jose, node-serialize, js-yaml, xml2js/libxmljs.

## 6. Defaults / FP traps
React/Vue/Angular/Svelte text interpolation escapes HTML; Angular sanitizes
`[innerHTML]` unless `bypassSecurityTrust*`; parameterized query APIs
(`$1`/`?` placeholders, Prisma typed client, tagged `$queryRaw`) are safe;
`res.redirect` with a validated relative path is safe; helmet sets headers
but is not authorization; class-validator DTOs constrain shape only (and
bind extra fields unless `whitelist`/`forbidNonWhitelisted`).

## 7. Grep starters
```
\b(app|router)\.(get|post|put|patch|delete|use|all)\(|@(Controller|Get|Post|Put|Patch|Delete|Body|Param|Query)\(
\breq\.(params|query|body|headers|cookies|files)\b|searchParams|FormData
\b(query|raw|\$queryRawUnsafe|\$executeRawUnsafe|knex\.raw|sequelize\.query)\(
\b(exec|execSync|spawn|execFile)\(|shell:\s*true
\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|bypassSecurityTrust)\b
\b(res\.redirect|window\.location|location\.href|window\.open)\b
\b(eval|new Function|vm\.run|setTimeout\(\s*['"`])\b
\b(__proto__|defaultsDeep|lodash\.(merge|set)|Object\.assign\()\b
\bjwt\.(decode|verify)\b|algorithms|rejectUnauthorized:\s*false|Math\.random\(\)
```

## 8. Exploit tests
One top-level file per finding,
`${CODESCAN_DIR}/exploit_tests/test_vuln_NNN_<desc>.test.ts|js`, run with the
repo's runner (Vitest/Jest/Mocha) or plain `node --test`; supertest
for Express/Koa/Nest, `fastify.inject`, jsdom for DOM sinks.

## 9. Dependency install (Bash mode)
`npm ci` / `pnpm install --frozen-lockfile` / `yarn install --frozen-lockfile`
— lifecycle scripts execute; add `--ignore-scripts` unless the build needs
them. SCA: `npm audit`, `osv-scanner`.
