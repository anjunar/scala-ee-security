# Scala EE Security: architecture

Draft 0.3, 2026-12-22: `reflectionCheck` reads the published JARs for reflection at run time (8), from the owner's
roadmap of that day, phase 1, package 5. Draft 0.2, 2026-12-12: the opt-in protection against cross-site requests (6.7, ADR-SE08), finding SE-1 of the family's
security review. Draft 0.1, 2026-12-08. A member of the Scala EE family, decided by the owner on 2026-12-08 (14:42 local, "Ja, beides
Repos und beim sotieria ersatz nur das was wir brauchen"; `ANJUNAR-STACK-PLAN.md` Q-AS4, items A-SE1 to A-SE4; audit
finding F-AS18). Ids: decisions `ADR-SEn`, open questions `Q-SEn`, deployment problems `SEnnn`, requests to siblings
`XR-SEn` (none so far).

## 1. Purpose and scope

The Anjunar stack authenticates with Jakarta Security, implemented by Soteria. When the stack moves to Scala EE, this
member takes Soteria's place, with **only what the stack uses** (the owner's words above). What the stack uses, as read
on 2026-12-08 (`ANJUNAR-STACK-PLAN.md`, section "Security"): one `HttpAuthenticationMechanism`
(`SoteriaAuthenticationMechanism.scala`), one `IdentityStore` for passwords (`PasswordIdentityStore.scala`),
`Credential`, `UsernamePasswordCredential`, `CallerPrincipal`, `CredentialValidationResult` with groups,
`AuthenticationStatus` as the result of its sign-in flows, and `SoteriaLogin.scala` (`changeSessionId`, the principal into
the session, `request.logout()`).

Left out on purpose, each an addition later if an application needs it:

| Left out | Why, and what there is instead |
|---|---|
| The built-in mechanisms: Form, custom Form, Basic (`@…AuthenticationMechanismDefinition`), `@LoginToContinue` | The stack signs in through its own JAX-RS resources; an application writes its mechanism against 5.4 |
| OpenID Connect (`@OpenIdAuthenticationMechanismDefinition`, `OpenIdContext`) | Google and Twitch sign-in are the stack's own flows |
| Database and LDAP stores (`@DatabaseIdentityStoreDefinition`, `@LdapIdentityStoreDefinition`), `IdentityStoreHandler`, `Pbkdf2PasswordHash` | The stack's store is its own JPA query with its own `PasswordHash`, called by its sign-in resource; no store is called by the runtime (5.3) |
| Remember-me (`@RememberMe`, `RememberMeIdentityStore`, `RememberMeCredential`) | Not used |
| `SecurityContext.authenticate`, `AuthenticationParameters`, `HttpMessageContext.getAuthParameters`, `isAuthenticationRequest`, `isNewAuthentication` | The stack never calls `authenticate`; its mechanism's branches that read the parameters are dead today (9) |
| Jakarta Security's own `SecurityContext` (`getCallerPrincipal`, `isCallerInRole`, `getPrincipalsByType`, `hasAccessToWebResource`) | The servlet request and JAX-RS's `SecurityContext` answer the same (6.5) |
| `@RolesAllowed`, `@DeclareRoles`, `@ServletSecurity`, security constraints, `HttpMessageContext.isProtected` | The stack's route policies (`@AdminOnly`, `@RateLimited`) stay its own JAX-RS filters that ask the security context; the mechanism runs for every request (6.1) |
| `@AutoApplySession`, `@RememberMe` interceptors | A registered session is always applied (6.2), as `setRegisterSession` asks |
| JASPIC: `getClientSubject`, `getMessageInfo`, `getHandler`, `withRequest`, `wrap`, `redirect` and `forward` helpers | No JASPIC: the runtime is a servlet filter (ADR-SE01); a mechanism redirects or forwards with the response and request it gets |
| More than one mechanism, qualifiers to pick one | One per deployment; two beans are SE101 (7) |
| A mapping from groups to roles | Groups are roles, one to one, as Soteria does without a mapping |
| Credentials other than the password one (`BasicAuthenticationCredential`, `CallerOnlyCredential`, `RememberMeCredential`) | An application defines its own `Credential` subclasses (5.2) |

## 2. The owner's rules, as they apply here

As in every member: the concepts and ergonomics of Jakarta EE, not its API (an experienced Jakarta EE developer finds
`HttpAuthenticationMechanism`, `HttpMessageContext`, `IdentityStore`, `CredentialValidationResult`, `CallerPrincipal`
in the same roles); Scala types in the API (`Option`, `Set`, enums, no `null`); only Scala annotations; closed world, no
class-path scanning; JVM and Node.js. The licence is MIT. Nothing is pushed or published without the owner.

## 3. The siblings' seams

This member needs no change in a sibling; it builds on Servlet's 1.1, for `AllowedOrigins` (6.7), and on the 1.0.0
releases of JAX-RS and CDI:

| Seam | Sibling | Used for |
|---|---|---|
| `Authentication`, an exchange attachment that every request wrapper sees: `setAuthentication`, `logout()`, `userPrincipal`, `remoteUser`, `authType`, `isUserInRole` (with the specification's `*` and `**`) | Servlet (its Q-S7) | The caller of a request (6.1) |
| `DeploymentInfo.filterMappings`, filters by instance, `HttpServletRequestWrapper` | Servlet | The runtime's filter first in the chain (6.1), logout through the mechanism (6.4) |
| `AllowedOrigins`, the rules which page may make a browser send a request, shared with the WebSocket member's handshake check | Servlet's HTTP core, since 1.1 | The protection against cross-site requests (6.7) |
| Sessions with `changeSessionId`, `isNew`, attributes, invalidation | Servlet | The registered session (6.2) |
| `DeploymentCustomizer`, `CurrentRequest` | Servlet's CDI module (XR-RS1 point 7) | The automatic start's deployment, CDI's `HttpServletRequest` (7) |
| `SecurityContext` from the servlet request; a principal that is both APIs' `UserPrincipal` passes through unchanged | JAX-RS (its Q-RS10, XR-RS1 point 1, RS6) | `getUserPrincipal` and `isUserInRole` in resources and filters (6.5) |
| `Extension`, `AfterBeanDiscovery.addBean`, `AfterDeploymentValidation.addDeploymentProblem` | CDI | The mechanism bean, SE101 (7) |

## 4. Modules

| Module | Artifact | Depends on | Platforms |
|---|---|---|---|
| `api/` | `scala-ee-security-api` | `scala-ee-servlet-api` (requests, responses, `UserPrincipal`), `scala-ee-jax-rs-api` (its `UserPrincipal`, ADR-SE02) | JVM, Scala.js |
| `security/` | `scala-ee-security` | the API, `scala-ee-servlet` (the container's deployment) | JVM, Scala.js (Node.js) |
| `cdi/` | `scala-ee-security-cdi` | the runtime, `scala-ee-cdi-api`, `scala-ee-servlet-cdi` | JVM, Scala.js (Node.js) |
| `tests/` | not published | the runtime, Servlet's test kit, JAX-RS's servlet, MUnit | JVM, Node.js |
| `cdi-tests/` | not published | the CDI module, Servlet's test kit, JAX-RS's CDI module, CDI's runtime, MUnit | JVM, Node.js |

The build is the family's template: Scala 3.9.0, sbt 2.1.2 with `projectMatrix`, Scala.js 1.23.0 with CommonJS modules,
Scala EE Reflection's plug-in 1.0.1 (the CDI module's extension is described, `Annotated` scope) and CDI's plug-in 1.0.0
for the CDI tests (`cdiValidate` runs before them).

## 5. The API (`scala-ee-security-api`)

Package `com.anjunar.scalaee.security`, with the subpackages of Jakarta Security's names: `credential`,
`identitystore`, `authentication.mechanism.http`.

### 5.1 The caller principal

`CallerPrincipal(name)` is an open class, so that an application adds its own fields (the stack's
`SimplicityBlogPrincipal` its user's id and roles). It is Servlet's `UserPrincipal` and JAX-RS's at once (ADR-SE02), so
that `request.userPrincipal` and `SecurityContext.userPrincipal` give the object the mechanism notified, not a copy.

### 5.2 Credentials

`Credential` is a trait with `isCleared`, `clear()` and `isValid`, all with defaults; an application's own kinds extend
it. `UsernamePasswordCredential(caller, password)` holds a `Password`, whose characters `clear()` overwrites (the array
given, not a copy), and which compares in a time that depends on the lengths only. Neither prints the password.

### 5.3 The identity store

`IdentityStore.validate(credential): CredentialValidationResult`, where the result is an enum: `Valid(principal,
groups)`, `Invalid`, `NotValidated` (Jakarta's `VALID`, `INVALID`, `NOT_VALIDATED`, the status being the case).
`CredentialValidationResult(principal, groups)` and `CredentialValidationResult(callerName, groups)` make valid ones.
The runtime calls no store: the mechanism decides which store it asks and when, and an application may ask one from
anywhere, as the stack's sign-in resource does. There is no `IdentityStoreHandler`, no validation types and no
priorities: with one store the stack needs none of them.

### 5.4 The mechanism and the status

`HttpAuthenticationMechanism` has Jakarta's three methods with the same roles: `validateRequest` (abstract),
`secureResponse` (default `Success`) and `cleanSubject` (default `context.cleanClientSubject()`). `AuthenticationStatus`
has Jakarta's four values, `NotDone`, `SendContinue`, `Success`, `SendFailure`; what the runtime does with each is 6.1.

### 5.5 The message context

| Jakarta Security | Here |
|---|---|
| `getRequest`, `getResponse` | `request`, `response` |
| `getCallerPrincipal`, `getGroups` | `callerPrincipal: Option[CallerPrincipal]`, `groups: Set[String]`: what this call notified |
| `isRegisterSession`, `setRegisterSession(callerName, groups)` | The same (6.2) |
| `notifyContainerAboutLogin(principal, groups)`, `(callerName, groups)`, `(result)` | The same; a result that is not `Valid` returns `SendFailure` and notifies nothing |
| `responseUnauthorized()`, `responseNotFound()` | `responseUnauthorized()` answers 401 where nothing is committed and returns `SendFailure`; for 404 a mechanism answers itself |
| `doNothing()` | The same, `NotDone` |
| `cleanClientSubject()` | The same: the caller leaves the request, the registration the session |
| `redirect`, `forward`, `getAuthParameters`, `isProtected`, `isAuthenticationRequest`, JASPIC's | Left out (1) |

A context belongs to one call. Logins and registrations are taken only in `validateRequest` and only while it runs:
anywhere else they throw `IllegalStateException`, so that a mechanism cannot change a caller after the request went on.

## 6. The runtime (`scala-ee-security`)

### 6.1 The filter

`Security.install(info, mechanism)` adds the filter `scala-ee-security` to a deployment, mapped to every path for
`REQUEST` dispatches and asynchronous, and puts its mapping **first**, before every mapping the deployment has or gets
later (ADR-SE01). Installing twice is an `IllegalStateException`. Per request it:

1. sets the caller of the session's registration (6.2) as the request's `Authentication`, unless something in front of
   the deployment set one (an initial handler);
2. wraps the request in a `SecuredRequest` (6.4), which the mechanism, the application's filters and servlets and
   JAX-RS see;
3. calls `validateRequest`, then by its status:
   - `Success`: the caller the call notified, with its groups, becomes the request's `Authentication`
     (`CallerAuthentication`, type `SCALA_EE_SECURITY`, its groups its roles), and the session's registration where the
     call asked for one (6.2); then the chain runs. A `Success` without a notification leaves the request as it came;
   - `NotDone`: the chain runs, with the registered caller if there is one;
   - `SendFailure`: the caller leaves the request (not the session); 401 where the mechanism committed nothing; the
     chain does not run;
   - `SendContinue`: the request ends with what the mechanism answered (a redirect, a challenge);
4. after the chain, calls `secureResponse` (6.3).

Forwards, includes, error and asynchronous dispatches keep the caller of their request: the attachment belongs to the
exchange.

### 6.2 The registered session

`setRegisterSession(callerName, groups)` with a login in the same call keeps the login in the HTTP session (attribute
`com.anjunar.scalaee.security.registration`, a serializable `CallerAuthentication`). Where the notified principal has
the registered name, the session keeps that object, an application's subclass included; otherwise a plain
`CallerPrincipal(callerName)`. The groups kept are the registered ones. The session's later requests have the caller
**before** the mechanism runs, so a mechanism that has nothing to do returns `doNothing()` and the request goes on as
the caller (Soteria's behaviour with `setRegisterSession`, which applies the registration without asking the
mechanism; here the mechanism is asked, ADR-SE03). A later login replaces the registration; a failed one removes the
caller from its request only.

A registration in a session that existed before the request (one the client knew) first changes the session's id
(`changeSessionId`), so that an id fixed before the login does not carry it; a session the login creates keeps its new
id. The old id names no session afterwards.

### 6.3 `secureResponse`

Called after the chain returns, with a context of its own that takes no logins; the runtime does not use its status.
For an asynchronous request it runs when the chain returns, not when the response ends: a mechanism that needs the end
adds an `AsyncListener`.

### 6.4 Logout

`logout()` of the request the filter hands on calls the mechanism's `cleanSubject`, then removes the caller from the
request and the registration from the session, whatever `cleanSubject` did (ADR-SE05). A `cleanSubject` that
invalidates the session, as the stack's does, is fine: the runtime then finds no session to clean. A `logout()` inside
`cleanSubject` does only the removal, not a second call. The request that Servlet gives a filter in front of the
runtime's, or a reference to it kept elsewhere, does not reach the mechanism: its `logout()` only removes the
attachment.

### 6.5 JAX-RS

Nothing to do in JAX-RS (A-SE3): its servlet builds its `SecurityContext` from the servlet request it gets, which is the
runtime's wrapper. `userPrincipal` is the notified principal itself (ADR-SE02), `isUserInRole` asks the groups,
`authenticationScheme` is `SCALA_EE_SECURITY`, `isSecure` is the request's. The stack's `@AdminOnly` and `@RateLimited`
filters ask it as they ask Jakarta's today.

### 6.6 WebSocket

The WebSocket member's handshake is a request of the deployment: where it is served through the filter chain, its
request has the caller as every other request does (`request.userPrincipal`, `request.authentication`). The stack's
handshake reads its principal from its own session attribute, which this member does not touch.

### 6.7 Cross-site requests

A browser sends the user's cookies with a request that a page of another site made it send. Servlet's session cookie is
`SameSite=Lax`, so that a browser leaves it out of another site's `POST`; that is one attribute of one cookie. It does
not cover a page of a sibling subdomain (same site, another origin), an application that sets `SameSite=None`, Basic
authentication or a client certificate (the security review's SE-1).

`CrossSiteProtection().install(info)` adds the filter `scala-ee-security-cross-site`, in front of every other filter, the
mechanism's included, so that another site's page cannot log its visitor in either. A request with a method other than
`GET`, `HEAD` and `OPTIONS` passes where the browser says `Sec-Fetch-Site: same-origin` or `none` (the user asked for
it), where its `Origin` is one the application named, and, without `Sec-Fetch-Site`, where its `Origin` is the request's
own or missing. Any other is answered 403. The rules are Servlet's `AllowedOrigins`, as Go's `CrossOriginProtection` has
them; there is no token in forms and no state. `except` leaves requests out: an endpoint with bearer tokens, a webhook.

What changes something on `GET` is not protected, and no token protects it either.

### 6.8 The start-up log

Since 2.1 the runtime says which mechanism answers for a deployment and whether the protection against cross-site requests is
on, and the CDI module where there is no bean of the one or the other, to the `System.Logger`
`com.anjunar.scalaee.security`, with the level INFO. No caller and no credential is ever written. One setting for `com.anjunar.scalaee` governs the whole family: with `java.util.logging`, which is the default behind `System.Logger`, `com.anjunar.scalaee.level=WARNING` silences the start and `FINE` shows everything. On Node.js, which
has no `System.Logger`, the lines go to the standard error stream where the system property `com.anjunar.scalaee.log` is
`info` or `debug`.

## 7. CDI (`scala-ee-security-cdi`)

- **The mechanism** is the application's bean of type `HttpAuthenticationMechanism`, of any scope; its stores are beans
  it injects, through its constructor (the stack's beans are `@ApplicationScoped`; constructor injection is the shape
  that works on CDI 1.0.0, `ANJUNAR-STACK-PLAN.md` F-AS20). Two such beans are the deployment problem **SE101**, which
  fails `cdiValidate` and the container's start (CDI reports it as its C299, a problem an extension added, with SE101
  in the message, as it reports Servlet's W101). No mechanism bean installs nothing.
- **The filter** joins the automatic start's deployment through a singleton `DeploymentCustomizer` that the extension
  adds; it comes first whatever order the customizers run in. A server built by hand installs it with
  `SecurityCdi(container).install(info)`, beside `ServletCdi` and `RestCdi`.
- **The protection against cross-site requests** (6.7) is the application's bean of type `CrossSiteProtection`, made by a
  producer, if it has one; the customizer installs its filter, with or without a mechanism. Two are **SE102**.
- **Logout**: CDI's `HttpServletRequest` is the request the filter hands on (the filter sets Servlet's
  `CurrentRequest`), so that `logout()` of an injected request reaches `cleanSubject`, as `SoteriaLogin` needs. A bean
  that used the injected request before the filter ran keeps the container's request for that request.

## 8. Tests

`sbt test` runs both test projects on the JVM and on Node.js (43 tests on each, 2026-12-12):

- `tests/`, without CDI, on Servlet's test kit: the API's values; the four statuses (the runtime's 401, the
  mechanism's own answer, the servlet not reached); a login with the application's principal, its roles and the
  runtime's type; the application's filters after the runtime's; the registered session across requests with a client
  that keeps cookies; the new session id at a login in a session the client had, the old id carrying no caller; a login
  in a new session; registration under another name, without a login, replaced, kept after a failed login; logout with
  the default `cleanSubject`, without it, and with one that invalidates the session; the context's phases; installing
  twice; the filter's place; JAX-RS's `SecurityContext` through its servlet; the protection against cross-site requests:
  what it refuses before the mechanism, what passes, named origins and exceptions, its filter's place.
- `cdi-tests/`, with CDI: an `@ApplicationScoped` mechanism with an `@ApplicationScoped` store injected through its
  constructor, on a server built by hand; logout through CDI's injected `HttpServletRequest`; the automatic start on
  the in-memory engine, the filter installed by the customizer; SE101 with two mechanisms, at the container's start and in a validation bootstrap (what `cdiValidate` runs); no mechanism, no filter;
  the protection as a bean, on both kinds of server, and SE102 with two.

`reflectionCheck`, in the CI too, reads the class files of the published JARs, for the JVM and for Scala.js, what
Reflection generates included: no `java.lang.reflect`, no class loaded, created or found by its name, no method handle,
no structural type (`project/ReflectionScan.scala`).

## 9. The Anjunar stack's move (C3)

| The stack today | On this member |
|---|---|
| `SoteriaAuthenticationMechanism`, `@ApplicationScoped`, `@Inject var`s | The same class on 5.4, the store, the entity manager and the token validator through its constructor (F-AS20) |
| Its branches on `getAuthParameters.getCredential` (`UsernamePasswordCredential`, `SimplicityBlogPrincipalCredential`) | Dead today: only `SecurityContext.authenticate` sets the parameters, and the stack never calls it (its sign-in resources call the store and `SoteriaLogin` directly). C3 drops them |
| Its default branch: the principal from `request.getUserPrincipal` or the session attribute, checked, else the anonymous principal; `notifyContainerAboutLogin(principal, principal.roles)` | The same calls: `request.userPrincipal`, `notifyContainerAboutLogin(principal, roles)` with `roles` a Scala `Set[String]` |
| `cleanSubject` invalidates the session | Works (tested, 8). **But** `SoteriaLogin.logout()` invalidates the session it held **after** `request.logout()`; with this member `request.logout()` reaches `cleanSubject`, which invalidated it already, and the second `invalidate()` throws `IllegalStateException` (Servlet's specification). C3 keeps one of the two |
| `SimplicityBlogPrincipal extends jakarta.security.enterprise.CallerPrincipal` | `extends com.anjunar.scalaee.security.CallerPrincipal`; its `roles` as a Scala `Set` |
| `PasswordIdentityStore`: `NOT_VALIDATED_RESULT`, `INVALID_RESULT`, `new CredentialValidationResult(principal, groups.asJava)`, `credential.getCaller`, `getPasswordAsString` | `NotValidated`, `Invalid`, `CredentialValidationResult(principal, groups)`, `credential.caller`, `passwordAsString`; `@Inject var entityManager` through the constructor |
| `SignInProcess`: `validationResult.getStatus` | A match on the enum's cases |
| `SoteriaLogin.login`: `changeSessionId`, the principal into its own session attribute | Unchanged: it is Servlet's API. The mechanism restores the principal from that attribute per request, as today; `setRegisterSession` is not needed |
| `AuthenticationStatus.SUCCESS`, `SEND_FAILURE` in the sign-in flows | `AuthenticationStatus.Success`, `SendFailure` |
| `@AdminOnly`, `@RateLimited` on `@AccessPolicy`, `CurrentIdentity`, `SecurityInterceptor` | Unchanged; JAX-RS's `SecurityContext` answers from the caller (6.5) |

Under Undertow today the mechanism probably never runs (no JASPIC provider registers it; `CurrentIdentity`'s comment
says the identity comes from the session attribute). On this member it runs for every request, so the stack's anonymous
principal becomes every unauthenticated request's caller: C3's pilot on the user feature should check that nothing
reads "has a principal" as "is signed in".

## 10. Decisions

- **ADR-SE01, a servlet filter, first.** Not JASPIC and not an initial handler: the filter sees the servlet request and
  its session, its wrapper is what servlets and JAX-RS see (logout, 6.4), and it runs on the JVM and on Node.js alike.
  Its mapping is put first in the deployment's list, so that every application filter sees the caller. A filter that a
  `ServletContainerInitializer` adds with `isMatchAfter = false` while the deployment starts may come before it.
- **ADR-SE02, the caller principal is both principals.** `CallerPrincipal` implements Servlet's and JAX-RS's
  `UserPrincipal`, so that JAX-RS passes it through unchanged and JAX-RS needed no change for A-SE3. The API module
  depends on `scala-ee-jax-rs-api` for that one trait.
- **ADR-SE03, the mechanism is asked on every request.** With a registered session the caller is set before
  `validateRequest`, and the mechanism may confirm it (`doNothing()`), replace it or refuse the request. Soteria skips
  the mechanism instead; asking it costs one call and lets a mechanism end a session whose account was locked, which
  the stack does today on its own path.
- **ADR-SE04, a new session id at a registration in an existing session.** Done by the runtime, so that no mechanism
  forgets it (session fixation).
- **ADR-SE05, logout through the wrapper.** `HttpServletRequest.logout()` is Servlet's; the runtime reaches the mechanism
  through the request wrapper it hands on, and the CDI module makes that wrapper CDI's request.
- **ADR-SE06, one mechanism.** The stack has one; several would need an order and a way to combine statuses that no
  caller asks for. Two beans are SE101.
- **ADR-SE07, the first release is 1.1.0.** The member joins with the family's 1.1 round, as Scala EE WebSocket does
  (`version.sbt` 1.1.0-SNAPSHOT).
- **ADR-SE08, the protection against cross-site requests is the application's to ask for.** On by default it would refuse
  what some applications offer other sites on purpose: the stack's MCP and OAuth endpoints answer with CORS and bearer
  tokens, and Scala EE Security cannot tell them from a forged form. The session cookie's `SameSite=Lax` stays the
  default protection, and the README recommends this one to every application whose session carries a login.

## 11. Open questions

None needs the owner now. Q-SE1, for C3: whether the stack keeps its own session attribute (as today, 9) or moves to
`setRegisterSession`. Recommended: keep it for the move, so that C3 changes imports and injection only.

## 12. Diagnostics

| Code | Where | Meaning |
|---|---|---|
| SE101 | `cdiValidate`, the container's start (inside CDI's C299) | More than one bean of type `HttpAuthenticationMechanism`; the message names their classes |
| SE102 | `cdiValidate`, the container's start (inside CDI's C299) | More than one bean of type `CrossSiteProtection`; the message names the classes that declare them |
