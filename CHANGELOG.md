# Changelog

## 2.1.0 (unreleased)

* **A start-up log** (`docs/ARCHITECTURE.md` 6.8): the mechanism that answers for a deployment and the protection against
  cross-site requests, or that there is none, on the `System.Logger` `com.anjunar.scalaee.security`. The level of
  `com.anjunar.scalaee` sets that of the whole family.

## 2.0.0 (2026-12-28)

- Align security, CDI, Servlet and JAX-RS integration with the Scala EE 2.0 release.

## 1.1.0 (2026-12-13)

The first version (plan items A-SE1 to A-SE4 of `ANJUNAR-STACK-PLAN.md`; `docs/ARCHITECTURE.md` draft 0.1).

* `scala-ee-security-api`: `Credential`, `Password`, `UsernamePasswordCredential`, `CallerPrincipal` (Servlet's and
  JAX-RS's `UserPrincipal` at once), `IdentityStore`, `CredentialValidationResult` (`Valid` with groups, `Invalid`,
  `NotValidated`), `AuthenticationStatus`, `HttpAuthenticationMechanism` (`validateRequest`, `secureResponse`,
  `cleanSubject`) and `HttpMessageContext` (`notifyContainerAboutLogin` with groups, `setRegisterSession`,
  `responseUnauthorized`, `doNothing`, `cleanClientSubject`).
* `scala-ee-security`: `Security.install`, a filter first in the deployment's chain that calls the mechanism for every
  request and puts the caller and its groups into Servlet's `Authentication`; the registered session with a new session
  id at a login in an existing session; `secureResponse` after the chain; `request.logout()` through `cleanSubject`.
  JAX-RS's `SecurityContext` answers from it without a change in JAX-RS.
* `scala-ee-security-cdi`: the mechanism as a CDI bean of any scope with its stores injected, installed by a
  `DeploymentCustomizer` of Servlet's automatic start or by `SecurityCdi(container).install(info)`; CDI's
  `HttpServletRequest` reaches `cleanSubject` on logout; two mechanism beans are the deployment problem SE101.
* `CrossSiteProtection`, for the application to install (with CDI, a bean of this type): a request that another site's
  page made the browser send is answered 403 before the mechanism, by `Sec-Fetch-Site` and `Origin`; no token in forms
  (the family's security review of 2026-12-12). Recommended wherever a session carries a login. It needs Scala EE
  Servlet 1.1.
* Tests on Servlet's test kit, on the JVM and on Node.js: 43 on each.
