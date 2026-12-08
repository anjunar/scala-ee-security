# Scala EE Security

HTTP authentication mechanisms and identity stores for Scala 3 on Scala EE Servlet, in the roles of Jakarta Security's,
on the JVM and on Node.js. The member of the Scala EE family that takes Soteria's place in the Anjunar stack, with only
what the stack uses: one mechanism per deployment, identity stores the mechanism asks, the caller and its groups in
Servlet's request and JAX-RS's `SecurityContext`, a caller kept in the HTTP session, logout through the mechanism.

```scala
import com.anjunar.scalaee.security.AuthenticationStatus
import com.anjunar.scalaee.security.authentication.mechanism.http.{HttpAuthenticationMechanism, HttpMessageContext}
import com.anjunar.scalaee.security.credential.{Credential, UsernamePasswordCredential}
import com.anjunar.scalaee.security.identitystore.{CredentialValidationResult, IdentityStore}
import com.anjunar.scalaee.servlet.http.{HttpServletRequest, HttpServletResponse}

final class Passwords extends IdentityStore:
  def validate(credential: Credential): CredentialValidationResult = credential match
    case c: UsernamePasswordCredential if c.compareTo("ada", "lovelace") => CredentialValidationResult("ada", Set("admin"))
    case _: UsernamePasswordCredential                                   => CredentialValidationResult.Invalid
    case _                                                               => CredentialValidationResult.NotValidated

final class HeaderLogin(store: IdentityStore) extends HttpAuthenticationMechanism:
  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    request.getHeader("X-Login").map(_.span(_ != ':')) match
      case Some((name, password)) =>
        val result = store.validate(new UsernamePasswordCredential(name, password.drop(1)))
        result match
          case CredentialValidationResult.Valid(principal, groups) => context.setRegisterSession(principal.name, groups)
          case _                                                   => ()
        context.notifyContainerAboutLogin(result)       // Success, or SendFailure: 401
      case None => context.doNothing()                  // the session's registered caller, if any, goes on
```

Without CDI the mechanism goes into the deployment by hand, as the first filter:

```scala
val info = Security.install(Servlets.deployment.addServlet(RestServlet.info(application)), new HeaderLogin(new Passwords))
```

With CDI (`scala-ee-security-cdi`) the mechanism and its stores are beans, `@ApplicationScoped class HeaderLogin(store:
IdentityStore)`, and Servlet's automatic start installs the filter; a server built by hand calls
`SecurityCdi(container).install(info)`. Servlets read `request.userPrincipal` and `request.isUserInRole`; JAX-RS resources
and filters `@Context SecurityContext`, whose `userPrincipal` is the principal the mechanism notified, an application's
subclass of `CallerPrincipal` included; `request.logout()` calls the mechanism's `cleanSubject`.

**Left out on purpose** (docs/ARCHITECTURE.md 1): the built-in Form, Basic and OpenID Connect mechanisms, database and
LDAP stores and the store handler, remember-me, `SecurityContext.authenticate` and its parameters, Jakarta Security's own
`SecurityContext`, `@RolesAllowed` and security constraints, JASPIC, more than one mechanism. Route policies stay the
application's JAX-RS filters that ask the security context.

**Status.** Draft 0.1 (2026-12-08): the API, the runtime on Servlet and the CDI integration, plan items A-SE1 to A-SE4
of `ANJUNAR-STACK-PLAN.md`. 37 tests on the JVM and on Node.js. Not released: the first release is 1.1.0, with the
family's 1.1 round ([docs/release.md](docs/release.md)). The design is [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md);
section 9 is the stack's move.

## Modules

| Artifact | What |
|---|---|
| `scala-ee-security-api` | `Credential`, `UsernamePasswordCredential`, `CallerPrincipal`, `IdentityStore`, `CredentialValidationResult`, `AuthenticationStatus`, `HttpAuthenticationMechanism`, `HttpMessageContext` |
| `scala-ee-security` | The runtime on Scala EE Servlet: `Security.install`, the filter, the registered session, logout |
| `scala-ee-security-cdi` | The mechanism as a CDI bean, the automatic start's customizer, SE101 |

Each for the JVM and Scala.js, built on Scala EE Servlet, JAX-RS and CDI 1.0.0 and Reflection 1.0.1.

## Building

```powershell
sbt --server -batch "test"
```

runs the tests without CDI and with CDI on the JVM and on Node.js. `publishAllLocal` publishes the six published rows to
the local Ivy repository. Nothing here pushes or publishes to Maven Central; that is the owner's (docs/release.md).

## Licence

MIT, see [LICENSE](LICENSE).
