# Scala EE Security

HTTP authentication for Scala 3 on Scala EE Servlet, with Jakarta Security's names in their roles: one
`HttpAuthenticationMechanism` the application writes, the `IdentityStore`s it asks, and the caller with its groups in
Servlet's request and in JAX-RS's `SecurityContext`. A caller can be kept in the HTTP session, and `request.logout()`
ends it. It runs on the JVM, in a GraalVM native image and on Node.js.

Security is a member of the [Scala EE family](https://docs.anjunar.com/en/start/family), Jakarta EE's concepts in
Scala 3, where it stands in for Jakarta Security as Soteria implements it.

**Documentation: [docs.anjunar.com/en/guides/security](https://docs.anjunar.com/en/guides/security)**

The family's entry on GitHub, with a link to every library: [anjunar/scala-ee](https://github.com/anjunar/scala-ee)

## Adding it to a build

```scala
// build.sbt
libraryDependencies += "com.anjunar" %% "scala-ee-security" % "1.1.0"
```

`scala-ee-security` brings the API and Scala EE Servlet. With Scala EE CDI, `scala-ee-security-cdi` makes the
mechanism and its stores beans. It needs Scala 3.9.0 or later; the family is built and checked with sbt 2.1.2 on
JDK 25.

1.1.0 is the current release, on Maven Central under `com.anjunar`. The branch `master` builds the next version's
snapshot, which is not published: `sbt publishAllLocal` puts it into the local Ivy repository.

## A first example

```scala
import com.anjunar.scalaee.security.AuthenticationStatus
import com.anjunar.scalaee.security.authentication.mechanism.http.{HttpAuthenticationMechanism, HttpMessageContext}
import com.anjunar.scalaee.security.credential.{Credential, UsernamePasswordCredential}
import com.anjunar.scalaee.security.identitystore.{CredentialValidationResult, IdentityStore}
import com.anjunar.scalaee.security.servlet.Security
import com.anjunar.scalaee.servlet.container.Servlets
import com.anjunar.scalaee.servlet.http.{HttpServlet, HttpServletRequest, HttpServletResponse}

final class Passwords extends IdentityStore: // an example; a real store compares hashes, as the guide shows
  def validate(credential: Credential): CredentialValidationResult = credential match
    case c: UsernamePasswordCredential if c.compareTo("ada", "lovelace") => CredentialValidationResult("ada", Set("admin"))
    case _: UsernamePasswordCredential                                   => CredentialValidationResult.Invalid
    case _                                                               => CredentialValidationResult.NotValidated

final class HeaderLogin(store: IdentityStore) extends HttpAuthenticationMechanism:
  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    request.getHeader("X-Login").map(_.span(_ != ':')) match
      case Some((name, password)) =>
        context.notifyContainerAboutLogin(store.validate(new UsernamePasswordCredential(name, password.drop(1)))) // Success, or 401
      case None => context.doNothing() // the request goes on without a caller

final class WhoAmI extends HttpServlet:
  override protected def doGet(request: HttpServletRequest, response: HttpServletResponse): Unit =
    response.writer.write(s"${request.userPrincipal.map(_.name).getOrElse("nobody")}, admin: ${request.isUserInRole("admin")}")

val info = Security.install(
  Servlets.deployment.addServlet(Servlets.servlet("me", new WhoAmI).addMapping("/me")),
  new HeaderLogin(new Passwords) // its filter comes first, before every filter of the deployment
)
```

Deployed on Scala EE Servlet, `GET /me` with `X-Login: ada:lovelace` answers `ada, admin: true`, without the header
`nobody, admin: false`, and with a wrong password 401. A JAX-RS resource reads the same caller from
`@Context SecurityContext`.

`CrossSiteProtection().install(info)` refuses requests that another site's page made the browser send, where they would
change something; install it wherever a session carries a login.

Left out on purpose (architecture, section 1): the built-in Form, Basic and OpenID Connect mechanisms, database and
LDAP stores, remember-me, `@RolesAllowed` and security constraints, JASPIC, more than one mechanism per deployment.
Route policies stay the application's JAX-RS filters that ask the security context.

## Modules

| Artifact | Contents |
|---|---|
| `scala-ee-security-api` | `Credential`, `UsernamePasswordCredential`, `CallerPrincipal`, `IdentityStore`, `CredentialValidationResult`, `AuthenticationStatus`, `HttpAuthenticationMechanism`, `HttpMessageContext` |
| `scala-ee-security` | the runtime on Scala EE Servlet: `Security.install`, the filter, the registered session, logout |
| `scala-ee-security-cdi` | the mechanism and its stores as CDI beans, installed by Servlet's automatic start |

All are built for the JVM and Scala.js.

## Documentation

The family's documentation is one site, [docs.anjunar.com](https://docs.anjunar.com/en). It describes the 1.1 line and
[marks what comes with 1.2](https://github.com/anjunar/scala-ee-docs/blob/master/content/en/start/next.md).

* [Security guide](https://docs.anjunar.com/en/guides/security): the caller, identity stores, the mechanism, the
  deployment, sessions and logout, CDI, a token per request.
* [Tutorial, chapter 5](https://docs.anjunar.com/en/tutorial/accounts): sign-in, sessions and registration in a
  complete application.
* Reference: [diagnostic codes](https://docs.anjunar.com/en/reference/diagnostics),
  [modules](https://docs.anjunar.com/en/reference/modules).

In this repository:

| Document | For |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | the design, what is left out and why |
| [Changelog](CHANGELOG.md), [release](docs/release.md) | what each release brings; the owner's steps to publish |

## Building from source

sbt 2.1, Scala 3.9.0, JDK 25, Node.js for Scala.js. Scala EE Servlet, JAX-RS, CDI and Reflection come from Maven
Central.

```powershell
sbt --server -batch "test"
sbt --server -batch "reflectionCheck"
```

The first runs the tests without CDI and with CDI, on the JVM and on Node.js. The second reads the class files of the
published JARs and fails where one uses reflection at run time.

## Licence

MIT ([LICENSE](LICENSE)).
