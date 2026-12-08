package com.anjunar.scalaee.security.tests

import scala.collection.mutable

import com.anjunar.scalaee.reflection.Reflection
import com.anjunar.scalaee.rs.*
import com.anjunar.scalaee.rs.core.{Context, SecurityContext}
import com.anjunar.scalaee.rs.runtime.RestApplication
import com.anjunar.scalaee.rs.servlet.RestServlet
import com.anjunar.scalaee.security.{AuthenticationStatus, CallerPrincipal}
import com.anjunar.scalaee.security.authentication.mechanism.http.{HttpAuthenticationMechanism, HttpMessageContext}
import com.anjunar.scalaee.security.credential.{Credential, UsernamePasswordCredential}
import com.anjunar.scalaee.security.identitystore.{CredentialValidationResult, IdentityStore}
import com.anjunar.scalaee.security.servlet.Security
import com.anjunar.scalaee.servlet.{Filter, FilterChain, ServletRequest, ServletResponse, UserPrincipal}
import com.anjunar.scalaee.servlet.container.{DeploymentInfo, Servlets}
import com.anjunar.scalaee.servlet.http.{HttpServlet, HttpServletRequest, HttpServletResponse}

// The application of the tests without CDI (docs/ARCHITECTURE.md 8): an identity store, a mechanism driven by request
// headers, servlets that tell what the servlet API sees, an application filter, and a JAX-RS resource that tells what
// JAX-RS's SecurityContext sees. The suites in src/test drive it on Servlet's test kit.

/** An application's caller principal with a field of its own, as the Anjunar stack's principal has its user's id. */
final class Member(name: String, val id: Int) extends CallerPrincipal(name)

/** Two callers with passwords: ada, a member and an admin, as a [[Member]]; bob, a member, as a plain principal. */
final class Accounts extends IdentityStore:
  def validate(credential: Credential): CredentialValidationResult = credential match
    case c: UsernamePasswordCredential =>
      if c.compareTo("ada", "lovelace") then CredentialValidationResult(new Member("ada", 1), Set("member", "admin"))
      else if c.compareTo("bob", "builder") then CredentialValidationResult("bob", Set("member"))
      else CredentialValidationResult.Invalid
    case _ => CredentialValidationResult.NotValidated

/** A credential of a kind [[Accounts]] does not know. */
final class Token(val value: String) extends Credential

/** A mechanism that each request tells what to do, so that every test reads as what it sends:
  *
  *  - `X-Login: name:password` asks the store and notifies its answer; `X-Register` registers the login in the session,
  *    under the caller's name or under `X-Register-As`; `X-Token` sends a credential the store does not know;
  *  - `X-Register-Only` registers without a login;
  *  - `X-Fail` returns `SendFailure` without answering; `X-Continue` answers a redirect and returns `SendContinue`;
  *    `X-Unauthorized` answers through `responseUnauthorized()`;
  *  - `X-Late` tries a login in `secureResponse`; `X-Stale` keeps the context of `validateRequest` and uses it in
  *    `secureResponse`;
  *  - anything else: `doNothing()`.
  *
  * What it saw goes to [[log]], in order.
  */
final class HeaderMechanism(store: IdentityStore) extends HttpAuthenticationMechanism:
  val log = mutable.ArrayBuffer.empty[String]

  /** Whether `cleanSubject` leaves the default out, to show that the runtime removes the caller anyway. */
  var quietClean = false

  /** Whether `cleanSubject` invalidates the session instead, as the Anjunar stack's mechanism does. */
  var invalidatingClean = false

  private var kept: Option[HttpMessageContext] = None

  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    log += s"validate ${request.requestURI} caller=${Describe.caller(request.userPrincipal)} wrapped=${request.isInstanceOf[com.anjunar.scalaee.security.servlet.SecuredRequest]}"
    if request.getHeader("X-Stale").isDefined then kept = Some(context)
    def header(name: String) = request.getHeader(name)
    header("X-Login") match
      case Some(login) =>
        val (name, password) = login.span(_ != ':')
        val result           = store.validate(new UsernamePasswordCredential(name, password.drop(1)))
        result match
          case CredentialValidationResult.Valid(principal, groups) if header("X-Register").isDefined =>
            context.setRegisterSession(header("X-Register-As").getOrElse(principal.name), groups)
          case _ => ()
        val status = context.notifyContainerAboutLogin(result)
        log += s"login $name: $status, register=${context.isRegisterSession}, context caller=${context.callerPrincipal.fold("-")(_.name)}"
        status
      case None =>
        if header("X-Token").isDefined then context.notifyContainerAboutLogin(store.validate(new Token("t")))
        else if header("X-Register-Only").isDefined then
          context.setRegisterSession("nobody", Set("member"))
          AuthenticationStatus.Success
        else if header("X-Fail").isDefined then AuthenticationStatus.SendFailure
        else if header("X-Unauthorized").isDefined then context.responseUnauthorized()
        else if header("X-Continue").isDefined then
          response.sendRedirect("/login-page")
          AuthenticationStatus.SendContinue
        else context.doNothing()

  override def secureResponse(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    log += s"secure ${request.requestURI} status=${response.status} caller=${Describe.caller(request.userPrincipal)}"
    if request.getHeader("X-Late").isDefined then attempt(context.notifyContainerAboutLogin("late", Set.empty))
    kept.foreach(k => attempt(k.setRegisterSession("stale", Set.empty)))
    kept = None
    AuthenticationStatus.Success

  override def cleanSubject(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): Unit =
    log += s"clean ${request.requestURI} caller=${Describe.caller(request.userPrincipal)}"
    if invalidatingClean then request.getSession(false).foreach(_.invalidate())
    else if !quietClean then super.cleanSubject(request, response, context)

  private def attempt(body: => Any): Unit =
    try
      val _ = body
      log += "no exception"
    catch case e: IllegalStateException => log += s"IllegalStateException: ${e.getMessage}"

object Describe:
  def caller(principal: Option[UserPrincipal]): String = principal.fold("-") {
    case m: Member          => s"${m.name}(member #${m.id})"
    case c: CallerPrincipal => s"${c.name}(caller)"
    case p                  => s"${p.name}(other)"
  }

  def apply(request: HttpServletRequest): String =
    s"user=${caller(request.userPrincipal)} authType=${request.authType.getOrElse("-")} admin=${request.isUserInRole("admin")} member=${request.isUserInRole("member")}"

/** What the servlet API tells about the request's caller. */
final class WhoAmI extends HttpServlet:
  override protected def doGet(request: HttpServletRequest, response: HttpServletResponse): Unit =
    response.contentType = "text/plain"
    response.writer.print(Describe(request))

/** Logs the caller out, then tells what is left. */
final class Logout extends HttpServlet:
  override protected def doGet(request: HttpServletRequest, response: HttpServletResponse): Unit =
    request.logout()
    response.contentType = "text/plain"
    response.writer.print(s"after logout ${Describe(request)}")

/** Makes a session without a login and answers its id. */
final class SessionServlet extends HttpServlet:
  override protected def doGet(request: HttpServletRequest, response: HttpServletResponse): Unit =
    response.contentType = "text/plain"
    response.writer.print(request.getSession().id)

/** An application filter on every path: what it sees of the caller, which the runtime's filter set before it. */
final class Probe(log: mutable.ArrayBuffer[String]) extends Filter:
  def doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain): Unit =
    request match
      case r: HttpServletRequest => log += s"probe ${r.requestURI} caller=${Describe.caller(r.userPrincipal)}"
      case _                     => ()
    chain.doFilter(request, response)

/** What JAX-RS's SecurityContext tells about the request's caller (A-SE3). */
@Path("me")
class Me:
  @GET @Produces("text/plain")
  def get(@Context security: SecurityContext): String =
    val principal = security.userPrincipal.fold("-") {
      case m: Member          => s"${m.name}(member #${m.id})"
      case c: CallerPrincipal => s"${c.name}(caller)"
      case p                  => s"${p.name}(adapter)"
    }
    s"user=$principal scheme=${security.authenticationScheme.getOrElse("-")} admin=${security.isUserInRole("admin")} member=${security.isUserInRole("member")}"

object App:
  /** The deployment: the servlets, JAX-RS under /api, the probe filter on every path, and the runtime installed with
    * `mechanism` after them.
    */
  def deployment(mechanism: HttpAuthenticationMechanism, probe: mutable.ArrayBuffer[String]): DeploymentInfo =
    val rest = RestApplication.builder.resources(Reflection.registry.resolve[Me]).path("api").deploy()
    if !rest.isValid then throw new IllegalStateException(rest.problems.mkString("; "))
    val info = Servlets.deployment
      .addServlet(Servlets.servlet("whoami", new WhoAmI).addMapping("/whoami"))
      .addServlet(Servlets.servlet("logout", new Logout).addMapping("/logout"))
      .addServlet(Servlets.servlet("session", new SessionServlet).addMapping("/session"))
      .addServlet(RestServlet.info(rest.application.get))
      .addFilter(Servlets.filter("probe", new Probe(probe)))
      .addFilterUrlMapping("probe", "/*")
    Security.install(info, mechanism)
