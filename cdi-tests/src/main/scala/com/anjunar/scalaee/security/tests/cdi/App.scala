package com.anjunar.scalaee.security.tests.cdi

import scala.collection.mutable

import com.anjunar.scalaee.cdi.context.ApplicationScoped
import com.anjunar.scalaee.cdi.inject.{Produces as CdiProduces, Singleton}
import com.anjunar.scalaee.http.HttpServer
import com.anjunar.scalaee.http.testing.InMemoryEngine
import com.anjunar.scalaee.rs.*
import com.anjunar.scalaee.rs.core.{Application, Context, SecurityContext}
import com.anjunar.scalaee.security.{AuthenticationStatus, CallerPrincipal}
import com.anjunar.scalaee.security.authentication.mechanism.http.{HttpAuthenticationMechanism, HttpMessageContext}
import com.anjunar.scalaee.security.credential.{Credential, UsernamePasswordCredential}
import com.anjunar.scalaee.security.identitystore.{CredentialValidationResult, IdentityStore}
import com.anjunar.scalaee.security.servlet.CrossSiteProtection
import com.anjunar.scalaee.servlet.cdi.{HttpServerCustomizer, ServerStartup}
import com.anjunar.scalaee.servlet.http.{HttpServletRequest, HttpServletResponse}

// The application of the tests with CDI (docs/ARCHITECTURE.md 8), shaped as the Anjunar stack's: the mechanism and the
// identity store are beans, the mechanism gets the store injected through its constructor, and a JAX-RS resource logs
// out through CDI's injected `HttpServletRequest`.

/** What happened, in order. The tests run on one execution: no locks. */
object Log:
  private val lines = mutable.ArrayBuffer.empty[String]
  def add(line: String): Unit = lines += line
  def take(): Seq[String] =
    val r = lines.toSeq
    lines.clear()
    r

@ApplicationPath("api")
class Api extends Application

/** The application's principal, with its user's id. */
final class Member(name: String, val id: Int) extends CallerPrincipal(name)

/** The identity store bean, application-scoped as the stack's: ada, a member and an admin. */
@ApplicationScoped class Accounts extends IdentityStore:
  def validate(credential: Credential): CredentialValidationResult = credential match
    case c: UsernamePasswordCredential if c.compareTo("ada", "lovelace") => CredentialValidationResult(new Member("ada", 1), Set("member", "admin"))
    case _: UsernamePasswordCredential                                   => CredentialValidationResult.Invalid
    case _                                                               => CredentialValidationResult.NotValidated

/** The mechanism bean, application-scoped as the stack's, its store injected through the constructor (F-AS20): `X-Login: name:password` logs in and registers the login in the session;
  * anything else does nothing, so that a registered caller goes on as the caller.
  */
@ApplicationScoped class HeaderMechanism(store: IdentityStore) extends HttpAuthenticationMechanism:
  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    request.getHeader("X-Login") match
      case Some(login) =>
        val (name, password) = login.span(_ != ':')
        store.validate(new UsernamePasswordCredential(name, password.drop(1))) match
          case valid @ CredentialValidationResult.Valid(principal, groups) =>
            context.setRegisterSession(principal.name, groups)
            context.notifyContainerAboutLogin(valid)
          case _ => context.responseUnauthorized()
      case None => context.doNothing()

  override def cleanSubject(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): Unit =
    Log.add(s"cleanSubject caller=${request.userPrincipal.fold("-")(_.name)}")
    super.cleanSubject(request, response, context)

/** The protection against cross-site requests, a bean of the application's making: not for the path of its webhook. */
@Singleton class Protections:
  @CdiProduces @Singleton def crossSite: CrossSiteProtection = CrossSiteProtection().except(_.requestURI.endsWith("/hook"))

/** A second producer of it, not discovered; SE102's test adds it by hand. */
class OtherProtections:
  @CdiProduces @Singleton def crossSite: CrossSiteProtection = CrossSiteProtection()

/** A second mechanism. No bean-defining annotation, so discovery leaves it out; SE101's test adds it by hand. */
class OtherMechanism extends HttpAuthenticationMechanism:
  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    context.doNothing()

/** The caller as JAX-RS sees it, and a logout through CDI's `HttpServletRequest`. */
@Path("account")
class Account(request: HttpServletRequest):
  @GET @Produces("text/plain")
  def me(@Context security: SecurityContext): String =
    val principal = security.userPrincipal.fold("-") {
      case m: Member => s"${m.name}(member #${m.id})"
      case p         => s"${p.name}(other)"
    }
    s"user=$principal scheme=${security.authenticationScheme.getOrElse("-")} admin=${security.isUserInRole("admin")}"

  @POST @Path("logout") @Produces("text/plain")
  def logout(): String =
    request.logout()
    s"after logout user=${request.userPrincipal.fold("-")(_.name)}"

/** The automatic start's switch: off for the tests that build their servers by hand, on with the in-memory engine for
  * the test of the customizer.
  */
object StartupSwitch:
  var settings: ServerStartup       = ServerStartup.Disabled
  var engine: InMemoryEngine | Null = null

@Singleton class StartupSettings:
  @CdiProduces def startup: ServerStartup = StartupSwitch.settings

/** Gives the automatic start's server the in-memory engine, so that no socket is opened. */
@Singleton class InMemoryServer extends HttpServerCustomizer:
  def customize(builder: HttpServer.Builder): HttpServer.Builder =
    val e = StartupSwitch.engine
    if e == null then builder else builder.engine(e.nn)
