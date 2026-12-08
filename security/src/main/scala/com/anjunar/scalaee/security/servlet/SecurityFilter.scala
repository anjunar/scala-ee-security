package com.anjunar.scalaee.security.servlet

import com.anjunar.scalaee.security.{AuthenticationStatus, CallerPrincipal}
import com.anjunar.scalaee.security.authentication.mechanism.http.{HttpAuthenticationMechanism, HttpMessageContext}
import com.anjunar.scalaee.security.identitystore.CredentialValidationResult
import com.anjunar.scalaee.servlet.{Filter, FilterChain, ServletRequest, ServletResponse}
import com.anjunar.scalaee.servlet.http.{HttpServletRequest, HttpServletRequestWrapper, HttpServletResponse}

/** The filter of the runtime (docs/ARCHITECTURE.md 6.1), first in the deployment's chain. Per request:
  *
  *  1. a caller the session registered becomes the request's authentication (6.2), unless something in front of the
  *     deployment set one;
  *  1. the request goes on wrapped in a [[SecuredRequest]], whose `logout()` calls the mechanism's `cleanSubject` (6.4);
  *  1. `validateRequest`, then by its status: [[AuthenticationStatus.Success]] makes the notified caller the request's
  *     and, where asked, the session's, and the chain runs; [[AuthenticationStatus.NotDone]] lets the chain run as the
  *     request came; [[AuthenticationStatus.SendFailure]] removes the caller and answers 401 if nothing is committed;
  *     [[AuthenticationStatus.SendContinue]] ends the request with what the mechanism answered;
  *  1. after the chain, `secureResponse`.
  */
final class SecurityFilter private[security] (mechanism: HttpAuthenticationMechanism, entered: HttpServletRequest => Unit)
    extends Filter:

  def doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain): Unit =
    (request, response) match
      case (rq: HttpServletRequest, rs: HttpServletResponse) => authenticate(rq, rs, chain)
      case _                                                => chain.doFilter(request, response)

  private def authenticate(original: HttpServletRequest, response: HttpServletResponse, chain: FilterChain): Unit =
    if original.authentication.isEmpty then Registration.of(original).foreach(original.setAuthentication)
    val request = new SecuredRequest(original, response, mechanism)
    entered(request)
    val context = new MessageContext(request, response, original, MessageContext.Phase.Validate)
    val status =
      try mechanism.validateRequest(request, response, context)
      finally context.close()
    status match
      case AuthenticationStatus.Success =>
        context.login.foreach { authentication =>
          original.setAuthentication(authentication)
          context.registration.foreach(Registration.store(original, _))
        }
        proceed(request, response, original, chain)
      case AuthenticationStatus.NotDone =>
        proceed(request, response, original, chain)
      case AuthenticationStatus.SendFailure =>
        original.logout()
        if !response.isCommitted then response.sendError(HttpServletResponse.SC_UNAUTHORIZED)
      case AuthenticationStatus.SendContinue =>
        ()

  private def proceed(request: SecuredRequest, response: HttpServletResponse, original: HttpServletRequest, chain: FilterChain): Unit =
    chain.doFilter(request, response)
    val context = new MessageContext(request, response, original, MessageContext.Phase.Secure)
    try
      val _ = mechanism.secureResponse(request, response, context)
    finally context.close()

/** The request the filter hands on (6.4): `logout()` is Jakarta Security's, through the mechanism's `cleanSubject`;
  * everything else is the request's own.
  */
final class SecuredRequest private[servlet] (
    original: HttpServletRequest,
    response: HttpServletResponse,
    mechanism: HttpAuthenticationMechanism
) extends HttpServletRequestWrapper(original):
  private var cleaning = false

  /** Calls the mechanism's `cleanSubject`, then removes the caller from the request and the registration from the
    * session, whatever `cleanSubject` did. A `logout()` inside `cleanSubject` does only the latter.
    */
  override def logout(): Unit =
    if !cleaning then
      cleaning = true
      val context = new MessageContext(this, response, original, MessageContext.Phase.Clean)
      try mechanism.cleanSubject(this, response, context)
      finally
        context.close()
        cleaning = false
    Registration.remove(original)
    original.logout()

/** The runtime's side of one call of the mechanism (5.5). `original` is the container's request, below the wrapper,
  * so that the context's own logout does not call the mechanism again.
  */
private[servlet] final class MessageContext(
    val request: HttpServletRequest,
    val response: HttpServletResponse,
    original: HttpServletRequest,
    phase: MessageContext.Phase
) extends HttpMessageContext:
  private var open                                = true
  private var caller: Option[CallerPrincipal]     = None
  private var callerGroups: Set[String]           = Set.empty
  private var register: Option[(String, Set[String])] = None

  def callerPrincipal: Option[CallerPrincipal] = caller
  def groups: Set[String]                      = callerGroups
  def isRegisterSession: Boolean               = register.isDefined

  def setRegisterSession(callerName: String, groups: Set[String]): Unit =
    validating("setRegisterSession")
    require(callerName != null && groups != null, "setRegisterSession needs a caller name and groups")
    register = Some((callerName, groups))

  def notifyContainerAboutLogin(principal: CallerPrincipal, groups: Set[String]): AuthenticationStatus =
    validating("notifyContainerAboutLogin")
    require(principal != null && groups != null, "notifyContainerAboutLogin needs a principal and groups")
    caller = Some(principal)
    callerGroups = groups
    AuthenticationStatus.Success

  def notifyContainerAboutLogin(callerName: String, groups: Set[String]): AuthenticationStatus =
    notifyContainerAboutLogin(new CallerPrincipal(callerName), groups)

  def notifyContainerAboutLogin(result: CredentialValidationResult): AuthenticationStatus =
    result match
      case CredentialValidationResult.Valid(principal, groups) => notifyContainerAboutLogin(principal, groups)
      case _ =>
        validating("notifyContainerAboutLogin")
        AuthenticationStatus.SendFailure

  def responseUnauthorized(): AuthenticationStatus =
    if !response.isCommitted then response.sendError(HttpServletResponse.SC_UNAUTHORIZED)
    AuthenticationStatus.SendFailure

  def doNothing(): AuthenticationStatus = AuthenticationStatus.NotDone

  def cleanClientSubject(): Unit =
    Registration.remove(original)
    original.logout()

  /** The login of this call, as the request's authentication. */
  private[servlet] def login: Option[CallerAuthentication] = caller.map(new CallerAuthentication(_, callerGroups))

  /** What the session is to keep: nothing without a login; the notified principal where it has the registered name. */
  private[servlet] def registration: Option[CallerAuthentication] =
    for
      principal       <- caller
      (name, groups)  <- register
    yield new CallerAuthentication(if principal.name == name then principal else new CallerPrincipal(name), groups)

  private[servlet] def close(): Unit = open = false

  private def validating(what: String): Unit =
    if !open then throw new IllegalStateException(s"$what: this message context belongs to a call that has returned")
    if phase != MessageContext.Phase.Validate then
      throw new IllegalStateException(s"$what is for validateRequest, not for ${phase.method}")

private[servlet] object MessageContext:
  enum Phase(val method: String):
    case Validate extends Phase("validateRequest")
    case Secure   extends Phase("secureResponse")
    case Clean    extends Phase("cleanSubject")

/** The registered session (6.2): the caller a session keeps, as a session attribute. */
private[servlet] object Registration:
  val Key = "com.anjunar.scalaee.security.registration"

  def of(request: HttpServletRequest): Option[CallerAuthentication] =
    request.getSession(false).flatMap(s => attempt(s.getAttribute(Key)).flatten).collect { case a: CallerAuthentication => a }

  /** Keeps `authentication` in the request's session, created if needed. A session the client knew already gets a new
    * id first, so that an id fixed before the login does not carry it (6.2).
    */
  def store(request: HttpServletRequest, authentication: CallerAuthentication): Unit =
    if request.getSession(false).exists(s => attempt(s.isNew).contains(false)) then
      val _ = request.changeSessionId()
    request.getSession().setAttribute(Key, authentication)

  def remove(request: HttpServletRequest): Unit =
    request.getSession(false).foreach(s => attempt(s.removeAttribute(Key)))

  /** A session invalidated in this request answers `IllegalStateException`: it holds nothing any more. */
  private def attempt[T](body: => T): Option[T] =
    try Some(body)
    catch case _: IllegalStateException => None
