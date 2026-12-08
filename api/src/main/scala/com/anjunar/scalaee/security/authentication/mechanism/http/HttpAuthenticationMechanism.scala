package com.anjunar.scalaee.security.authentication.mechanism.http

import com.anjunar.scalaee.security.{AuthenticationStatus, CallerPrincipal}
import com.anjunar.scalaee.security.identitystore.CredentialValidationResult
import com.anjunar.scalaee.servlet.http.{HttpServletRequest, HttpServletResponse}

/** Authenticates the requests of an application (docs/ARCHITECTURE.md 5.4; Jakarta Security's
  * `HttpAuthenticationMechanism`). The runtime calls one mechanism per deployment: [[validateRequest]] for every
  * request before the application's filters and servlets, [[secureResponse]] after them, [[cleanSubject]] when the
  * application logs the caller out (`request.logout()`). With CDI the mechanism is a bean.
  */
trait HttpAuthenticationMechanism:
  /** Decides who the request's caller is and tells the runtime through `context`: `notifyContainerAboutLogin` and
    * [[AuthenticationStatus.Success]] for a caller, `doNothing()` to let the request go on as it came,
    * `responseUnauthorized()` to refuse it. A caller the session registered (`setRegisterSession`) is the request's
    * `userPrincipal` already while this runs.
    */
  def validateRequest(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus

  /** Called after the application's filters and servlets have served the request; the runtime does not use its status
    * (6.3). For an asynchronous request it runs when the filter chain returns, not when the response ends.
    */
  def secureResponse(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): AuthenticationStatus =
    AuthenticationStatus.Success

  /** Called by `request.logout()`, before the runtime removes the caller from the request and the registration from
    * the session (6.4). The default does what the runtime does anyway: `context.cleanClientSubject()`.
    */
  def cleanSubject(request: HttpServletRequest, response: HttpServletResponse, context: HttpMessageContext): Unit =
    context.cleanClientSubject()

/** The runtime's side of one call of a mechanism (5.5; Jakarta Security's `HttpMessageContext`). Logins and
  * registrations are taken only during `validateRequest`; elsewhere they throw `IllegalStateException`.
  */
trait HttpMessageContext:
  def request: HttpServletRequest
  def response: HttpServletResponse

  /** The caller this call notified, if it did. */
  def callerPrincipal: Option[CallerPrincipal]

  /** The groups this call notified with its caller. */
  def groups: Set[String]

  /** Whether this call asked to register its login in the session. */
  def isRegisterSession: Boolean

  /** Asks the runtime to keep this call's login in the HTTP session, so that the session's later requests have it
    * as their `userPrincipal` before the mechanism runs (6.2). The session keeps `callerName` and `groups`; where the
    * notified principal has that name, it keeps the principal itself, an application's subclass included. A login in a
    * session that existed before changes the session's id. Without a login in the same call nothing is registered.
    */
  def setRegisterSession(callerName: String, groups: Set[String]): Unit

  /** The request's caller is `principal`, in `groups`; its groups are its roles, one to one. Returns
    * [[AuthenticationStatus.Success]], the status for the mechanism to return.
    */
  def notifyContainerAboutLogin(principal: CallerPrincipal, groups: Set[String]): AuthenticationStatus

  /** The same with a plain [[CallerPrincipal]] of that name. */
  def notifyContainerAboutLogin(callerName: String, groups: Set[String]): AuthenticationStatus

  /** An identity store's answer passed on: a valid result is a login; any other returns
    * [[AuthenticationStatus.SendFailure]] and notifies nothing.
    */
  def notifyContainerAboutLogin(result: CredentialValidationResult): AuthenticationStatus

  /** Answers 401, where the response is not committed yet, and returns [[AuthenticationStatus.SendFailure]]. */
  def responseUnauthorized(): AuthenticationStatus

  /** Returns [[AuthenticationStatus.NotDone]]. */
  def doNothing(): AuthenticationStatus

  /** Removes the caller from the request and the registration from the session. */
  def cleanClientSubject(): Unit
