package com.anjunar.scalaee.security

/** What an authentication mechanism tells the runtime about a request (docs/ARCHITECTURE.md 5.4; Jakarta Security's
  * `AuthenticationStatus`).
  */
enum AuthenticationStatus:
  /** The mechanism did nothing: the request goes on, as the caller of its registered session if it has one, else
    * without a caller.
    */
  case NotDone

  /** The mechanism answered the request itself, a redirect or a challenge: the request goes no further. */
  case SendContinue

  /** The request goes on, as the caller the mechanism notified with `notifyContainerAboutLogin`. */
  case Success

  /** Authentication failed: the request goes no further and has no caller; where the mechanism did not commit an answer,
    * the runtime answers 401.
    */
  case SendFailure

/** The caller of a request (5.1; Jakarta Security's `CallerPrincipal`). It is Scala EE Servlet's `UserPrincipal` and
  * Scala EE JAX-RS's at once, so that an application's subclass reaches both unchanged: `request.userPrincipal` and
  * `SecurityContext.userPrincipal` give the object the mechanism notified (ADR-SE02). Open, for the application's own
  * fields.
  */
class CallerPrincipal(val name: String)
    extends com.anjunar.scalaee.servlet.UserPrincipal,
      com.anjunar.scalaee.rs.core.UserPrincipal,
      Serializable:
  require(name != null, "a caller principal needs a name")

  override def toString: String = s"CallerPrincipal($name)"
