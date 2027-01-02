package com.anjunar.scalaee.security.servlet

import com.anjunar.scalaee.http.AllowedOrigins
import com.anjunar.scalaee.servlet.{DispatcherType, Filter, FilterChain, ServletRequest, ServletResponse}
import com.anjunar.scalaee.servlet.container.{DeploymentInfo, FilterMappingInfo, Servlets}
import com.anjunar.scalaee.servlet.http.{HttpServletRequest, HttpServletResponse}

/** A protection against cross-site request forgery (docs/ARCHITECTURE.md 6.7): a page of another site can make the
  * user's browser send a form or a `fetch` to this server, with the user's session cookie where its `SameSite` lets it.
  * Such a request says whose page it was, in `Sec-Fetch-Site` and `Origin`, and is answered 403 before the mechanism,
  * the application's filters and its servlets see it. There is no token to write into forms.
  *
  * {{{
  * CrossSiteProtection().install(info)                                                       // the own origin only
  * CrossSiteProtection(AllowedOrigins.own.and("https://app.example.org")).install(info)      // and the application's
  * CrossSiteProtection().except(_.servletPath.startsWith("/mcp")).install(info)              // not for these requests
  * }}}
  *
  * `GET`, `HEAD` and `OPTIONS` pass, so a resource that changes something on `GET` is not protected. A request without
  * these fields passes too: it comes from no browser, or from one that does not send them, and then the session
  * cookie's `SameSite=Lax` is what protects. The application asks for the protection, since an endpoint that other
  * sites call on purpose, with CORS or a bearer token, would stop working: name their origins or [[except]] them.
  *
  * With CDI a bean of this type is enough: the CDI module installs it (7).
  */
final class CrossSiteProtection private (val origins: AllowedOrigins, exempt: HttpServletRequest => Boolean):

  /** Also not for the requests `requests` names: those that take no account of the browser's user, no cookie, session,
    * Basic authentication or client certificate. It is asked before the mechanism, so the request has no caller yet.
    */
  def except(requests: HttpServletRequest => Boolean): CrossSiteProtection =
    new CrossSiteProtection(origins, r => exempt(r) || requests(r))

  /** Adds the filter, for requests (not for forwards, includes, error and asynchronous dispatches), in front of every
    * filter the deployment has, the mechanism's included, whichever is installed first. Installing twice is an
    * `IllegalStateException`.
    */
  def install(info: DeploymentInfo): DeploymentInfo =
    if info.filters.exists(_.name == CrossSiteProtection.FilterName) then
      throw new IllegalStateException(s"the deployment has a filter named ${CrossSiteProtection.FilterName} already: install it once")
    info.addFilter(Servlets.filter(CrossSiteProtection.FilterName, new CrossSiteFilter(this)).setAsyncSupported(true))
    info.filterMappings.prepend(
      FilterMappingInfo(CrossSiteProtection.FilterName, FilterMappingInfo.Target.UrlPattern("/*"), Set(DispatcherType.Request))
    )
    StartupLog.info(s"the protection against cross-site requests is on for the deployment '${info.deploymentName}'")
    info

  private[servlet] def allows(request: HttpServletRequest): Boolean =
    origins.allowsRequest(request.method, request.getHeader(_)) || exempt(request)

object CrossSiteProtection:
  /** The name of its filter in the deployment. */
  val FilterName = "scala-ee-security-cross-site"

  /** For the request's own origin and, where `origins` names them, the application's others. */
  def apply(origins: AllowedOrigins = AllowedOrigins.own): CrossSiteProtection = new CrossSiteProtection(origins, _ => false)

private[servlet] final class CrossSiteFilter(protection: CrossSiteProtection) extends Filter:
  def doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain): Unit =
    (request, response) match
      case (rq: HttpServletRequest, rs: HttpServletResponse) if !protection.allows(rq) =>
        rs.sendError(HttpServletResponse.SC_FORBIDDEN)
      case _ => chain.doFilter(request, response)
