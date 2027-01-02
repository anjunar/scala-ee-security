package com.anjunar.scalaee.security.servlet

import com.anjunar.scalaee.security.CallerPrincipal
import com.anjunar.scalaee.security.authentication.mechanism.http.HttpAuthenticationMechanism
import com.anjunar.scalaee.servlet.{Authentication, DispatcherType}
import com.anjunar.scalaee.servlet.container.{DeploymentInfo, FilterMappingInfo, Servlets}
import com.anjunar.scalaee.servlet.http.HttpServletRequest

/** The runtime on Scala EE Servlet (docs/ARCHITECTURE.md 6). Without CDI an application installs its mechanism into its
  * deployment by hand:
  *
  * {{{
  * val info = Security.install(Servlets.deployment.addServlet(…), new MyMechanism(new MyStore))
  * }}}
  *
  * With CDI, `scala-ee-security-cdi` installs the mechanism bean (7).
  */
object Security:
  /** The name of the runtime's filter in the deployment. */
  val FilterName = "scala-ee-security"

  /** The authentication type of the requests the runtime authenticates (`request.authType`, JAX-RS's
    * `authenticationScheme`).
    */
  val AuthType = "SCALA_EE_SECURITY"

  /** Adds the filter that calls `mechanism` for every request (6.1): mapped to every path for requests (not for forwards,
    * includes, error and asynchronous dispatches, which keep the request's caller), before every filter the deployment
    * has or gets but [[CrossSiteProtection]]'s, asynchronous requests allowed. Installing twice is an
    * `IllegalStateException`.
    */
  def install(info: DeploymentInfo, mechanism: HttpAuthenticationMechanism): DeploymentInfo =
    install(info, mechanism, _ => (), mechanism.getClass.getName)

  /** As `install`; `entered` sees the request the filter hands on, before the mechanism runs (the CDI module makes it
    * CDI's `HttpServletRequest`). `named` is the mechanism's class for the start-up log (6.8), which a client proxy's is
    * not.
    */
  private[security] def install(
      info: DeploymentInfo,
      mechanism: HttpAuthenticationMechanism,
      entered: HttpServletRequest => Unit,
      named: String
  ): DeploymentInfo =
    if info.filters.exists(_.name == FilterName) then
      throw new IllegalStateException(s"the deployment has a filter named $FilterName already: install Scala EE Security once")
    info.addFilter(Servlets.filter(FilterName, new SecurityFilter(mechanism, entered)).setAsyncSupported(true))
    info.filterMappings.insert(
      if info.filterMappings.headOption.exists(_.filterName == CrossSiteProtection.FilterName) then 1 else 0,
      FilterMappingInfo(FilterName, FilterMappingInfo.Target.UrlPattern("/*"), Set(DispatcherType.Request))
    )
    StartupLog.info(s"the authentication mechanism $named answers for every request of the deployment '${info.deploymentName}'")
    info

/** The authentication the runtime gives a request (6.1, Servlet's `Authentication`): the caller, its groups as its
  * roles one to one, and [[Security.AuthType]]. A registered session keeps it as it is (6.2).
  */
final class CallerAuthentication(val principal: CallerPrincipal, val groups: Set[String]) extends Authentication, Serializable:
  def authType: String                    = Security.AuthType
  def isUserInRole(role: String): Boolean = groups.contains(role)
  override def toString: String           = s"CallerAuthentication(${principal.name}, ${groups.toSeq.sorted.mkString(",")})"

object CallerAuthentication:
  /** The caller and groups the runtime gave `request`, if it gave one. */
  def of(request: HttpServletRequest): Option[CallerAuthentication] =
    request.authentication.collect { case a: CallerAuthentication => a }
