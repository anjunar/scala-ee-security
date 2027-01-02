package com.anjunar.scalaee.security.cdi

import com.anjunar.scalaee.cdi.event.Observes
import com.anjunar.scalaee.cdi.inject.{Instance, Singleton}
import com.anjunar.scalaee.cdi.se.SeContainer
import com.anjunar.scalaee.cdi.spi.{AfterBeanDiscovery, AfterDeploymentValidation, BeanManager, DeploymentException, Diagnostic, Extension, Severity}
import com.anjunar.scalaee.reflection.Reflection
import com.anjunar.scalaee.security.authentication.mechanism.http.HttpAuthenticationMechanism
import com.anjunar.scalaee.security.servlet.{CrossSiteProtection, Security, StartupLog}
import com.anjunar.scalaee.servlet.cdi.{CurrentRequest, DeploymentCustomizer}
import com.anjunar.scalaee.servlet.container.DeploymentInfo

/** The CDI integration (docs/ARCHITECTURE.md 7), in the role of Soteria's CDI extension:
  *
  *  - '''the mechanism''' is the application's bean of type `HttpAuthenticationMechanism`, of any scope; its identity
  *    stores are beans it injects. Two such beans are the deployment problem SE101, which fails `cdiValidate`; none
  *    installs nothing, and the requests have no caller;
  *  - '''the filter''' joins the deployment of Servlet's automatic start through a singleton `DeploymentCustomizer` of
  *    Servlet's CDI module (XR-RS1 point 7), before every other filter whatever order the customizers run in; a server
  *    built by hand installs it with [[SecurityCdi]];
  *  - '''the protection against cross-site requests''' is the application's bean of type `CrossSiteProtection`, if it has
  *    one; its filter comes before the mechanism's. Two such beans are the deployment problem SE102;
  *  - '''logout''': CDI's `HttpServletRequest` is the request the filter hands on, from the filter on, so that the
  *    `logout()` of an injected request calls the mechanism's `cleanSubject` (6.4). A bean that called a method of the
  *    injected request before the filter ran keeps the container's request for that request.
  */
final class SecurityCdiExtension extends Extension:
  def afterDiscovery(@Observes event: AfterBeanDiscovery): Unit =
    event
      .addBean[DeploymentCustomizer]()
      .types(Reflection.typeOf[DeploymentCustomizer])
      .scope[Singleton]
      .produceWith[DeploymentCustomizer](i => new SecurityInstaller(i))

  def afterValidation(@Observes event: AfterDeploymentValidation, manager: BeanManager): Unit =
    val mechanisms  = manager.createInstance().select[HttpAuthenticationMechanism]
    val protections = manager.createInstance().select[CrossSiteProtection]
    if mechanisms.isAmbiguous then event.addDeploymentProblem(new DeploymentException(Seq(SecurityCdi.ambiguous(manager))))
    if protections.isAmbiguous then event.addDeploymentProblem(new DeploymentException(Seq(SecurityCdi.protections(manager))))

/** Installs the mechanism bean and the protection bean into a servlet deployment (7), whichever there is: the automatic
  * start's customizer, and [[SecurityCdi]].
  */
final class SecurityInstaller(beans: Instance[Any]) extends DeploymentCustomizer:
  def customize(deployment: DeploymentInfo): Unit =
    val mechanisms = beans.select[HttpAuthenticationMechanism]
    if mechanisms.isResolvable then
      val current = beans.select[CurrentRequest].get
      val named   = mechanisms.handles.map(_.bean.beanClass.fullName).mkString(", ")
      val _       = Security.install(deployment, mechanisms.get, request => current.request = request, named)
    else StartupLog.info("no HttpAuthenticationMechanism bean: the requests have no caller")
    val protections = beans.select[CrossSiteProtection]
    if protections.isResolvable then
      val _ = protections.get.install(deployment)
    else StartupLog.info("no CrossSiteProtection bean: requests from other sites are not refused here")

/** The integration of a CDI container, for a server built by hand (with a `ServerStartup.Disabled` bean), beside
  * Servlet's CDI integration:
  *
  * {{{
  * val container = SeContainerInitializer().initialize()
  * val info      = SecurityCdi(container).install(ServletCdi(container).install(Servlets.deployment))
  * }}}
  *
  * With Servlet's automatic start nothing is to be done: the customizer installs the filter.
  */
final class SecurityCdi(val container: SeContainer):
  /** Adds the filter that calls the container's mechanism bean, and that of its [[CrossSiteProtection]] bean; a container
    * without one adds nothing.
    */
  def install(info: DeploymentInfo): DeploymentInfo =
    new SecurityInstaller(container).customize(info)
    info

object SecurityCdi:
  def apply(container: SeContainer): SecurityCdi = new SecurityCdi(container)

  /** SE101, with the beans' classes. */
  private[cdi] def ambiguous(manager: BeanManager): Diagnostic =
    val classes = manager.getBeans(Reflection.typeOf[HttpAuthenticationMechanism]).toSeq.map(_.beanClass.fullName).sorted
    Diagnostic(
      "SE101",
      Severity.Error,
      "HttpAuthenticationMechanism",
      s"Scala EE Security calls one HttpAuthenticationMechanism, and the deployment has ${classes.size}: ${classes.mkString(", ")}"
    )

  /** SE102, with the classes that declare the beans. */
  private[cdi] def protections(manager: BeanManager): Diagnostic =
    val classes = manager.getBeans(Reflection.typeOf[CrossSiteProtection]).toSeq.map(_.beanClass.fullName).sorted
    Diagnostic(
      "SE102",
      Severity.Error,
      "CrossSiteProtection",
      s"a deployment has one CrossSiteProtection, and this one has ${classes.size}, declared in ${classes.mkString(", ")}"
    )
