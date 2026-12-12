package com.anjunar.scalaee.security.tests

import scala.collection.mutable

import com.anjunar.scalaee.http.AllowedOrigins
import com.anjunar.scalaee.security.servlet.{CrossSiteProtection, Security}
import com.anjunar.scalaee.servlet.container.{DeploymentInfo, Servlets}
import com.anjunar.scalaee.servlet.http.{HttpServlet, HttpServletRequest, HttpServletResponse}
import com.anjunar.scalaee.servlet.testkit.{ServletTestKit, TestServer}

/** The protection against cross-site requests (docs/ARCHITECTURE.md 6.7), on Servlet's test kit, whose requests have
  * `Host: localhost`.
  */
class CrossSiteSuite extends munit.FunSuite:

  /** Answers every method with the caller, and counts the requests that reached it. */
  private final class Target extends HttpServlet:
    var reached = 0
    override protected def service(request: HttpServletRequest, response: HttpServletResponse): Unit =
      reached += 1
      response.writer.write(s"${request.method} ${request.userPrincipal.map(_.name).getOrElse("-")}")

  private def withServer(protection: CrossSiteProtection)(body: (TestServer, Target, HeaderMechanism) => Unit): Unit =
    val target    = new Target
    val mechanism = new HeaderMechanism(new Accounts)
    val info      = Servlets.deployment.addServlet(Servlets.servlet("target", target).addMapping("/*"))
    val server    = ServletTestKit.deploy(Security.install(protection.install(info), mechanism))
    try
      body(server, target, mechanism)
      assertEquals(server.errors, Nil)
    finally server.stop()

  private def post(server: TestServer, path: String, headers: (String, String)*): Int =
    server.post(path, "a=1", "application/x-www-form-urlencoded", headers*).status

  test("another site's page is refused, before the mechanism and the servlet") {
    withServer(CrossSiteProtection()) { (server, target, mechanism) =>
      val login = "X-Login" -> "ada:lovelace"
      assertEquals(post(server, "/transfer", login, "Sec-Fetch-Site" -> "cross-site", "Origin" -> "https://evil.example"), 403)
      assertEquals(post(server, "/transfer", login, "Sec-Fetch-Site" -> "same-site", "Origin" -> "https://other.localhost"), 403)
      assertEquals(post(server, "/transfer", login, "Origin" -> "https://evil.example"), 403, "a browser without Sec-Fetch-Site")
      assertEquals(post(server, "/transfer", login, "Origin" -> "null"), 403, "a sandboxed page")
      assertEquals(target.reached, 0)
      assertEquals(mechanism.log.toSeq, Nil, "no login for another site's page either")
    }
  }

  test("the site's own pages, the user and programs pass, and so does reading") {
    withServer(CrossSiteProtection()) { (server, target, _) =>
      assertEquals(post(server, "/transfer", "Sec-Fetch-Site" -> "same-origin", "Origin" -> "https://localhost"), 200)
      assertEquals(post(server, "/transfer", "Sec-Fetch-Site" -> "none"), 200)
      assertEquals(post(server, "/transfer", "Origin" -> "https://localhost"), 200)
      assertEquals(post(server, "/transfer"), 200)
      assertEquals(server.get("/page", "Sec-Fetch-Site" -> "cross-site").status, 200, "a link of another site")
      assertEquals(target.reached, 5)
    }
  }

  test("origins the application names, and requests it leaves out") {
    val protection = CrossSiteProtection(AllowedOrigins.own.and("https://app.example.org"))
      .except(_.requestURI.startsWith("/mcp"))
      .except(_.getHeader("Authorization").exists(_.startsWith("Bearer ")))
    withServer(protection) { (server, _, _) =>
      def from(origin: String, path: String, more: (String, String)*) =
        post(server, path, (more :+ ("Sec-Fetch-Site" -> "cross-site") :+ ("Origin" -> origin))*)
      assertEquals(from("https://app.example.org", "/transfer"), 200)
      assertEquals(from("http://app.example.org", "/transfer"), 403)
      assertEquals(from("https://evil.example", "/transfer"), 403)
      assertEquals(from("https://evil.example", "/mcp/call"), 200)
      assertEquals(from("https://evil.example", "/transfer", "Authorization" -> "Bearer t"), 200)
    }
  }

  test("its filter comes before the mechanism's, whichever is installed first; installing twice is refused") {
    def order(install: DeploymentInfo => Unit): Seq[String] =
      val info = Servlets.deployment
      install(info)
      info.filterMappings.map(_.filterName).toSeq
    def mechanism = new HeaderMechanism(new Accounts)
    val expected  = Seq(CrossSiteProtection.FilterName, Security.FilterName)
    assertEquals(order { i => CrossSiteProtection().install(i); val _ = Security.install(i, mechanism) }, expected)
    assertEquals(order { i => Security.install(i, mechanism); val _ = CrossSiteProtection().install(i) }, expected)
    val info = CrossSiteProtection().install(Servlets.deployment)
    intercept[IllegalStateException](CrossSiteProtection().install(info))
  }
