package com.anjunar.scalaee.security.tests.cdi

import com.anjunar.scalaee.cdi.runtime.{Level, Validation}
import com.anjunar.scalaee.cdi.se.{SeContainer, SeContainerInitializer}
import com.anjunar.scalaee.cdi.spi.DeploymentException
import com.anjunar.scalaee.http.testing.{InMemoryEngine, TestRequest}
import com.anjunar.scalaee.reflection.Reflection
import com.anjunar.scalaee.rs.cdi.RestCdi
import com.anjunar.scalaee.security.cdi.{SecurityCdi, SecurityCdiExtension}
import com.anjunar.scalaee.security.servlet.Security
import com.anjunar.scalaee.servlet.cdi.{ServerStartup, ServletCdi}
import com.anjunar.scalaee.servlet.container.Servlets
import com.anjunar.scalaee.servlet.testkit.{ServletTestKit, TestServer}

/** The CDI integration (docs/ARCHITECTURE.md 7): the mechanism bean with its injected store, on a server built by hand
  * and through the automatic start's customizer; logout through CDI's injected request; SE101.
  */
class CdiSuite extends munit.FunSuite:

  private val Ada     = "X-Login" -> "ada:lovelace"
  private val AdaSeen = s"user=ada(member #1) scheme=${Security.AuthType} admin=true"
  private val Nobody  = "user=- scheme=- admin=false"

  /** A container with the automatic start off and a server built by hand, as `SecurityCdi`'s documentation shows. */
  private def withServer(body: TestServer => Unit): Unit =
    Log.take()
    val container = SeContainerInitializer().initialize()
    try
      val info   = SecurityCdi(container).install(RestCdi(container).install(ServletCdi(container).install(Servlets.deployment)))
      val server = ServletTestKit.deploy(info)
      try
        body(server)
        assertEquals(server.errors, Nil)
      finally server.stop()
    finally if container.isRunning then container.close()

  test("the mechanism bean authenticates, with the store it was injected, and JAX-RS sees the caller") {
    withServer { server =>
      val client = server.client()
      assertEquals(client.get("/api/account").text, Nobody)
      assertEquals(client.get("/api/account", Ada).text, AdaSeen)
      assertEquals(client.get("/api/account").text, AdaSeen, "the login was registered in the session")
      assertEquals(server.get("/api/account", "X-Login" -> "ada:wrong").status, 401)
    }
  }

  test("logout through CDI's injected HttpServletRequest calls the mechanism's cleanSubject") {
    withServer { server =>
      val client = server.client()
      client.get("/api/account", Ada)
      val r = client.post("/api/account/logout", "", "text/plain")
      assertEquals(r.text, "after logout user=-")
      assertEquals(Log.take(), Seq("cleanSubject caller=ada"))
      assertEquals(client.get("/api/account").text, Nobody)
    }
  }

  test("the protection bean refuses another site's page before the mechanism, but not where it makes an exception") {
    withServer { server =>
      val client = server.client()
      client.get("/api/account", Ada)
      val evil = Seq("Origin" -> "https://evil.example", "Sec-Fetch-Site" -> "cross-site")
      assertEquals(client.post("/api/account/logout", "", "text/plain", evil*).status, 403)
      assertEquals(Log.take(), Nil)
      assertEquals(client.get("/api/account").text, AdaSeen)
      assertEquals(client.post("/api/account/hook", "", "text/plain", evil*).status, 404)
    }
  }

  test("SE102: two protection beans are a deployment problem") {
    val classes = Seq(Reflection.registry.resolve[Protections], Reflection.registry.resolve[OtherProtections])
    val found   = Validation.runSelected(Level.Deployment, classes, Seq(new SecurityCdiExtension)).diagnostics
    val message = found.find(_.code == "C299").getOrElse(fail(found.map(_.render).mkString("\n"))).message
    assert(message.contains("SE102 error CrossSiteProtection"), message)
    assert(message.contains("has 2, declared in com.anjunar.scalaee.security.tests.cdi.OtherProtections, com.anjunar.scalaee.security.tests.cdi.Protections"), message)
    val alone = Validation.runSelected(Level.Deployment, classes.take(1), Seq(new SecurityCdiExtension)).diagnostics
    assert(!alone.exists(_.message.contains("SE102")), alone.map(_.render).mkString("\n"))
  }

  test("the automatic start installs the filter through the customizer bean, before JAX-RS") {
    Log.take()
    val engine = new InMemoryEngine()
    StartupSwitch.engine = engine
    StartupSwitch.settings = ServerStartup(port = 0, packages = Seq("com.anjunar.scalaee.security.tests.cdi.none"))
    val container =
      try SeContainerInitializer().initialize()
      finally
        StartupSwitch.settings = ServerStartup.Disabled
        StartupSwitch.engine = null
    try
      val login = engine.send(TestRequest.get("/api/account", Ada))
      assertEquals(login.text, AdaSeen)
      assertEquals(engine.send(TestRequest.post("/api/account/logout", "", "Content-Type" -> "text/plain", "Sec-Fetch-Site" -> "cross-site")).status, 403)
      val cookie = login.header("Set-Cookie").map(_.takeWhile(_ != ';')).getOrElse(fail("no session cookie"))
      assertEquals(engine.send(TestRequest.get("/api/account", "Cookie" -> cookie)).text, AdaSeen)
      assertEquals(engine.send(TestRequest.post("/api/account/logout", "", "Cookie" -> cookie, "Content-Type" -> "text/plain")).text, "after logout user=-")
      assertEquals(Log.take(), Seq("cleanSubject caller=ada"))
      assertEquals(engine.send(TestRequest.get("/api/account", "Cookie" -> cookie)).text, Nobody)
    finally container.close()
  }

  test("SE101: two mechanism beans are a deployment problem") {
    val failure = intercept[DeploymentException] {
      SeContainerInitializer()
        .disableDiscovery()
        .addBeanClasses(
          Reflection.registry.resolve[Accounts],
          Reflection.registry.resolve[HeaderMechanism],
          Reflection.registry.resolve[OtherMechanism]
        )
        .addExtensions(new SecurityCdiExtension)
        .initialize()
    }
    // CDI reports a problem an extension adds as its C299, with the extension's diagnostic in the message, as it reports
    // Servlet's W101 and W104.
    assertEquals(failure.problems.map(_.code), Seq("C299"))
    val message = failure.problems.head.message
    assert(message.contains("SE101 error HttpAuthenticationMechanism"), message)
    assert(message.contains("has 2: com.anjunar.scalaee.security.tests.cdi.HeaderMechanism, com.anjunar.scalaee.security.tests.cdi.OtherMechanism"), message)
  }

  test("SE101 in a validation bootstrap, the one cdiValidate runs") {
    val classes = Seq(Reflection.registry.resolve[Accounts], Reflection.registry.resolve[HeaderMechanism], Reflection.registry.resolve[OtherMechanism])
    val found   = Validation.runSelected(Level.Deployment, classes, Seq(new SecurityCdiExtension)).diagnostics
    assert(found.exists(d => d.code == "C299" && d.message.contains("SE101")), found.map(_.render).mkString("\n"))
    val alone = Validation.runSelected(Level.Deployment, classes.take(2), Seq(new SecurityCdiExtension)).diagnostics
    assert(!alone.exists(_.message.contains("SE101")), alone.map(_.render).mkString("\n"))
  }

  test("without a mechanism bean nothing is installed") {
    val container: SeContainer = SeContainerInitializer().disableDiscovery().addExtensions(new SecurityCdiExtension).initialize()
    try
      val info = SecurityCdi(container).install(Servlets.deployment)
      assert(!info.filters.exists(_.name == Security.FilterName))
    finally container.close()
  }
