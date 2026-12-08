package com.anjunar.scalaee.security.tests

import scala.collection.mutable

import com.anjunar.scalaee.security.servlet.Security
import com.anjunar.scalaee.servlet.container.Servlets
import com.anjunar.scalaee.servlet.testkit.{ServletTestKit, TestServer}

/** The runtime on Servlet's test kit (docs/ARCHITECTURE.md 6): the filter and the four statuses, the registered session,
  * the new session id at a login, logout through `cleanSubject`, and the message context's phases.
  */
class RuntimeSuite extends munit.FunSuite:

  private val Ada = "X-Login" -> "ada:lovelace"

  /** A server with a fresh mechanism, store and probe log. */
  private def withServer(body: (TestServer, HeaderMechanism, mutable.ArrayBuffer[String]) => Unit): Unit =
    val mechanism = new HeaderMechanism(new Accounts)
    val probe     = mutable.ArrayBuffer.empty[String]
    val server    = ServletTestKit.deploy(App.deployment(mechanism, probe))
    try
      body(server, mechanism, probe)
      assertEquals(server.errors, Nil)
    finally server.stop()

  test("without a login the request goes on without a caller, and secureResponse runs after the servlet") {
    withServer { (server, mechanism, probe) =>
      val r = server.get("/whoami")
      assertEquals(r.status, 200)
      assertEquals(r.text, "user=- authType=- admin=false member=false")
      assertEquals(mechanism.log.toSeq, Seq("validate /whoami caller=- wrapped=true", "secure /whoami status=200 caller=-"))
      assertEquals(probe.toSeq, Seq("probe /whoami caller=-"))
    }
  }

  test("a login is the request's caller, with the application's principal, its groups as roles, and the runtime's type") {
    withServer { (server, mechanism, probe) =>
      val r = server.get("/whoami", Ada)
      assertEquals(r.status, 200)
      assertEquals(r.text, s"user=ada(member #1) authType=${Security.AuthType} admin=true member=true")
      assertEquals(probe.toSeq, Seq("probe /whoami caller=ada(member #1)"), "the application's filters run after the runtime's")
      assertEquals(mechanism.log(1), "login ada: Success, register=false, context caller=ada")
      assertEquals(r.header("Set-Cookie"), None, "a login without registration makes no session")
    }
  }

  test("a caller notified by name is a plain caller principal") {
    withServer { (server, _, _) =>
      assertEquals(server.get("/whoami", "X-Login" -> "bob:builder").text, s"user=bob(caller) authType=${Security.AuthType} admin=false member=true")
    }
  }

  test("a wrong password: SendFailure, 401 from the runtime, the servlet not reached") {
    withServer { (server, mechanism, probe) =>
      val r = server.get("/whoami", "X-Login" -> "ada:wrong")
      assertEquals(r.status, 401)
      assert(!r.text.contains("user="))
      assertEquals(mechanism.log.toSeq, Seq("validate /whoami caller=- wrapped=true", "login ada: SendFailure, register=false, context caller=-"))
      assertEquals(probe.toSeq, Nil)
    }
  }

  test("a credential the store does not validate fails as a wrong one does") {
    withServer { (server, _, probe) =>
      assertEquals(server.get("/whoami", "X-Token" -> "t").status, 401)
      assertEquals(probe.toSeq, Nil)
    }
  }

  test("SendFailure without an answer: the runtime answers 401; responseUnauthorized answers it itself") {
    withServer { (server, mechanism, probe) =>
      assertEquals(server.get("/whoami", "X-Fail" -> "1").status, 401)
      assertEquals(server.get("/whoami", "X-Unauthorized" -> "1").status, 401)
      assertEquals(probe.toSeq, Nil)
      assert(!mechanism.log.exists(_.startsWith("secure")), "secureResponse runs only after the chain")
    }
  }

  test("SendContinue: the mechanism's own answer, the servlet not reached") {
    withServer { (server, mechanism, probe) =>
      val r = server.get("/whoami", "X-Continue" -> "1")
      assertEquals(r.status, 302)
      assert(r.header("Location").exists(_.endsWith("/login-page")), r.headers.toString)
      assertEquals(probe.toSeq, Nil)
    }
  }

  test("a registered login is the caller of the session's later requests, the same principal object") {
    withServer { (server, mechanism, _) =>
      val client = server.client()
      val first  = client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(first.status, 200)
      assert(first.header("Set-Cookie").isDefined, "the registration makes a session")
      val second = client.get("/whoami")
      assertEquals(second.text, s"user=ada(member #1) authType=${Security.AuthType} admin=true member=true")
      assertEquals(mechanism.log.takeRight(2).head, "validate /whoami caller=ada(member #1) wrapped=true", "the mechanism sees the registered caller")
      val third = server.get("/whoami")
      assertEquals(third.text, "user=- authType=- admin=false member=false", "another client has no caller")
    }
  }

  test("a login in a session the client had already changes the session's id; the old id carries no caller") {
    withServer { (server, _, _) =>
      val client = server.client()
      val before = client.get("/session").text
      val (cookieName, cookieBefore) = client.cookies.head
      assertEquals(cookieBefore, before)
      client.get("/whoami", Ada, "X-Register" -> "1")
      val after = client.cookies(cookieName)
      assertNotEquals(after, before)
      assertEquals(client.get("/whoami").text, s"user=ada(member #1) authType=${Security.AuthType} admin=true member=true")
      val replayed = server.get("/whoami", "Cookie" -> s"$cookieName=$before")
      assertEquals(replayed.text, "user=- authType=- admin=false member=false")
    }
  }

  test("a login in a new session keeps the session's id") {
    withServer { (server, _, _) =>
      val client  = server.client()
      val created = client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(created.headerValues("Set-Cookie").size, 1)
      val id = client.cookies.head._2
      assertEquals(client.get("/session").text, id)
    }
  }

  test("the session keeps the registered name and groups; a principal of another name is not kept") {
    withServer { (server, _, _) =>
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1", "X-Register-As" -> "lovelace")
      assertEquals(client.get("/whoami").text, s"user=lovelace(caller) authType=${Security.AuthType} admin=true member=true")
    }
  }

  test("a registration without a login registers nothing") {
    withServer { (server, _, _) =>
      val client = server.client()
      val r      = client.get("/whoami", "X-Register-Only" -> "1")
      assertEquals(r.text, "user=- authType=- admin=false member=false")
      assertEquals(r.header("Set-Cookie"), None)
    }
  }

  test("a login replaces the registered caller for its request and in the session") {
    withServer { (server, _, _) =>
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(client.get("/whoami", "X-Login" -> "bob:builder", "X-Register" -> "1").text, s"user=bob(caller) authType=${Security.AuthType} admin=false member=true")
      assertEquals(client.get("/whoami").text, s"user=bob(caller) authType=${Security.AuthType} admin=false member=true")
    }
  }

  test("a failed login in a registered session removes the caller from the request, not from the session") {
    withServer { (server, _, _) =>
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(client.get("/whoami", "X-Login" -> "ada:wrong").status, 401)
      assertEquals(client.get("/whoami").text, s"user=ada(member #1) authType=${Security.AuthType} admin=true member=true")
    }
  }

  test("logout calls cleanSubject, removes the caller from the request and the registration from the session") {
    withServer { (server, mechanism, _) =>
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1")
      val r = client.get("/logout")
      assertEquals(r.text, "after logout user=- authType=- admin=false member=false")
      assert(mechanism.log.contains("clean /logout caller=ada(member #1)"), mechanism.log.toString)
      assertEquals(client.get("/whoami").text, "user=- authType=- admin=false member=false")
    }
  }

  test("logout removes the caller even where cleanSubject leaves the default out") {
    withServer { (server, mechanism, _) =>
      mechanism.quietClean = true
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(client.get("/logout").text, "after logout user=- authType=- admin=false member=false")
      assertEquals(client.get("/whoami").text, "user=- authType=- admin=false member=false")
    }
  }

  test("logout where cleanSubject invalidates the session, as the Anjunar stack's mechanism does") {
    withServer { (server, mechanism, _) =>
      mechanism.invalidatingClean = true
      val client = server.client()
      client.get("/whoami", Ada, "X-Register" -> "1")
      assertEquals(client.get("/logout").text, "after logout user=- authType=- admin=false member=false")
      assertEquals(client.get("/whoami").text, "user=- authType=- admin=false member=false")
    }
  }

  test("logins and registrations are for validateRequest only") {
    withServer { (server, mechanism, _) =>
      server.get("/whoami", "X-Late" -> "1")
      assertEquals(mechanism.log.last, "IllegalStateException: notifyContainerAboutLogin is for validateRequest, not for secureResponse")
      server.get("/whoami", "X-Stale" -> "1")
      assertEquals(mechanism.log.last, "IllegalStateException: setRegisterSession: this message context belongs to a call that has returned")
    }
  }

  test("installing twice is refused") {
    val info = Security.install(Servlets.deployment, new HeaderMechanism(new Accounts))
    intercept[IllegalStateException](Security.install(info, new HeaderMechanism(new Accounts)))
  }

  test("the runtime's filter comes first, before filters mapped earlier and later") {
    val info = App.deployment(new HeaderMechanism(new Accounts), mutable.ArrayBuffer.empty)
    info.addFilter(Servlets.filter("late", new Probe(mutable.ArrayBuffer.empty))).addFilterUrlMapping("late", "/*")
    assertEquals(info.filterMappings.map(_.filterName).toSeq, Seq(Security.FilterName, "probe", "late"))
  }
