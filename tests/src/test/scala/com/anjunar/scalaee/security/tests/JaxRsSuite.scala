package com.anjunar.scalaee.security.tests

import scala.collection.mutable

import com.anjunar.scalaee.security.servlet.Security
import com.anjunar.scalaee.servlet.testkit.ServletTestKit

/** JAX-RS's SecurityContext through its servlet (docs/ARCHITECTURE.md 6.5, A-SE3): the caller the runtime set, the
  * application's principal object unchanged, the groups as roles, the runtime's authentication type as the scheme.
  */
class JaxRsSuite extends munit.FunSuite:

  private def withServer(body: com.anjunar.scalaee.servlet.testkit.TestServer => Unit): Unit =
    val server = ServletTestKit.deploy(App.deployment(new HeaderMechanism(new Accounts), mutable.ArrayBuffer.empty))
    try
      body(server)
      assertEquals(server.errors, Nil)
    finally server.stop()

  test("without a caller") {
    withServer { server =>
      val r = server.get("/api/me")
      assertEquals(r.status, 200)
      assertEquals(r.text, "user=- scheme=- admin=false member=false")
    }
  }

  test("the application's principal reaches the resource unchanged, with its roles and the runtime's scheme") {
    withServer { server =>
      assertEquals(server.get("/api/me", "X-Login" -> "ada:lovelace").text, s"user=ada(member #1) scheme=${Security.AuthType} admin=true member=true")
      assertEquals(server.get("/api/me", "X-Login" -> "bob:builder").text, s"user=bob(caller) scheme=${Security.AuthType} admin=false member=true")
    }
  }

  test("the registered caller of a session, on the session's later requests") {
    withServer { server =>
      val client = server.client()
      client.get("/api/me", "X-Login" -> "ada:lovelace", "X-Register" -> "1")
      assertEquals(client.get("/api/me").text, s"user=ada(member #1) scheme=${Security.AuthType} admin=true member=true")
      client.get("/logout")
      assertEquals(client.get("/api/me").text, "user=- scheme=- admin=false member=false")
    }
  }

  test("a failed login never reaches the resource") {
    withServer { server =>
      assertEquals(server.get("/api/me", "X-Login" -> "ada:wrong").status, 401)
    }
  }
