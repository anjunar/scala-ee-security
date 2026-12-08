package com.anjunar.scalaee.security.tests

import com.anjunar.scalaee.security.{AuthenticationStatus, CallerPrincipal}
import com.anjunar.scalaee.security.credential.{Password, UsernamePasswordCredential}
import com.anjunar.scalaee.security.identitystore.CredentialValidationResult

/** The API's values (docs/ARCHITECTURE.md 5). */
class ApiSuite extends munit.FunSuite:

  test("a password compares by its characters and its length") {
    val p = new Password("lovelace")
    assert(p.compareTo("lovelace"))
    assert(!p.compareTo("lovelacE"))
    assert(!p.compareTo("lovelace!"))
    assert(!p.compareTo("love"))
    assert(!p.compareTo(""))
    assertEquals(p.toString, "Password(****)")
  }

  test("clearing a password overwrites the caller's array") {
    val chars = "secret".toCharArray
    val c     = new UsernamePasswordCredential("ada", new Password(chars))
    assert(!c.isCleared)
    assertEquals(c.passwordAsString, "secret")
    c.clear()
    assert(c.isCleared)
    assert(chars.forall(_ == '\u0000'))
    assert(!c.compareTo("ada", "secret"))
  }

  test("a credential compares caller and password, and does not print the password") {
    val c = new UsernamePasswordCredential("ada", "lovelace")
    assert(c.compareTo("ada", "lovelace"))
    assert(!c.compareTo("bob", "lovelace"))
    assert(!c.compareTo("ada", "builder"))
    assert(c.isValid)
    assertEquals(c.toString, "UsernamePasswordCredential(ada, ****)")
  }

  test("a valid result carries the principal and its groups") {
    val member = new Member("ada", 1)
    CredentialValidationResult(member, Set("admin")) match
      case CredentialValidationResult.Valid(p, groups) =>
        assert(p eq member)
        assertEquals(groups, Set("admin"))
      case other => fail(s"not valid: $other")
    CredentialValidationResult("bob", Set("member")) match
      case CredentialValidationResult.Valid(p, groups) =>
        assertEquals(p.name, "bob")
        assertEquals(p.getClass, classOf[CallerPrincipal])
        assertEquals(groups, Set("member"))
      case other => fail(s"not valid: $other")
  }

  test("the store answers Invalid for a wrong password and NotValidated for a kind it does not know") {
    val store = new Accounts
    assertEquals(store.validate(new UsernamePasswordCredential("ada", "wrong")), CredentialValidationResult.Invalid)
    assertEquals(store.validate(new Token("t")), CredentialValidationResult.NotValidated)
  }

  test("a caller principal is the principal of Servlet and of JAX-RS at once (ADR-SE02)") {
    val p: Any = new CallerPrincipal("ada")
    assert(p.isInstanceOf[com.anjunar.scalaee.servlet.UserPrincipal])
    assert(p.isInstanceOf[com.anjunar.scalaee.rs.core.UserPrincipal])
    intercept[IllegalArgumentException](new CallerPrincipal(null))
  }

  test("the four statuses") {
    assertEquals(AuthenticationStatus.values.toSeq.map(_.toString), Seq("NotDone", "SendContinue", "Success", "SendFailure"))
  }
