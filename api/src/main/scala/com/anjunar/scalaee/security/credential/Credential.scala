package com.anjunar.scalaee.security.credential

/** What a caller presents to prove who it is (docs/ARCHITECTURE.md 5.2; Jakarta Security's `Credential`). An
  * application defines its own kinds beside [[UsernamePasswordCredential]]; an identity store matches on the kinds it
  * knows.
  */
trait Credential:
  /** Whether [[clear]] has wiped the secret. */
  def isCleared: Boolean = false

  /** Wipes the secret from memory, where the credential holds one. */
  def clear(): Unit = ()

  /** Whether the credential is well formed. It says nothing about whether it is right: that is the store's to say. */
  def isValid: Boolean = true

/** A password as characters, which [[clear]] overwrites (Jakarta Security's `Password`). The array is the one given,
  * not a copy, so that the caller's copy is wiped too.
  */
final class Password(chars: Array[Char]):
  require(chars != null, "a password needs characters")

  private var cleared = false

  def this(value: String) = this(value.toCharArray)

  /** The characters themselves, not a copy. */
  def value: Array[Char] = chars

  def isCleared: Boolean = cleared

  /** Overwrites every character. */
  def clear(): Unit =
    java.util.Arrays.fill(chars, '\u0000')
    cleared = true

  /** Whether `input` is this password, in a time that depends on the lengths only. */
  def compareTo(input: String): Boolean =
    var difference = chars.length ^ input.length
    var i          = 0
    while i < chars.length do
      difference |= chars(i) ^ (if i < input.length then input.charAt(i) else 0)
      i += 1
    difference == 0

  override def toString: String = "Password(****)"

/** A caller's name and password (Jakarta Security's `UsernamePasswordCredential`). */
final class UsernamePasswordCredential(val caller: String, val password: Password) extends Credential:
  require(caller != null, "a credential needs a caller")
  require(password != null, "a credential needs a password")

  def this(caller: String, password: String) = this(caller, new Password(password))

  /** The password as a string: a copy, which `clear()` does not reach. */
  def passwordAsString: String = new String(password.value)

  override def isCleared: Boolean = password.isCleared
  override def clear(): Unit      = password.clear()

  /** Whether this credential is `caller` with `password`. */
  def compareTo(caller: String, password: String): Boolean = this.caller == caller && this.password.compareTo(password)

  override def toString: String = s"UsernamePasswordCredential($caller, ****)"
