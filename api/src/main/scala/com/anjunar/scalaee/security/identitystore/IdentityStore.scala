package com.anjunar.scalaee.security.identitystore

import com.anjunar.scalaee.security.CallerPrincipal
import com.anjunar.scalaee.security.credential.Credential

/** Checks credentials (docs/ARCHITECTURE.md 5.3; Jakarta Security's `IdentityStore`): the application's, a bean its
  * mechanism uses. Scala EE Security calls no store itself: the mechanism decides which store it asks, and when.
  */
trait IdentityStore:
  /** [[CredentialValidationResult.Valid]] with the caller and its groups, [[CredentialValidationResult.Invalid]] for
    * a credential of a kind this store knows that is wrong, [[CredentialValidationResult.NotValidated]] for a kind it
    * does not know.
    */
  def validate(credential: Credential): CredentialValidationResult

/** What an identity store answers (Jakarta Security's `CredentialValidationResult`, whose status is the case). */
enum CredentialValidationResult:
  /** The credential is right: the caller, and the groups it is in. */
  case Valid(principal: CallerPrincipal, groups: Set[String])

  /** The credential is wrong. */
  case Invalid

  /** The store does not check this kind of credential. */
  case NotValidated

object CredentialValidationResult:
  /** A valid result for `principal`, in `groups`. */
  def apply(principal: CallerPrincipal, groups: Set[String]): CredentialValidationResult = Valid(principal, groups)

  /** A valid result for a caller of that name, as a plain [[CallerPrincipal]], in `groups`. */
  def apply(callerName: String, groups: Set[String]): CredentialValidationResult = Valid(new CallerPrincipal(callerName), groups)
