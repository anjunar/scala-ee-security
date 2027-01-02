package com.anjunar.scalaee.security.servlet

/** What the security runtime says at the application's start and end (docs/ARCHITECTURE.md 6.8): on Scala.js, which
  * has no `System.Logger`, lines on the standard error stream, and only where the system property
  * `com.anjunar.scalaee.log` is `info` or `debug` (`System.setProperty` before the application starts).
  */
private[security] object StartupLog:
  private def level: String | Null = System.getProperty("com.anjunar.scalaee.log")

  def tellsDebug: Boolean = level == "debug"
  def tellsInfo: Boolean  = level == "info" || tellsDebug

  def say(message: String): Unit = System.err.println(s"[scala-ee-security] $message")

  inline def debug(inline message: String): Unit = if tellsDebug then say(message)
  inline def info(inline message: String): Unit  = if tellsInfo then say(message)

  /** How long something took that began at `System.nanoTime` `begun`. */
  def since(begun: Long): String = s"${(System.nanoTime() - begun) / 1000000L} ms"
