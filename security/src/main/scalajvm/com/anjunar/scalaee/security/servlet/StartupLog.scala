package com.anjunar.scalaee.security.servlet

import java.lang.System.Logger.Level
import java.lang.System.Logger.Level.{DEBUG, INFO}

/** What the security runtime says at the application's start and end (docs/ARCHITECTURE.md 6.8): on the JVM to
  * the `System.Logger` `com.anjunar.scalaee.security`, so that the application's logging decides what is seen and where. Looked up at
  * each use, so that a native image keeps no logger of the image builder; the methods are inline, so that a log record
  * names the code that says something and not this object.
  */
private[security] object StartupLog:
  def logger: System.Logger = System.getLogger("com.anjunar.scalaee.security")

  def tellsDebug: Boolean = logger.isLoggable(DEBUG)
  def tellsInfo: Boolean  = logger.isLoggable(INFO)

  inline def debug(inline message: String): Unit = if tellsDebug then write(DEBUG, message)
  inline def info(inline message: String): Unit  = if tellsInfo then write(INFO, message)

  /** A line that the application's logging cannot write goes to the standard error stream and never ends the start: in a
    * native image the JDK's own formatter fails with an `Error` where the image has no date names for the computer's
    * language.
    */
  inline def write(level: Level, inline message: String): Unit =
    val line = message
    try logger.log(level, line)
    catch case e: Error => aside(e, line)

  def aside(e: Error, line: String): Unit =
    val inImage = System.getProperty("org.graalvm.nativeimage.imagecode") == "runtime"
    if e.isInstanceOf[LinkageError] || (inImage && !e.isInstanceOf[VirtualMachineError]) then System.err.println("[scala-ee-security] " + line)
    else throw e

  /** How long something took that began at `System.nanoTime` `begun`. */
  def since(begun: Long): String = s"${(System.nanoTime() - begun) / 1000000L} ms"
