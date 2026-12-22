// Scala EE Security: root build (docs/ARCHITECTURE.md 4).
//
// Layout
//   api        scala-ee-security-api (5): the API an application writes its mechanism and its identity store against:
//              credentials, the caller principal, the identity store and its result, the authentication status, the
//              HTTP authentication mechanism and its message context. JVM and Scala.js.
//   security   scala-ee-security (6): the runtime on Scala EE Servlet: a filter that calls the mechanism for every request
//              before the application's filters and servlets, the caller in Servlet's `Authentication`, the registered
//              session, logout through the mechanism's `cleanSubject`. JVM and Scala.js (Node.js).
//   cdi        scala-ee-security-cdi (7): the mechanism as a CDI bean, the filter in the deployment of Servlet's automatic
//              start, CDI's `HttpServletRequest` the one whose logout reaches the mechanism. JVM and Scala.js.
//   tests      the unit tests without CDI (MUnit, JVM and Node.js): the API, the runtime on Servlet's test kit, JAX-RS's
//              `SecurityContext` through its servlet (8). Not published.
//   cdi-tests  the unit tests with CDI (MUnit, JVM and Node.js): a mechanism and an identity store as beans, the
//              automatic start's customizer, JAX-RS with CDI (8). Not published.
//
// Checks: `sbt test` runs both test projects on the JVM and on Node.js; `reflectionCheck` scans the published JARs for
// reflection at run time (project/ReflectionScan.scala).
//
// Release (docs/release.md): the version is in version.sbt; `publishAllLocal` publishes the published rows to the local
// Ivy repository, `publishAllSigned` stages them signed for Maven Central, which only the owner runs.

import com.jsuereth.sbtpgp.PgpKeys.gpgCommand
import org.scalajs.linker.interface.ModuleKind

lazy val scalaV = "3.9.0"

ThisBuild / organization         := "com.anjunar"
ThisBuild / organizationName     := "Anjunar"
ThisBuild / organizationHomepage := Some(uri("https://github.com/anjunar"))
// The metadata of the published POMs, as in the siblings: the repository's address on GitHub, its author, and the
// licence of the file LICENSE, MIT, the owner's choice for every member of the family (2026-12-05). No e-mail address is
// published.
ThisBuild / description   := "Scala EE Security: HTTP authentication mechanisms and identity stores for Scala 3 on Scala EE Servlet, on the JVM and on Node.js."
ThisBuild / homepage      := Some(uri("https://github.com/anjunar/scala-ee-security"))
ThisBuild / scmInfo       := Some(ScmInfo(uri("https://github.com/anjunar/scala-ee-security"), "scm:git:https://github.com/anjunar/scala-ee-security.git"))
ThisBuild / developers    := List(Developer("anjunar", "Patrick Bittner", "", uri("https://github.com/anjunar")))
ThisBuild / licenses      := List(License.MIT)
// Maven Central as in the siblings: a release's `publishSigned` stages into target/sona-staging; the owner uploads the
// bundle with scripts/publish-central.ps1. Nothing here runs without the owner.
ThisBuild / pomIncludeRepository := { _ => false }
ThisBuild / publishMavenStyle    := true
ThisBuild / publishTo := {
  if (isSnapshot.value) Some("central-snapshots" at "https://central.sonatype.com/repository/maven-snapshots/")
  else localStaging.value
}
// Signing with the owner's GnuPG: GPG_COMMAND, else the Windows default installation, else gpg on the PATH.
Global / gpgCommand := {
  val windowsDefault = file("C:/Program Files/GnuPG/bin/gpg.exe")
  sys.env.get("GPG_COMMAND")
    .orElse(if (windowsDefault.exists()) Some(windowsDefault.getAbsolutePath) else None)
    .getOrElse("gpg")
}
ThisBuild / versionScheme := Some("early-semver")
ThisBuild / scalaVersion  := scalaV
ThisBuild / scalacOptions ++= Seq("-deprecation", "-feature", "-unchecked")

lazy val notPublished = Seq(publish / skip := true)

/** Node.js on the JavaScript backend: CommonJS, so that Scala EE Servlet's `@JSImport("node:http")` links. */
lazy val nodeLinking = Seq(scalaJSLinkerConfig ~= (_.withModuleKind(ModuleKind.CommonJSModule)))

// The siblings, from Maven Central: Servlet 1.1 for `AllowedOrigins` (docs/ARCHITECTURE.md 6.7); its `Authentication` seam
// (its Q-S7) and JAX-RS's `UserPrincipal` and `SecurityContext` (its Q-RS10) are in them since 1.0, as this member needs
// them (3).
lazy val servletV = "1.1.0"
lazy val jaxRsV   = "1.1.0"
lazy val cdiV     = "1.1.0"
lazy val munitV   = "1.2.0"

/** The API (5): what an application's mechanism and identity store are written against. */
lazy val securityApi = projectMatrix
  .in(file("api"))
  .withId("securityApi")
  .settings(
    name := "scala-ee-security-api",
    libraryDependencies ++= Seq(
      "com.anjunar" %% "scala-ee-servlet-api" % servletV,
      // The caller principal is JAX-RS's `UserPrincipal` too, so that JAX-RS's servlet passes it through (ADR-SE02).
      "com.anjunar" %% "scala-ee-jax-rs-api" % jaxRsV
    )
  )
  .jvmPlatform(scalaVersions = Seq(scalaV))
  .jsPlatform(scalaVersions = Seq(scalaV), settings = nodeLinking)

/** The runtime on Servlet (6). */
lazy val security = projectMatrix
  .in(file("security"))
  .withId("security")
  .dependsOn(securityApi)
  .settings(
    name                := "scala-ee-security",
    libraryDependencies += "com.anjunar" %% "scala-ee-servlet" % servletV
  )
  .jvmPlatform(scalaVersions = Seq(scalaV))
  .jsPlatform(scalaVersions = Seq(scalaV), settings = nodeLinking)

/** The CDI integration (7). Its extension is described (CDI's `Extension` carries `@reflect`), so CDI finds it. */
lazy val securityCdi = projectMatrix
  .in(file("cdi"))
  .withId("securityCdi")
  .dependsOn(security)
  .enablePlugins(ScalaEeReflectionPlugin)
  .settings(
    name            := "scala-ee-security-cdi",
    reflectionScope := ReflectionScope.Annotated,
    libraryDependencies ++= Seq(
      "com.anjunar" %% "scala-ee-cdi-api"     % cdiV,
      "com.anjunar" %% "scala-ee-servlet-cdi" % servletV
    )
  )
  .jvmPlatform(scalaVersions = Seq(scalaV))
  .jsPlatform(scalaVersions = Seq(scalaV), settings = nodeLinking)

/** The unit tests without CDI (8). Its JAX-RS resources carry `@Path`, so it enables Reflection's plug-in as an
  * application does.
  */
lazy val tests = projectMatrix
  .in(file("tests"))
  .withId("tests")
  .dependsOn(security)
  .enablePlugins(ScalaEeReflectionPlugin)
  .settings(
    name            := "scala-ee-security-tests",
    notPublished,
    reflectionScope := ReflectionScope.Annotated,
    libraryDependencies ++= Seq(
      "com.anjunar"   %% "scala-ee-servlet-testkit" % servletV,
      "com.anjunar"   %% "scala-ee-jax-rs-servlet"  % jaxRsV,
      "org.scalameta" %% "munit"                    % munitV % Test
    )
  )
  .jvmPlatform(scalaVersions = Seq(scalaV))
  .jsPlatform(scalaVersions = Seq(scalaV), settings = nodeLinking)

/** The unit tests with CDI (8): an application of CDI's, whose beans the container discovers in the registry. */
lazy val cdiTests = projectMatrix
  .in(file("cdi-tests"))
  .withId("cdiTests")
  .dependsOn(securityCdi)
  .enablePlugins(ScalaEeCdiPlugin)
  .settings(
    name            := "scala-ee-security-cdi-tests",
    notPublished,
    reflectionScope := ReflectionScope.All,
    cdiApplication  := true,
    libraryDependencies ++= Seq(
      "com.anjunar"   %% "scala-ee-servlet-testkit" % servletV,
      "com.anjunar"   %% "scala-ee-jax-rs-cdi"      % jaxRsV,
      "org.scalameta" %% "munit"                    % munitV % Test
    ),
    // The container on the compile class path, as CDI's own Scala.js rows have it: Scala.js links Compile's class path.
    libraryDependencies ~= (_.map(m => if (m.name == "scala-ee-cdi-runtime") m.withConfigurations(None) else m))
  )
  .jvmPlatform(scalaVersions = Seq(scalaV))
  .jsPlatform(scalaVersions = Seq(scalaV), settings = nodeLinking)

// The published artifacts (docs/release.md): the API, the runtime and the CDI integration, for the JVM and Scala.js.
lazy val publishedProjects = Seq("securityApi", "securityApiJS", "security", "securityJS", "securityCdi", "securityCdiJS")

// No run-time reflection: the published JARs, scanned (project/ReflectionScan.scala).
lazy val reflectionCheck = taskKey[Unit]("Reads the class files of the published JARs, both rows, and fails where one uses reflection at run time.")

lazy val root = project
  .in(file("."))
  .aggregate((securityApi.projectRefs ++ security.projectRefs ++ securityCdi.projectRefs ++ tests.projectRefs ++ cdiTests.projectRefs)*)
  .settings(
    name := "scala-ee-security-root",
    notPublished,
    addCommandAlias("publishAllLocal", publishedProjects.map(_ + "/publishLocal").mkString(";", ";", "")),
    addCommandAlias("publishAllSigned", publishedProjects.map(_ + "/publishSigned").mkString(";", ";", "")),
    reflectionCheck := Def.uncached {
      val conv = fileConverter.value
      val jars = (Compile / packageBin).all(ScopeFilter(inProjects(publishedProjects.map(LocalProject(_))*))).value
      ReflectionScan.run(jars.map(j => conv.toPath(j).toFile), Nil, (ThisBuild / baseDirectory).value / "target" / "reflection-scan.txt", streams.value.log)
    }
  )
