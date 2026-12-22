# Releasing Scala EE Security

For the owner: the steps that publish a release to Maven Central. They follow Scala EE Servlet's (`docs/release.md`
there), which follow JSON Mapper's, Reflection's and the owner's other repositories under `com.anjunar`. Nothing in the
build publishes by itself, and nothing here runs without the owner's credentials and key. No session signs, uploads,
tags or pushes unless the owner says so. The repository is on GitHub since 2026-12-09, `anjunar/scala-ee-security`
(`master`), created on the owner's word, and public since 2026-12-12.

## 1. What the first release contains

Plan items A-SE1 to A-SE4 of `ANJUNAR-STACK-PLAN.md` (`docs/ARCHITECTURE.md`, draft 0.1): the API, the runtime on Scala
EE Servlet and the CDI integration, tested on the JVM and on Node.js. The first release is **1.1.0**, with the family's
1.1 round, as Scala EE WebSocket's (ADR-SE07).

## 2. What the build has

| Item | Where |
|---|---|
| One version for every published artifact: a snapshot between releases; a release commit sets the release version and is tagged `v<version>`, the commit after it the next snapshot | `version.sbt` |
| The published artifacts, each for the JVM and Scala.js: `scala-ee-security-api`, `scala-ee-security`, `scala-ee-security-cdi`. The test projects are not published | `publishedProjects` in `build.sbt` |
| One command for all of them | `publishAllLocal` (into the local Ivy repository) and `publishAllSigned` (signed, into `target/sona-staging`) |
| POM metadata: description, home page, SCM (`https://github.com/anjunar/scala-ee-security`), developer (`anjunar`, no e-mail address), licence MIT, `versionScheme := "early-semver"`, no repositories | `build.sbt`, `ThisBuild / ...` |
| The licence: MIT, the owner's choice for every member of the family (2026-12-05). No code of Soteria (EPL 2.0 / GPL with the classpath exception) is in the modules: they follow Jakarta Security's names and roles, not its sources | `LICENSE`, `ThisBuild / licenses` |
| Signing: `sbt-pgp` 2.4.0 with the GnuPG of `GPG_COMMAND`, else `C:/Program Files/GnuPG/bin/gpg.exe`, else `gpg` | `project/plugins.sbt`, `build.sbt` |
| Staging: `publishTo` is sbt's `localStaging` (`target/sona-staging`) for releases, Central's snapshot repository for snapshots | `build.sbt` |
| The upload: zips `target/sona-staging`, uploads it to the Central Portal API, waits for its state; refuses snapshots and a checkout other than the clean tag `v<version>` | `scripts/publish-central.ps1`, Servlet's |

No API check yet: there is no release to compare with. After 1.1.0 the siblings' `apiCheck` (MiMa and TASTy-MiMa
against `SCALA_EE_API_BASELINE`) is added; `sbt-mima-plugin` is in `project/plugins.sbt` for it.

## 3. Before the release

1. The siblings it builds on are on Maven Central: Reflection 1.0.1 (the plug-in), Servlet 1.1.0, for its
   `AllowedOrigins` (`scala-ee-servlet-api`, `scala-ee-servlet`, `scala-ee-servlet-cdi`, the test kit for the tests;
   `servletV` in `build.sbt` is its snapshot until then, and 1.1.0 is released before this member), JAX-RS 1.0.0
   (`scala-ee-jax-rs-api`; the servlet and CDI modules for the tests) and CDI 1.0.0 (the API, the plug-in for the
   tests). Until then they come from the local Ivy repository. If a sibling's 1.1.0 is released first and the stack
   moves to it, `jaxRsV` and `cdiV` in `build.sbt` follow, then the tests again.
2. `sbt --server -batch "test"` green: both test projects on the JVM and on Node.js. `reflectionCheck` green: no
   published class file uses reflection at run time.

## 4. Releasing 1.1.0

**The release commit**, on `master`, when the owner asks for it:

1. `version.sbt`: `ThisBuild / version := "1.1.0"`; `CHANGELOG.md`'s heading `1.1.0` with the date.
2. Commit as "Release 1.1.0" and tag that commit `v1.1.0` (annotated).
3. The next commit sets `version.sbt` to the next snapshot (`1.1.1-SNAPSHOT` or `1.2.0-SNAPSHOT`).

**Publishing** (the owner), from PowerShell and a clean checkout of the tag:

```powershell
git checkout v1.1.0
```

```powershell
sbt --server -batch "clean; publishAllSigned"
```

Inspect `target/sona-staging` (every artifact with `.jar`, `-sources.jar`, `-javadoc.jar`, `.pom` and an `.asc` per
file; the POM with licence, SCM and developer; six artifacts, three modules for two platforms), then

```powershell
pwsh -File scripts/publish-central.ps1 -SkipPublishSigned -PublishingType USER_MANAGED
```

and publish the deployment in the Portal's web interface. Central may stay in PUBLISHING longer than the script polls;
a timeout is not a failed release, so check the deployment's state and never upload twice.

## 1.1.0, released on 2026-12-13

The twelve members of the family were published together, on the owner's word: in a release clone the branch `1.1.x`,
the release commit and the tag `v1.1.0`, the signed bundle from that tag, the upload as `USER_MANAGED`, and the Portal's
release of each member after the ones it depends on. Every sibling and plug-in is named at 1.1.0. `1.1.x` goes on as
1.1.1-SNAPSHOT and `master` as 1.2.0-SNAPSHOT, both on the siblings' releases from Maven Central.
