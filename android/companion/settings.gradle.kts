pluginManagement {
    // Any copy of Maven Central will do. RONIN_MAVEN=<https address> (several, separated by spaces) names your own and is tried
    // first, "skip:<address>" leaves one out. The first one that answers for a file the tests need is used, so one throttled or missing source stops nothing.
    val mavenSources = (System.getenv("RONIN_MAVEN").orEmpty().split(" ") + listOf(
        "https://maven-central.storage-download.googleapis.com/maven2",
        "https://repo.maven.apache.org/maven2",
    )).map { it.trimEnd('/') }.let { all -> all.filter { it.startsWith("https://") && "skip:$it" !in all }.distinct().ifEmpty { error("RONIN_MAVEN leaves no library source") } }
    val mavenSource = if (gradle.startParameter.isOffline) mavenSources.first() else mavenSources.firstOrNull { source ->
        runCatching {
            val c = java.net.URI("$source/org/robolectric/nativeruntime-dist-compat/1.0.16/nativeruntime-dist-compat-1.0.16.jar").toURL().openConnection() as java.net.HttpURLConnection
            c.requestMethod = "HEAD"; c.connectTimeout = 8000; c.readTimeout = 8000
            c.responseCode.also { c.disconnect() } == 200
        }.getOrDefault(false)
    } ?: mavenSources.first()
    println("Libraries from $mavenSource")
    gradle.extra["mavenSource"] = mavenSource
    repositories {
        google()
        maven(mavenSource)
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        maven(gradle.extra["mavenSource"] as String)
    }
}

rootProject.name = "scripture-armor-companion"
include(":app")
