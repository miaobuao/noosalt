plugins {
    id("com.android.application") apply false
}

allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    project.evaluationDependsOn(":app")
}
subprojects {
    if (project.name != "app") {
        plugins.withId("com.android.library") {
            val libraryComponents =
                extensions.findByType(
                    com.android.build.api.variant.LibraryAndroidComponentsExtension::class.java,
                )
            libraryComponents?.finalizeDsl { extension ->
                val appCompileSdk =
                    project(":app").extensions
                        .findByType(com.android.build.api.dsl.ApplicationExtension::class.java)
                        ?.compileSdk
                if (appCompileSdk != null && (extension.compileSdk ?: 0) < appCompileSdk) {
                    extension.compileSdk = appCompileSdk
                }
            }
        }
    }
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
