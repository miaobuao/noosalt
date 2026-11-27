import java.io.File
import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val repoRoot: File = projectDir.resolve("../../../..")
val resolvedMinSdk = maxOf(flutter.minSdkVersion, 23)

fun findExecutable(name: String): String? {
    val pathDirs = System.getenv("PATH")?.split(File.pathSeparator).orEmpty()
    val extraDirs = listOfNotNull(
        System.getProperty("user.home")?.let { "$it/.local/bin" },
        "/opt/homebrew/bin",
        "/usr/local/bin",
    )
    for (dir in pathDirs + extraDirs) {
        if (dir.isBlank()) continue
        val candidate = File(dir, name)
        if (candidate.isFile && candidate.canExecute()) {
            return candidate.absolutePath
        }
    }
    return null
}

fun wrapWithMise(vararg command: String): List<String> {
    val miseBin = findExecutable("mise")
    return if (miseBin != null) {
        listOf(miseBin, "exec", "--", *command)
    } else {
        command.toList()
    }
}

fun resolveRustAndroidAbis(): List<String> {
    val overrideProp = providers.gradleProperty("spacekernel.androidAbis").orNull
    if (!overrideProp.isNullOrBlank()) {
        return overrideProp.split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
    }
    val flutterPlatforms = providers.gradleProperty("target-platform").orNull
    if (!flutterPlatforms.isNullOrBlank()) {
        val mapped = flutterPlatforms.split(',').mapNotNull { platform ->
            when (platform.trim()) {
                "android-arm64" -> "arm64-v8a"
                "android-arm" -> "armeabi-v7a"
                "android-x64" -> "x86_64"
                else -> null
            }
        }.distinct()
        if (mapped.isNotEmpty()) {
            return mapped
        }
    }
    return listOf("arm64-v8a", "armeabi-v7a", "x86_64")
}

abstract class CargoNdkBridgeTask @Inject constructor(
    private val execOperations: ExecOperations,
) : DefaultTask() {
    @get:Input
    abstract val commandPrefix: ListProperty<String>

    @get:Input
    abstract val commandSuffix: ListProperty<String>

    @get:Input
    abstract val workingDirectory: Property<File>

    @get:Input
    @get:Optional
    abstract val androidNdkHome: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    init {
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun buildBridge() {
        val outDir = outputDir.get().asFile
        outDir.mkdirs()
        execOperations.exec {
            workingDir = workingDirectory.get()
            androidNdkHome.orNull?.takeIf { it.isNotBlank() }?.let {
                environment("ANDROID_NDK_HOME", it)
            }
            commandLine(
                commandPrefix.get() +
                    listOf("-o", outDir.absolutePath) +
                    commandSuffix.get(),
            )
        }
        // Prune transitive intermediate `.so` artifacts that cargo-ndk copies from Cargo's
        // deps directory (for example libiroh-*.so) when `libgui_bridge.so` has already
        // linked them statically.
        outDir.walkTopDown()
            .filter { it.isFile && it.extension == "so" && it.name != "libgui_bridge.so" }
            .forEach { it.delete() }
    }
}

android {
    namespace = "com.noosalt.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "com.noosalt.app"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = resolvedMinSdk
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
    val releaseKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")?.takeIf { it.isNotBlank() }
    val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS")?.takeIf { it.isNotBlank() }
    val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")?.takeIf { it.isNotBlank() }
    val hasReleaseSigning =
        releaseKeystorePath != null &&
            releaseKeystorePassword != null &&
            releaseKeyAlias != null &&
            releaseKeyPassword != null
    val requireReleaseSigning =
        System.getenv("ANDROID_REQUIRE_RELEASE_SIGNING")?.equals("true", ignoreCase = true) == true

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            } else if (requireReleaseSigning) {
                throw GradleException(
                    "ANDROID_REQUIRE_RELEASE_SIGNING=true, but release signing environment variables are incomplete.",
                )
            } else {
                // Fall back to the local debug key for developer builds and smoke tests.
                signingConfig = signingConfigs.getByName("debug")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    packaging {
        jniLibs {
            // Compress native libraries (including libgui_bridge.so) inside distributed APKs.
            useLegacyPackaging = true
        }
    }
}

androidComponents {
    onVariants { variant ->
        val isRelease = variant.name != "debug"
        val capName = variant.name.replaceFirstChar { it.uppercase() }
        val bridgeTask = tasks.register<CargoNdkBridgeTask>("buildRustGuiBridge$capName") {
            val prefixArgs = mutableListOf("cargo", "ndk")
            for (abi in resolveRustAndroidAbis()) {
                prefixArgs.add("-t")
                prefixArgs.add(abi)
            }
            prefixArgs.addAll(listOf("-P", resolvedMinSdk.toString()))
            val suffixArgs = mutableListOf("build", "-p", "gui-bridge", "--locked")
            if (isRelease) {
                suffixArgs.addAll(listOf("--profile", "android-release"))
            }
            commandPrefix.set(wrapWithMise(*prefixArgs.toTypedArray()))
            commandSuffix.set(suffixArgs)
            workingDirectory.set(repoRoot)
            androidNdkHome.set(
                providers.provider {
                    System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }
                        ?: runCatching { android.ndkDirectory.absolutePath }.getOrNull()
                        ?: ""
                },
            )
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(
            bridgeTask,
            CargoNdkBridgeTask::outputDir,
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

val generateBrandIcons by tasks.registering(Exec::class) {
    workingDir = repoRoot
    commandLine(wrapWithMise("node", "apps/gui/tool/generate_icons.mjs"))
}

tasks.named("preBuild") {
    dependsOn(generateBrandIcons)
}
