plugins {
    alias(libs.plugins.kotlin.jvm)
}

group = "moe.kurenai.coneshell"
version = "1.0.0"

repositories {
    mavenCentral()
}

kotlin {
    jvmToolchain(25)
}

dependencies {
    implementation(libs.bcprov)
    implementation(libs.lz4)
    implementation(libs.okio)

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
}

tasks.test {
    useJUnitPlatform()
}

kotlin {
    compilerOptions {
        freeCompilerArgs.addAll(
            "--enable-native-access=ALL-UNNAMED"
        )
    }
}
