plugins { application }
java { toolchain.languageVersion.set(JavaLanguageVersion.of(21)) }

// #region dependency
val cryptsealVersion = "@CRYPTSEAL_VERSION@"
dependencies {
    implementation("io.github.steveoberst:cryptseal:$cryptsealVersion")
}
// #endregion dependency

// The optional dependency also brings the matching base SDK and JNA runtime.
if (providers.gradleProperty("cryptsealTransport").orNull == "jna") {
    dependencies {
        implementation("io.github.steveoberst:cryptseal-jna:$cryptsealVersion")
    }
}
application { mainClass.set("SdkCheck") }
