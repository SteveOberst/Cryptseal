plugins { application }
java { toolchain.languageVersion.set(JavaLanguageVersion.of(21)) }

// #region dependency
val cryptsealVersion = "@CRYPTSEAL_VERSION@"
val compact = providers.gradleProperty("cryptsealCompact").orNull == "true"
dependencies {
    val classifier = if (compact) ":compact" else ""
    implementation("io.github.steveoberst:cryptseal:$cryptsealVersion$classifier")
}
// #endregion dependency

// The optional dependency also brings the matching base SDK and JNA runtime.
if (providers.gradleProperty("cryptsealTransport").orNull == "jna") {
    require(!compact) { "The JNA dependency brings the full Cryptseal SDK" }
    dependencies {
        implementation("io.github.steveoberst:cryptseal-jna:$cryptsealVersion")
    }
}
application { mainClass.set("SdkCheck") }
