rootProject.name = "cryptseal-consumer"

// #region repository
dependencyResolutionManagement {
    repositories {
        mavenCentral() // Third-party dependencies such as JNA.
        exclusiveContent {
            forRepository {
                ivy {
                    val releases = "https://github.com/SteveOberst/Cryptseal"
                    url = uri("$releases/releases/download")
                    patternLayout {
                        artifact("v[revision]/" +
                            "[artifact]-[revision](-[classifier]).[ext]")
                        ivy("v[revision]/[module]-[revision].ivy.xml")
                    }
                    metadataSources { ivyDescriptor() }
                }
            }
            filter {
                includeModule("io.github.steveoberst", "cryptseal")
                includeModule("io.github.steveoberst", "cryptseal-jna")
            }
        }
    }
}
// #endregion repository
