# rhttp 0.18.0 uses rustls-platform-verifier for RootCertSource.platform.
# Its Java classes must not be stripped by R8 in release builds,
# otherwise platform certificate verification fails at runtime.
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
