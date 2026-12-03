# Keep default optimization rules for the debug-focused development build.
# Room and Compose ship their own consumer rules.
-keepattributes *Annotation*
-dontwarn org.jetbrains.annotations.**
