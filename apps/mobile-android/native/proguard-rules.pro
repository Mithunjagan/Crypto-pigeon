# The native bindings resolve Java classes and members by their original names.
-keep class org.signal.libsignal.** { *; }
-keep class net.zetetic.database.sqlcipher.** { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static int println(...);
}
