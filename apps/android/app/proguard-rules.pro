# Keep gomobile / libv2ray JNI bindings intact
-keep class libv2ray.** { *; }
-keep class go.** { *; }
-dontwarn libv2ray.**
-dontwarn go.**

# Keep RFC 8032 Ed25519 & Base64 classes cleanly
-keep class org.bouncycastle.math.ec.rfc8032.** { *; }
-keep class org.bouncycastle.util.encoders.** { *; }
-dontwarn org.bouncycastle.**

# OkHttp & ZXing
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn com.google.zxing.**
-dontwarn com.journeyapps.**
