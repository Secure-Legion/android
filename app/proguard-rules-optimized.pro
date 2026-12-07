# Secure Legion release optimization rules
#
# Keep only runtime boundaries that genuinely depend on stable names. Android
# components, Room, WorkManager, CameraX, ZXing, Lottie, and uCrop contribute
# their own consumer rules and do not require package-wide app keeps.

# Preserve useful retrace information without exposing source filenames.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
-keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault
-keepattributes Signature,Exceptions,InnerClasses,EnclosingMethod

-dontwarn kotlin.**
-dontwarn kotlinx.coroutines.**

# JNI entry points must keep native method names.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Rust JNI uses this exact class and nested callback interface names.
-keep class com.securelegion.crypto.RustBridge { *; }
-keep class com.securelegion.crypto.RustBridge$* { *; }
-keep class com.securelegion.crypto.KeyManager { *; }
-keep class com.securelegion.crypto.KeyManager$* { *; }
-keep interface com.securelegion.crypto.RustBridge$TorEventCallback { *; }
-keep interface com.securelegion.crypto.RustBridge$VoicePacketCallback { *; }
-keep interface com.securelegion.crypto.RustBridge$VoiceSignalingCallback { *; }
-keepclassmembers,allowoptimization class * implements com.securelegion.crypto.RustBridge$TorEventCallback {
    public void onTorEvent(...);
}
-keepclassmembers,allowoptimization class * implements com.securelegion.crypto.RustBridge$VoicePacketCallback {
    public void onVoicePacket(...);
}
-keepclassmembers,allowoptimization class * implements com.securelegion.crypto.RustBridge$VoiceSignalingCallback {
    public void onSignalingMessage(...);
}

# Rust sendPing resolves this class by its binary name.
-keep class com.securelegion.database.PendingPingStore { *; }

# Keep component names stable across updates while allowing member shrinking,
# inlining, and optimization.
-keepnames class * extends android.app.Activity
-keepnames class * extends android.app.Service
-keepnames class * extends android.content.BroadcastReceiver
-keepnames class * extends android.content.ContentProvider

# Room derives generated implementation names at runtime.
-keep,allowoptimization class * extends androidx.room.RoomDatabase
-keep,allowoptimization class **_Impl

# WorkManager persists worker class names between app versions.
-keepnames class * extends androidx.work.ListenableWorker
-keepclassmembers,allowoptimization class * extends androidx.work.ListenableWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# XML inflation needs stable custom-view names and constructors.
-keepnames class * extends android.view.View
-keepclassmembers,allowoptimization class * extends android.view.View {
    public <init>(android.content.Context);
    public <init>(android.content.Context, android.util.AttributeSet);
    public <init>(android.content.Context, android.util.AttributeSet, int);
}

-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}
-keepclassmembers class * implements java.io.Serializable {
    static final long serialVersionUID;
    private static final java.io.ObjectStreamField[] serialPersistentFields;
    private void writeObject(java.io.ObjectOutputStream);
    private void readObject(java.io.ObjectInputStream);
    java.lang.Object writeReplace();
    java.lang.Object readResolve();
}
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# OnionMasq/IPtProxy and libsodium/JNA cross native or reflection boundaries.
-keep class org.torproject.onionmasq.** { *; }
-keepclassmembers class org.torproject.onionmasq.** { *; }
-keep class IPtProxy.** { *; }
-keep class com.goterl.lazysodium.** { *; }
-keep class com.sun.jna.** { *; }

-dontwarn org.torproject.**
-dontwarn IPtProxy.**
-dontwarn com.goterl.lazysodium.**
-dontwarn com.sun.jna.**

# SQLCipher and the Bouncy Castle provider use native/provider lookups.
-keep class net.sqlcipher.** { *; }
-keep class org.bouncycastle.jce.provider.BouncyCastleProvider { *; }
-keep class org.bouncycastle.jcajce.provider.digest.** { *; }
-keep class org.bouncycastle.crypto.digests.** { *; }
-dontwarn net.sqlcipher.**
-dontwarn org.bouncycastle.**

# Optional-platform warnings from dependencies.
-dontwarn androidx.room.paging.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**
-dontwarn org.web3j.**
-dontwarn cash.z.ecc.**
-dontwarn co.electriccoin.**
-dontwarn com.google.zxing.**
-dontwarn androidx.camera.**
-dontwarn com.airbnb.lottie.**
-dontwarn com.yalantis.ucrop.**
-dontwarn javax.annotation.**
-dontwarn javax.inject.**
-dontwarn sun.misc.Unsafe
-dontwarn java.awt.**
-dontwarn org.slf4j.**
-dontwarn com.google.errorprone.annotations.**
-dontwarn org.codehaus.mojo.animal_sniffer.**
-dontwarn javax.naming.**
-dontwarn java.lang.invoke.**
-dontwarn org.checkerframework.**
-dontwarn afu.org.checkerframework.**
-dontwarn com.google.j2objc.annotations.**
-dontwarn javax.lang.model.element.Modifier

# Strip non-actionable logs and argument construction from release artifacts.
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
    public static int i(...);
}

-allowaccessmodification
-repackageclasses
