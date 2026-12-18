package com.securelegion.vault

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.RustBridge
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object LibraryCrypto {
    private val random = SecureRandom()
    fun random(n: Int) = ByteArray(n).also(random::nextBytes)
    fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    fun validPassword(password: String): Boolean {
        val n = password.codePointCount(0,password.length)
        return n in 12..256 && password.isNotBlank() && 0.toChar() !in password &&
            Charsets.UTF_8.newEncoder().canEncode(password) && password.toByteArray().size <= 1024
    }

    /** RFC 5869 single-block expand, with a separate purpose for each 256-bit key. */
    fun derive(secret: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt,"HmacSHA256"))
        val prk = mac.doFinal(secret)
        try {
            mac.init(SecretKeySpec(prk,"HmacSHA256"))
            mac.update(info)
            return mac.doFinal(byteArrayOf(1))
        } finally { prk.fill(0) }
    }
    fun seal(key: SecretKey, aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,key)
        check(cipher.iv.size == 12)
        cipher.updateAAD(aad)
        return cipher.iv + cipher.doFinal(plain)
    }
    fun open(key: SecretKey, aad: ByteArray, sealed: ByteArray): ByteArray {
        require(sealed.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key,GCMParameterSpec(128,sealed,0,12))
        cipher.updateAAD(aad)
        return cipher.doFinal(sealed,12,sealed.size - 12)
    }
    fun aes(raw: ByteArray): SecretKey {
        require(raw.size == 32)
        return try { SecretKeySpec(raw,"AES") } finally { raw.fill(0) }
    }
}

/** Only the public account fingerprint is used for namespacing. Neither a wallet seed
 * nor a messaging private key is used to derive library secrets. */
internal class LibraryEnvelope(private val dir: File, private val binding: ByteArray, private val key: SecretKey) {
    private val header = android.util.AtomicFile(File(dir,"library.v1"))
    private val tag = "SLV1".toByteArray()
    private val kemPurpose = "Secure.Vault.v1.library".toByteArray()
    private val prefixSize = tag.size + 1 + 16
    private val protectedSize = prefixSize + 1600 + 60

    private fun read(): ByteArray = header.openRead().use {
        check(it.channel.size() in 1700..2000)
        it.readBytes()
    }

    fun unlock(password: String?): ByteArray = unwrap(read(),password)

    private fun unwrap(bytes: ByteArray,password: String?): ByteArray {
        require(bytes.copyOfRange(0,4).contentEquals(tag))
        val flag = bytes[4].toInt()
        require(flag in 0..1 && bytes.size == protectedSize + 60 + flag * 28)
        val prefix = bytes.copyOfRange(0,prefixSize)
        val salt = prefix.copyOfRange(5,prefixSize)
        val device = LibraryCrypto.open(key,binding + bytes.copyOfRange(0,protectedSize),
            bytes.copyOfRange(protectedSize,bytes.size))
        val seed = try {
            if (flag == 1) {
                require(password != null && LibraryCrypto.validPassword(password))
                LibraryCrypto.open(passwordKey(password,salt),binding + prefix,device)
            } else device.copyOf()
        } finally { device.fill(0) }
        val pair = try { RustBridge.generateHybridKEMKeypairFromSeed(seed) } finally { seed.fill(0) }
        val x = pair.copyOfRange(32,64)
        val kem = pair.copyOfRange(1632,4800)
        pair.fill(0)
        val frame = bytes.copyOfRange(prefixSize,prefixSize + 1600)
        val secret = try { checkNotNull(RustBridge.hybridDecapsulate(x,kem,frame)) }
            finally { x.fill(0); kem.fill(0) }
        val wrap = try { LibraryCrypto.aes(LibraryCrypto.derive(secret,salt,kemPurpose + binding)) }
            finally { secret.fill(0) }
        return LibraryCrypto.open(wrap,binding + prefix + frame,bytes.copyOfRange(prefixSize+1600,protectedSize))
            .also { check(it.size == 32) }
    }

    private fun passwordKey(password: String,salt: ByteArray): SecretKey {
        val raw = RustBridge.hashPassword(password,salt)
        return try { LibraryCrypto.aes(LibraryCrypto.derive(raw,salt,"Secure.Vault.v1.password".toByteArray() + binding)) }
            finally { raw.fill(0) }
    }

    private fun encode(library: ByteArray, password: String?): ByteArray {
        require(password == null || LibraryCrypto.validPassword(password))
        val salt = LibraryCrypto.random(16)
        val prefix = tag + byteArrayOf(if (password == null) 0 else 1) + salt
        val seed = LibraryCrypto.random(32)
        try {
            val pair = RustBridge.generateHybridKEMKeypairFromSeed(seed)
            val enc = try { RustBridge.hybridEncapsulate(pair.copyOfRange(0,32),pair.copyOfRange(64,1632)) }
                finally { pair.fill(0) }
            check(enc.size == 1664)
            val frame = enc.copyOfRange(64,enc.size)
            val ss = enc.copyOfRange(0,64)
            enc.fill(0)
            val wrap = try { LibraryCrypto.aes(LibraryCrypto.derive(ss,salt,kemPurpose + binding)) }
                finally { ss.fill(0) }
            val data = prefix + frame + LibraryCrypto.seal(wrap,binding + prefix + frame,library)
            val local = if (password == null) seed else LibraryCrypto.seal(passwordKey(password,salt),binding + prefix,seed)
            return try { data + LibraryCrypto.seal(key,binding + data,local) }
                finally { local.fill(0) }
        } finally { seed.fill(0) }
    }

    private fun publish(library: ByteArray,password: String?,valid: () -> Boolean) {
        val value = encode(library,password)
        val verified = unwrap(value,password)
        try { check(MessageDigest.isEqual(verified,library)) } finally { verified.fill(0) }
        check(valid())
        val out = header.startWrite()
        try {
            out.write(value)
            out.fd.sync()
            check(valid())
            header.finishWrite(out)
        } catch (e: Throwable) { header.failWrite(out); throw e }
        check(MessageDigest.isEqual(read(),value))
    }

    fun create(password: String?, valid: () -> Boolean): ByteArray = synchronized(lock) {
        check(!dir.exists())
        val raw = LibraryCrypto.random(32)
        try {
            publish(raw,password,valid)
            raw
        } catch (e: Throwable) { raw.fill(0); throw e }
    }

    fun change(current: String?, next: String?, valid: () -> Boolean) = synchronized(lock) {
        val library = unlock(current)
        try { publish(library,next,valid) } finally { library.fill(0) }
    }

    companion object {
        private val lock = Any()
        fun account(context: Context) = LibraryCrypto.hash(KeyManager.getInstance(context).getSigningPublicKey())
        fun directory(context: Context, binding: ByteArray) =
            File(context.noBackupFilesDir,"secure-library-v1/" + LibraryCrypto.hex(binding))
        fun requiresPassword(dir: File): Boolean {
            android.util.AtomicFile(File(dir,"library.v1")).openRead().use {
                val data = java.io.DataInputStream(it)
                check(data.readInt() == 0x534c5631)
                val flag = data.readUnsignedByte()
                check(flag <= 1)
                return flag == 1
            }
        }

        fun device(dir: File,binding: ByteArray,create: Boolean): LibraryEnvelope = synchronized(lock) {
            check(create != dir.exists())
            val alias = "secure.local.vault.v1." + LibraryCrypto.hex(binding)
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val deviceKey = if (store.containsAlias(alias)) {
                checkNotNull(store.getKey(alias,null) as? SecretKey)
            } else {
                check(create)
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= 30) {
                    spec.setUserAuthenticationParameters(30,KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    @Suppress("DEPRECATION")
                    spec.setUserAuthenticationValidityDurationSeconds(30)
                }
                KeyGenerator.getInstance("AES","AndroidKeyStore").apply { init(spec.build()) }.generateKey()
            }
            LibraryEnvelope(dir,binding,deviceKey)
        }
    }
}
