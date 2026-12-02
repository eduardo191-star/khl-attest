package com.eduardo.khlattest

import android.app.Activity
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Genera una clave EC en AndroidKeyStore con setAttestationChallenge() ->
 * fuerza al HAL keymint (trustonic) a pedir al TA la atestacion -> trafico TEE
 * capturable con frida (hooks en 0x17570/0x17620 del HAL).
 */
class MainActivity : Activity() {

    private lateinit var log: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        val btn = Button(this).apply { text = "Generar clave atestada" }
        log = TextView(this).apply {
            textSize = 12f
            typeface = android.graphics.Typeface.MONOSPACE
        }
        col.addView(btn)
        col.addView(log)
        root.addView(col)
        setContentView(root)

        btn.setOnClickListener {
            CoroutineScope(Dispatchers.Main).launch { doAttest() }
        }
        append("Listo. Pulsa el boton para disparar la atestacion.\n")
        // Auto-generar al abrir: resultado determinista, se vuelca a logcat (tag KHL)
        CoroutineScope(Dispatchers.Main).launch { doAttest() }
    }

    private fun append(s: String) {
        log.append(s + "\n")
    }

    private fun doAttest() {
        CoroutineScope(Dispatchers.Main).launch {
            val result = withContext(Dispatchers.IO) { runCatching { generate() } }
            result.fold(
                onSuccess = { certs ->
                    append("OK: ${certs.size} certificados en la cadena")
                    Log.i("KHL", "CADENA: ${certs.size} certs")
                    certs.forEachIndexed { i, c ->
                        append("--- cert[$i] ${c.subjectX500Principal} ---")
                        append("  pub alg: ${c.publicKey.algorithm}, " +
                            "sig: ${c.sigAlgName}, notAfter: ${c.notAfter}")
                        Log.i("KHL", "cert[$i] subject=${c.subjectX500Principal} " +
                            "sigAlg=${c.sigAlgName}")
                        // DER completo a logcat para extraerlo offline
                        val der = c.encoded
                        Log.i("KHL", "cert[$i] DER_b64=" +
                            Base64.encodeToString(der, Base64.NO_WRAP))
                        // Extensiones de atestacion (keymaster rootOfTrust, attestationChallenge)
                        for (ext in c.nonCriticalExtensionOIDs) {
                            if (ext.contains("1.3.6.1.4.1.11129.2.1.17") ||
                                ext.contains("1.3.6.1.4.1.11129.2.1.29")) {
                                val v = c.getExtensionValue(ext)
                                append("  $ext (${v.size} bytes)")
                                append("  b64: " + Base64.encodeToString(v, Base64.NO_WRAP))
                                Log.i("KHL", "cert[$i] $ext (${v.size} bytes) b64=" +
                                    Base64.encodeToString(v, Base64.NO_WRAP))
                            }
                        }
                    }
                },
                onFailure = {
                    append("ERROR: ${it.message}")
                    Log.e("KHL", "fallo atestacion", it)
                }
            )
        }
    }

    private fun generate(): List<X509Certificate> {
        val alias = "khl_attest_${System.currentTimeMillis()}"
        val kpg = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
        )
        kpg.initialize(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge("khl-attest-${System.nanoTime()}".toByteArray())
                .build()
        )
        kpg.generateKeyPair()

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val chain = ks.getCertificateChain(alias) ?: error("sin cadena para $alias")
        val cf = CertificateFactory.getInstance("X.509")
        return chain.map { cf.generateCertificate(java.io.ByteArrayInputStream(it.encoded)) as X509Certificate }
    }
}
