package net.tsotchke.qveil

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import mobile.Mobile

class MainActivity : Activity() {
    private var connected = false
    private lateinit var statusView: TextView
    private lateinit var guardInput: EditText
    private lateinit var exitInput: EditText
    private lateinit var sniInput: EditText
    private lateinit var secretInput: EditText
    private lateinit var stealthSwitch: Switch

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 72, 48, 48)
            setBackgroundColor(0xFF0A0D14.toInt())
        }
        statusView = TextView(this).apply {
            text = "Q-Veil VPN · Disconnected (Zero-Lattice-SPOF PQC)"
            setTextColor(0xFFE6EDF7.toInt())
            textSize = 18f
        }
        guardInput = EditText(this).apply { setText("cdn-us1.tsotchke.net:443"); hint = "Guard host:443"; setTextColor(0xFFFFFFFF.toInt()) }
        exitInput = EditText(this).apply { setText("exit-ch1.tsotchke.net:9102"); hint = "Exit host:port"; setTextColor(0xFFFFFFFF.toInt()) }
        sniInput = EditText(this).apply { setText("cdn-us1.tsotchke.net"); hint = "Decoy SNI"; setTextColor(0xFFFFFFFF.toInt()) }
        secretInput = EditText(this).apply { hint = "Bridge Secret (>=16 chars)"; setTextColor(0xFFFFFFFF.toInt()) }
        stealthSwitch = Switch(this).apply { text = "Unblockable TLS 1.3 Stealth Mode"; isChecked = true; setTextColor(0xFF7DD3FC.toInt()) }

        val toggleBtn = Button(this).apply {
            text = "Connect Q-Veil"
            setOnClickListener {
                if (connected) {
                    startService(Intent(this@MainActivity, QVeilVpnService::class.java).setAction(QVeilVpnService.ACTION_STOP))
                    connected = false
                    text = "Connect Q-Veil"
                    statusView.text = "Disconnected · Kill-Switch Armed"
                } else {
                    val prep = VpnService.prepare(this@MainActivity)
                    if (prep != null) startActivityForResult(prep, 1001) else launchVpn()
                    text = "Disconnect (Fail-Closed)"
                }
            }
        }
        val rekeyBtn = Button(this).apply {
            text = "Rotate SPQR HQC-256 Keys"
            setOnClickListener {
                Thread {
                    try {
                        Mobile.triggerRekey()
                        runOnUiThread { statusView.text = "SPQR HQC-256 + ML-KEM-1024 Ratcheted!" }
                    } catch (e: Exception) {
                        runOnUiThread { statusView.text = "Rekey: ${e.message}" }
                    }
                }.start()
            }
        }
        listOf(statusView, stealthSwitch, guardInput, exitInput, sniInput, secretInput, toggleBtn, rekeyBtn).forEach { root.addView(it) }
        setContentView(root)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == 1001 && resultCode == RESULT_OK) launchVpn()
    }

    private fun launchVpn() {
        val intent = Intent(this, QVeilVpnService::class.java).apply {
            action = QVeilVpnService.ACTION_START
            putExtra("guardAddr", guardInput.text.toString())
            putExtra("exitAddr", exitInput.text.toString())
            putExtra("stealthEnabled", stealthSwitch.isChecked)
            putExtra("stealthSNI", sniInput.text.toString())
            putExtra("bridgeSecret", secretInput.text.toString())
        }
        startService(intent)
        connected = true
        statusView.text = "Connected · HQC-256 + SLH-DSA + ML-KEM-1024"
    }
}
