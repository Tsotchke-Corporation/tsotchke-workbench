package net.tsotchke.qveil

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private val handler = Handler(Looper.getMainLooper())
    private val localUrl = "http://127.0.0.1:9099/"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS)
        window.statusBarColor = Color.parseColor("#080c14")
        window.navigationBarColor = Color.parseColor("#080c14")

        // Start engine service immediately so the native UI loads in <250ms even while the OS VPN consent dialog is shown
        startQVeilService()
        val vpnPrep = VpnService.prepare(this)
        if (vpnPrep != null) {
            startActivityForResult(vpnPrep, REQ_VPN_CONSENT)
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#080c14"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = false
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            webChromeClient = WebChromeClient()
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val host = request.url.host ?: ""
                    if (host != "127.0.0.1" && host != "localhost") {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(request.url.toString())))
                        return true
                    }
                    return false
                }
            }
        }
        setContentView(webView)
        loadWhenReady(25)
    }

    private fun loadWhenReady(attemptsLeft: Int) {
        Thread {
            var ready = false
            try {
                val conn = URL(localUrl + "api/status").openConnection() as HttpURLConnection
                conn.connectTimeout = 500
                conn.readTimeout = 500
                ready = conn.responseCode == 200
                conn.disconnect()
            } catch (_: Exception) {}
            handler.post {
                if (ready) {
                    webView.loadUrl(localUrl)
                } else if (attemptsLeft > 0) {
                    handler.postDelayed({ loadWhenReady(attemptsLeft - 1) }, 250)
                } else {
                    webView.loadData(
                        "<body style='background:#080c14;color:#f1f5f9;font-family:sans-serif;padding:24px'><h2>Starting Q-Veil Engine...</h2><p>Tap back or reopen if the engine is still initializing.</p></body>",
                        "text/html",
                        "utf-8"
                    )
                }
            }
        }.start()
    }

    override fun onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            moveTaskToBack(true) // Keep Q-Veil engine running in background
        }
    }

    private fun startQVeilService() {
        val svcIntent = Intent(this, QVeilVpnService::class.java).setAction(QVeilVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svcIntent)
        } else {
            startService(svcIntent)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_CONSENT) {
            // Start foreground engine regardless; VpnService TUN activates when consent was granted
            startQVeilService()
        }
    }

    companion object {
        private const val REQ_VPN_CONSENT = 1409
    }
}
