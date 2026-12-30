package net.tsotchke.qveil

import android.content.ContentValues
import android.content.Context
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Base64
import android.util.Log
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.URLUtil
import android.webkit.WebView
import android.widget.Toast
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.lang.ref.WeakReference
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Downloads files and voice notes from loopback Whisper (`http://127.0.0.1:9098/...`) and
 * `blob:http://127.0.0.1:9098/...` URLs directly into Android Downloads (`MediaStore.Downloads`
 * on API 29+, or `Environment.DIRECTORY_DOWNLOADS` on API 26-28).
 */
object WhisperDownloadManager {
    private const val TAG = "QVeilDownload"
    private const val MAX_DOWNLOAD_BYTES = 100L * 1024L * 1024L // 100 MB safety cap
    private val ioExecutor = Executors.newFixedThreadPool(2)
    private val mainHandler = Handler(Looper.getMainLooper())

    fun downloadLoopbackUrl(
        context: Context,
        rawUrl: String,
        suggestedFilename: String?,
        contentDisposition: String?,
        mimeType: String?
    ) {
        val parsedUri = try {
            Uri.parse(rawUrl)
        } catch (_: Exception) {
            null
        }
        if (!WhisperWebSecurity.isAllowedWhisperNavigationUri(parsedUri)) {
            showToast(context, "Blocked download from non-local origin")
            return
        }

        val appCtx = context.applicationContext
        val cookies = try {
            CookieManager.getInstance().getCookie(rawUrl)
        } catch (_: Exception) {
            null
        }
        val token = QVeilStateBus.whisperToken

        ioExecutor.execute {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(rawUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 10_000
                    readTimeout = 30_000
                    instanceFollowRedirects = false
                    if (!cookies.isNullOrBlank()) {
                        setRequestProperty("Cookie", cookies)
                    }
                    setRequestProperty("X-QVeil-Token", token)
                }

                val code = conn.responseCode
                if (code !in 200..299) {
                    Log.w(TAG, "Loopback download failed with HTTP $code")
                    showToast(appCtx, "Download failed (HTTP $code)")
                    return@execute
                }

                val respDisposition = conn.getHeaderField("Content-Disposition") ?: contentDisposition
                val respMime = conn.contentType
                    ?.substringBefore(';')
                    ?.trim()
                    ?.takeIf { it.isNotBlank() }
                    ?: mimeType?.substringBefore(';')?.trim()?.takeIf { it.isNotBlank() }
                    ?: "application/octet-stream"

                val guessedName = suggestedFilename?.takeIf { it.isNotBlank() }
                    ?: URLUtil.guessFileName(rawUrl, respDisposition, respMime)
                val safeName = WhisperWebSecurity.sanitizeDownloadFileName(guessedName, "whisper-file")

                val savedName = BufferedInputStream(conn.inputStream, 32768).use { input ->
                    saveStreamToDownloads(appCtx, safeName, respMime, input)
                }
                showToast(appCtx, "Saved $savedName to Downloads")
            } catch (e: Exception) {
                Log.w(TAG, "Loopback download error: ${e.message}")
                showToast(appCtx, "Download failed: ${e.message ?: "I/O error"}")
            } finally {
                try {
                    conn?.disconnect()
                } catch (_: Exception) {
                }
            }
        }
    }

    fun saveTempFileToDownloadsAsync(
        context: Context,
        tempFile: File,
        suggestedFilename: String?,
        mimeType: String?
    ) {
        val appCtx = context.applicationContext
        val safeName = WhisperWebSecurity.sanitizeDownloadFileName(suggestedFilename, "whisper-file")
        val resolvedMime = mimeType?.substringBefore(';')?.trim()?.takeIf { it.isNotBlank() }
            ?: "application/octet-stream"

        ioExecutor.execute {
            try {
                val savedName = FileInputStream(tempFile).use { input ->
                    saveStreamToDownloads(appCtx, safeName, resolvedMime, input)
                }
                showToast(appCtx, "Saved $savedName to Downloads")
            } catch (e: Exception) {
                Log.w(TAG, "Blob save error: ${e.message}")
                showToast(appCtx, "Download failed: ${e.message ?: "I/O error"}")
            } finally {
                try {
                    tempFile.delete()
                } catch (_: Exception) {
                }
            }
        }
    }

    fun saveStreamToDownloads(
        context: Context,
        fileName: String,
        mimeType: String,
        input: InputStream
    ): String {
        val safeName = WhisperWebSecurity.sanitizeDownloadFileName(fileName, "whisper-file")
        val safeMime = mimeType.substringBefore(';').trim().ifBlank { "application/octet-stream" }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.MIME_TYPE, safeMime)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("Could not create MediaStore Downloads entry")
            try {
                resolver.openOutputStream(uri)?.use { out ->
                    copyBounded(input, out, MAX_DOWNLOAD_BYTES)
                } ?: throw IllegalStateException("Could not open Downloads output stream")

                val completed = ContentValues().apply {
                    put(MediaStore.Downloads.IS_PENDING, 0)
                }
                resolver.update(uri, completed, null, null)
                return safeName
            } catch (e: Exception) {
                try {
                    resolver.delete(uri, null, null)
                } catch (_: Exception) {
                }
                throw e
            }
        } else {
            @Suppress("DEPRECATION")
            val publicDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            val fallbackDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
            val targetDir = try {
                if (publicDir != null && (publicDir.exists() || publicDir.mkdirs()) && publicDir.canWrite()) {
                    publicDir
                } else {
                    fallbackDir.apply { mkdirs() }
                }
            } catch (_: Exception) {
                fallbackDir.apply { mkdirs() }
            }

            val targetFile = resolveUniqueFile(targetDir, safeName)
            try {
                FileOutputStream(targetFile).use { out ->
                    copyBounded(input, out, MAX_DOWNLOAD_BYTES)
                }
                try {
                    MediaScannerConnection.scanFile(
                        context,
                        arrayOf(targetFile.absolutePath),
                        arrayOf(safeMime),
                        null
                    )
                } catch (_: Exception) {
                }
                return targetFile.name
            } catch (e: Exception) {
                try {
                    targetFile.delete()
                } catch (_: Exception) {
                }
                throw e
            }
        }
    }

    private fun copyBounded(input: InputStream, out: java.io.OutputStream, maxBytes: Long) {
        val buf = ByteArray(32768)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw IllegalStateException("Download exceeds ${maxBytes / (1024 * 1024)} MB safety limit")
            }
            out.write(buf, 0, n)
        }
        out.flush()
    }

    private fun resolveUniqueFile(dir: File, desiredName: String): File {
        var candidate = File(dir, desiredName)
        if (!candidate.exists()) return candidate
        val dot = desiredName.lastIndexOf('.')
        val stem = if (dot > 0) desiredName.substring(0, dot) else desiredName
        val ext = if (dot > 0) desiredName.substring(dot) else ""
        for (i in 1..999) {
            candidate = File(dir, "$stem ($i)$ext")
            if (!candidate.exists()) return candidate
        }
        return File(dir, "${stem}_${System.currentTimeMillis()}$ext")
    }

    fun showToast(context: Context, message: String) {
        mainHandler.post {
            try {
                Toast.makeText(context.applicationContext, message, Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
            }
        }
    }
}

/**
 * Lightweight `@JavascriptInterface` bridge strictly gated to the loopback Whisper origin
 * (`http://127.0.0.1:9098` / `http://localhost:9098`) so both `blob:` URLs and `<a download>`
 * links pointing to `/api/whisper/media/...` save cleanly to Android Downloads with exact filenames.
 */
class WhisperDownloadBridge(
    context: Context,
    webView: WebView
) : Closeable {
    private data class PendingTransfer(
        val file: File,
        val output: FileOutputStream,
        val fileName: String,
        val mimeType: String,
        var totalBytes: Long = 0L
    )

    private val appContext = context.applicationContext
    private val webViewRef = WeakReference(webView)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val lastVerifiedPageUrl = AtomicReference<String?>(null)
    private val activeTransfers = ConcurrentHashMap<String, PendingTransfer>()

    fun updateVerifiedPageUrl(url: String?) {
        if (WhisperWebSecurity.isAllowedWhisperNavigationUrl(url)) {
            lastVerifiedPageUrl.set(url)
        } else {
            lastVerifiedPageUrl.set(null)
        }
    }

    private fun isVerifiedLocalOrigin(): Boolean {
        val cached = lastVerifiedPageUrl.get()
        if (!WhisperWebSecurity.isAllowedWhisperNavigationUrl(cached)) return false
        val wv = webViewRef.get() ?: return false
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return WhisperWebSecurity.isAllowedWhisperNavigationUrl(wv.url)
        }
        val latch = CountDownLatch(1)
        var liveUrl: String? = null
        mainHandler.post {
            try {
                liveUrl = wv.url
            } finally {
                latch.countDown()
            }
        }
        if (!latch.await(1500, TimeUnit.MILLISECONDS)) return false
        return WhisperWebSecurity.isAllowedWhisperNavigationUrl(liveUrl)
    }

    @JavascriptInterface
    fun downloadLoopbackMedia(rawUrl: String?, suggestedFilename: String?, mimeType: String?) {
        if (!isVerifiedLocalOrigin()) return
        val candidate = rawUrl?.trim() ?: return
        val fullUrl = when {
            candidate.startsWith("/") -> "http://127.0.0.1:${QVeilEngineClient.WHISPER_PORT}$candidate"
            else -> candidate
        }
        if (!WhisperWebSecurity.isAllowedWhisperNavigationUrl(fullUrl)) return
        WhisperDownloadManager.downloadLoopbackUrl(
            context = appContext,
            rawUrl = fullUrl,
            suggestedFilename = suggestedFilename,
            contentDisposition = null,
            mimeType = mimeType
        )
    }

    @JavascriptInterface
    fun beginBlobDownload(transferId: String?, fileName: String?, mimeType: String?): Boolean {
        if (!isVerifiedLocalOrigin()) return false
        val id = transferId?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 } ?: return false
        if (activeTransfers.size >= MAX_CONCURRENT_TRANSFERS) return false
        return try {
            val tempFile = File.createTempFile("qveil_blob_", ".tmp", appContext.cacheDir)
            val transfer = PendingTransfer(
                file = tempFile,
                output = FileOutputStream(tempFile),
                fileName = WhisperWebSecurity.sanitizeDownloadFileName(fileName, "whisper-file"),
                mimeType = mimeType?.substringBefore(';')?.trim()?.ifBlank { "application/octet-stream" }
                    ?: "application/octet-stream"
            )
            val prev = activeTransfers.put(id, transfer)
            if (prev != null) {
                closeTransfer(prev, deleteFile = true)
            }
            true
        } catch (e: Exception) {
            Log.w(TAG, "beginBlobDownload failed: ${e.message}")
            false
        }
    }

    @JavascriptInterface
    fun appendBlobChunk(transferId: String?, base64Chunk: String?): Boolean {
        if (!isVerifiedLocalOrigin()) return false
        val id = transferId?.trim() ?: return false
        val transfer = activeTransfers[id] ?: return false
        if (base64Chunk.isNullOrEmpty()) return true
        return try {
            val decoded = Base64.decode(base64Chunk, Base64.DEFAULT)
            synchronized(transfer) {
                if (transfer.totalBytes + decoded.size > MAX_BLOB_BYTES) {
                    activeTransfers.remove(id)
                    closeTransfer(transfer, deleteFile = true)
                    WhisperDownloadManager.showToast(appContext, "Download exceeds 50 MB blob limit")
                    return false
                }
                transfer.output.write(decoded)
                transfer.totalBytes += decoded.size
            }
            true
        } catch (e: Exception) {
            Log.w(TAG, "appendBlobChunk failed: ${e.message}")
            activeTransfers.remove(id)
            closeTransfer(transfer, deleteFile = true)
            false
        }
    }

    @JavascriptInterface
    fun finishBlobDownload(transferId: String?) {
        if (!isVerifiedLocalOrigin()) return
        val id = transferId?.trim() ?: return
        val transfer = activeTransfers.remove(id) ?: return
        try {
            synchronized(transfer) {
                transfer.output.flush()
                transfer.output.close()
            }
            WhisperDownloadManager.saveTempFileToDownloadsAsync(
                context = appContext,
                tempFile = transfer.file,
                suggestedFilename = transfer.fileName,
                mimeType = transfer.mimeType
            )
        } catch (e: Exception) {
            closeTransfer(transfer, deleteFile = true)
            WhisperDownloadManager.showToast(appContext, "Download failed: ${e.message ?: "error"}")
        }
    }

    @JavascriptInterface
    fun abortBlobDownload(transferId: String?) {
        val id = transferId?.trim() ?: return
        val transfer = activeTransfers.remove(id) ?: return
        closeTransfer(transfer, deleteFile = true)
    }

    override fun close() {
        val ids = activeTransfers.keys.toList()
        for (id in ids) {
            val transfer = activeTransfers.remove(id)
            if (transfer != null) {
                closeTransfer(transfer, deleteFile = true)
            }
        }
        lastVerifiedPageUrl.set(null)
    }

    private fun closeTransfer(transfer: PendingTransfer, deleteFile: Boolean) {
        synchronized(transfer) {
            try {
                transfer.output.close()
            } catch (_: Exception) {
            }
        }
        if (deleteFile) {
            try {
                transfer.file.delete()
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        private const val TAG = "QVeilBlobBridge"
        const val JS_INTERFACE_NAME = "QVeilAndroidDownload"
        private const val MAX_BLOB_BYTES = 50L * 1024L * 1024L // 50 MB cap for JS blob bridge
        private const val MAX_CONCURRENT_TRANSFERS = 4

        /**
         * Installs a lightweight CSP-safe helper in the loopback Whisper page that:
         * 1. Tracks `URL.createObjectURL(Blob)` entries in memory so `blob:` downloads can be
         *    streamed via `FileReader` even under strict `connect-src 'self'` CSP.
         * 2. Intercepts `<a download>` clicks on `/api/whisper/media/...` and `blob:` links to
         *    preserve exact filenames and save reliably via [WhisperDownloadBridge].
         */
        val PAGE_HELPER_JS: String = """
            (function() {
              if (window.__qveilAndroidDownloadHooked) return;
              window.__qveilAndroidDownloadHooked = true;
              var blobMap = new Map();
              var origCreate = URL.createObjectURL.bind(URL);
              var origRevoke = URL.revokeObjectURL.bind(URL);
              URL.createObjectURL = function(obj) {
                var u = origCreate(obj);
                try {
                  if (obj instanceof Blob) {
                    if (blobMap.size > 32) {
                      var oldest = blobMap.keys().next().value;
                      if (oldest) blobMap.delete(oldest);
                    }
                    blobMap.set(u, obj);
                  }
                } catch (_) {}
                return u;
              };
              URL.revokeObjectURL = function(u) {
                try {
                  setTimeout(function() { blobMap.delete(u); }, 5000);
                } catch (_) {}
                return origRevoke(u);
              };

              function sendBlobToAndroid(blob, fileName, mimeType) {
                if (!window.$JS_INTERFACE_NAME || !blob) return;
                var tid = 't' + Date.now() + '_' + Math.random().toString(36).slice(2, 10);
                var mime = mimeType || blob.type || 'application/octet-stream';
                if (!window.$JS_INTERFACE_NAME.beginBlobDownload(tid, fileName || 'whisper-file', mime)) {
                  return;
                }
                var chunkSize = 262144;
                var offset = 0;
                function nextChunk() {
                  if (offset >= blob.size) {
                    window.$JS_INTERFACE_NAME.finishBlobDownload(tid);
                    return;
                  }
                  var slice = blob.slice(offset, Math.min(offset + chunkSize, blob.size));
                  var reader = new FileReader();
                  reader.onload = function() {
                    try {
                      var res = String(reader.result || '');
                      var comma = res.indexOf(',');
                      var b64 = comma >= 0 ? res.slice(comma + 1) : res;
                      if (!window.$JS_INTERFACE_NAME.appendBlobChunk(tid, b64)) {
                        return;
                      }
                      offset += slice.size;
                      nextChunk();
                    } catch (_) {
                      window.$JS_INTERFACE_NAME.abortBlobDownload(tid);
                    }
                  };
                  reader.onerror = function() {
                    window.$JS_INTERFACE_NAME.abortBlobDownload(tid);
                  };
                  reader.readAsDataURL(slice);
                }
                nextChunk();
              }

              window.__qveilDownloadBlobUrl = function(blobUrl, fileName, mimeType) {
                var cached = blobMap.get(blobUrl);
                if (cached) {
                  sendBlobToAndroid(cached, fileName, mimeType || cached.type);
                  return;
                }
                fetch(blobUrl).then(function(resp) {
                  if (!resp.ok) throw new Error('HTTP ' + resp.status);
                  return resp.blob();
                }).then(function(blob) {
                  sendBlobToAndroid(blob, fileName, mimeType || blob.type);
                }).catch(function() {});
              };

              document.addEventListener('click', function(ev) {
                var el = ev.target && ev.target.closest ? ev.target.closest('a[download]') : null;
                if (!el || !window.$JS_INTERFACE_NAME) return;
                var href = el.getAttribute('href') || '';
                var dlName = el.getAttribute('download') || el.download || '';
                if (!href) return;
                if (href.indexOf('blob:') === 0) {
                  ev.preventDefault();
                  window.__qveilDownloadBlobUrl(href, dlName, '');
                  return;
                }
                if (href.indexOf('/api/whisper/media/') === 0 || href.indexOf(window.location.origin + '/api/whisper/media/') === 0) {
                  ev.preventDefault();
                  window.$JS_INTERFACE_NAME.downloadLoopbackMedia(href, dlName, '');
                }
              }, true);
            })();
        """.trimIndent()

        fun buildBlobDownloadEvalJs(blobUrl: String, fileName: String, mimeType: String?): String {
            val qUrl = JSONObject.quote(blobUrl)
            val qName = JSONObject.quote(fileName)
            val qMime = JSONObject.quote(mimeType ?: "application/octet-stream")
            return """
                (function() {
                  if (typeof window.__qveilDownloadBlobUrl === 'function') {
                    window.__qveilDownloadBlobUrl($qUrl, $qName, $qMime);
                    return;
                  }
                  if (!window.$JS_INTERFACE_NAME) return;
                  fetch($qUrl).then(function(r) { return r.blob(); }).then(function(blob) {
                    var tid = 'd' + Date.now() + '_' + Math.random().toString(36).slice(2, 10);
                    if (!window.$JS_INTERFACE_NAME.beginBlobDownload(tid, $qName, blob.type || $qMime)) return;
                    var reader = new FileReader();
                    reader.onload = function() {
                      var res = String(reader.result || '');
                      var comma = res.indexOf(',');
                      var b64 = comma >= 0 ? res.slice(comma + 1) : res;
                      if (window.$JS_INTERFACE_NAME.appendBlobChunk(tid, b64)) {
                        window.$JS_INTERFACE_NAME.finishBlobDownload(tid);
                      }
                    };
                    reader.onerror = function() { window.$JS_INTERFACE_NAME.abortBlobDownload(tid); };
                    reader.readAsDataURL(blob);
                  }).catch(function() {});
                })();
            """.trimIndent()
        }
    }
}
