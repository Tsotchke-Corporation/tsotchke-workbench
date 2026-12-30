package net.tsotchke.qveil

import java.io.Closeable
import java.util.concurrent.atomic.AtomicLong

/**
 * JNI wrapper for the Rust Phase 2 L3 dataplane core (`libqveil_tun.so`).
 *
 * Gracefully degrades on emulators or ABIs where `libqveil_tun.so` is absent:
 * [isAvailable] returns `false` instead of throwing [UnsatisfiedLinkError].
 */
object QVeilNativeTun {
    private const val MIN_ABI_VERSION: Int = 0x0002_0002

    private val libraryLoaded: Boolean = try {
        System.loadLibrary("qveil_tun")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    } catch (_: SecurityException) {
        false
    }

    /** Returns `true` iff `libqveil_tun.so` is loaded and reports a compatible ABI version. */
    fun isAvailable(): Boolean {
        if (!libraryLoaded) return false
        return try {
            nativeAbiVersion() >= MIN_ABI_VERSION
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    /** Returns the native ABI version (e.g. `0x0002_0002`), or `0` if unavailable. */
    fun abiVersion(): Int {
        if (!libraryLoaded) return 0
        return try {
            nativeAbiVersion()
        } catch (_: UnsatisfiedLinkError) {
            0
        }
    }

    /** Allocates a native `QVeilUdpPeer` handle, or returns `0L` if unavailable/invalid. */
    fun createPeer(
        localIdx: Int,
        remoteIdx: Int,
        psk32: ByteArray,
        headerKey32: ByteArray
    ): Long {
        if (!isAvailable() || psk32.size != 32 || headerKey32.size != 32) return 0L
        return try {
            nativePeerNew(localIdx, remoteIdx, psk32, headerKey32)
        } catch (_: UnsatisfiedLinkError) {
            0L
        }
    }

    /** Frees a native `QVeilUdpPeer` handle (no-op if `0L` or unavailable). */
    fun freePeer(peerPtr: Long) {
        if (!libraryLoaded || peerPtr == 0L) return
        try {
            nativePeerFree(peerPtr)
        } catch (_: UnsatisfiedLinkError) {
            // Ignored
        }
    }

    /** Atomically rotates the 32-byte PQ PSK; returns new epoch (>0) or `0` on error. */
    fun rotatePsk(peerPtr: Long, nextPsk32: ByteArray): Int {
        if (!libraryLoaded || peerPtr == 0L || nextPsk32.size != 32) return 0
        return try {
            nativePeerRotatePsk(peerPtr, nextPsk32)
        } catch (_: UnsatisfiedLinkError) {
            0
        }
    }

    /** Seals one raw L3 IPv4/IPv6 packet into an obfuscated, authenticated wire datagram. */
    fun seal(peerPtr: Long, ipPacket: ByteArray): ByteArray? {
        if (!libraryLoaded || peerPtr == 0L || ipPacket.isEmpty()) return null
        return try {
            nativePeerSeal(peerPtr, ipPacket)
        } catch (_: UnsatisfiedLinkError) {
            null
        }
    }

    /** Unprotects, authenticates, replay-checks, and decrypts one incoming wire datagram. */
    fun open(peerPtr: Long, wirePacket: ByteArray): ByteArray? {
        if (!libraryLoaded || peerPtr == 0L || wirePacket.isEmpty()) return null
        return try {
            nativePeerOpen(peerPtr, wirePacket)
        } catch (_: UnsatisfiedLinkError) {
            null
        }
    }

    /**
     * Thread-safe, idempotent [Closeable] wrapper around a native `QVeilUdpPeer` handle.
     */
    class Peer private constructor(handle: Long) : Closeable {
        private val ptr = AtomicLong(handle)

        val isOpen: Boolean
            get() = ptr.get() != 0L

        fun rotatePsk(nextPsk32: ByteArray): Int {
            val h = ptr.get()
            return if (h != 0L) QVeilNativeTun.rotatePsk(h, nextPsk32) else 0
        }

        fun seal(ipPacket: ByteArray): ByteArray? {
            val h = ptr.get()
            return if (h != 0L) QVeilNativeTun.seal(h, ipPacket) else null
        }

        fun open(wirePacket: ByteArray): ByteArray? {
            val h = ptr.get()
            return if (h != 0L) QVeilNativeTun.open(h, wirePacket) else null
        }

        override fun close() {
            val h = ptr.getAndSet(0L)
            if (h != 0L) {
                QVeilNativeTun.freePeer(h)
            }
        }

        companion object {
            fun create(
                localIdx: Int,
                remoteIdx: Int,
                psk32: ByteArray,
                headerKey32: ByteArray
            ): Peer? {
                val h = createPeer(localIdx, remoteIdx, psk32, headerKey32)
                return if (h != 0L) Peer(h) else null
            }
        }
    }

    @JvmStatic
    external fun nativeAbiVersion(): Int

    @JvmStatic
    external fun nativePeerNew(
        localIdx: Int,
        remoteIdx: Int,
        psk32: ByteArray,
        headerKey32: ByteArray
    ): Long

    @JvmStatic
    external fun nativePeerFree(peerPtr: Long)

    @JvmStatic
    external fun nativePeerRotatePsk(peerPtr: Long, nextPsk32: ByteArray): Int

    @JvmStatic
    external fun nativePeerSeal(peerPtr: Long, ipPacket: ByteArray): ByteArray?

    @JvmStatic
    external fun nativePeerOpen(peerPtr: Long, wirePacket: ByteArray): ByteArray?
}
