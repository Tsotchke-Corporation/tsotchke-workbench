//! Zero-dependency Android JNI bridge for `qveil-tun` (`libqveil_tun.so`).
//!
//! Exposes the C-ABI `QVeilUdpPeer` dataplane (`seal`, `open`, zero-drop PQ PSK
//! rotation) directly to `net.tsotchke.qveil.QVeilNativeTun` using minimal
//! `#[repr(C)]` `JNINativeInterface` vtable bindings — no external crates.

use std::ffi::c_void;
use std::ptr;

use crate::tunnel::{
    qveil_tun_abi_version, qveil_tun_peer_free, qveil_tun_peer_new, qveil_tun_peer_rotate_psk,
    QVeilUdpPeer,
};

/// Opaque JNI vtable pointer (`const struct JNINativeInterface_ *`).
/// A JNI function receives `env: *mut JniEnv` (matching C's `JNIEnv *env`).
pub type JniEnv = *const *const c_void;
pub type JClass = *mut c_void;
pub type JByteArray = *mut c_void;
pub type JInt = i32;
pub type JLong = i64;
pub type JSize = i32;
pub type JByte = i8;

/// Maximum single L3 packet size accepted across JNI (64 KiB IP datagram limit).
const MAX_JNI_PACKET_LEN: usize = 65_535;

/// Standard JNI 1.6+ `JNINativeInterface_` function table indices (from `jni.h`).
const JNI_GET_ARRAY_LENGTH_IDX: usize = 171;
const JNI_NEW_BYTE_ARRAY_IDX: usize = 176;
const JNI_GET_BYTE_ARRAY_REGION_IDX: usize = 200;
const JNI_SET_BYTE_ARRAY_REGION_IDX: usize = 208;

type FnGetArrayLength = unsafe extern "system" fn(env: *mut JniEnv, array: JByteArray) -> JSize;
type FnNewByteArray = unsafe extern "system" fn(env: *mut JniEnv, len: JSize) -> JByteArray;
type FnGetByteArrayRegion = unsafe extern "system" fn(
    env: *mut JniEnv,
    array: JByteArray,
    start: JSize,
    len: JSize,
    buf: *mut JByte,
);
type FnSetByteArrayRegion = unsafe extern "system" fn(
    env: *mut JniEnv,
    array: JByteArray,
    start: JSize,
    len: JSize,
    buf: *const JByte,
);

#[inline]
unsafe fn jni_vtable_slot(env: *mut JniEnv, idx: usize) -> Option<*const c_void> {
    if env.is_null() {
        return None;
    }
    let table = *env;
    if table.is_null() {
        return None;
    }
    let slot = *table.add(idx);
    if slot.is_null() {
        None
    } else {
        Some(slot)
    }
}

unsafe fn jni_get_array_length(env: *mut JniEnv, arr: JByteArray) -> Option<usize> {
    if arr.is_null() {
        return None;
    }
    let fp: FnGetArrayLength =
        std::mem::transmute(jni_vtable_slot(env, JNI_GET_ARRAY_LENGTH_IDX)?);
    let len = fp(env, arr);
    if len < 0 {
        None
    } else {
        Some(len as usize)
    }
}

unsafe fn jni_read_exact_32(env: *mut JniEnv, arr: JByteArray) -> Option<[u8; 32]> {
    if jni_get_array_length(env, arr)? != 32 {
        return None;
    }
    let fp: FnGetByteArrayRegion =
        std::mem::transmute(jni_vtable_slot(env, JNI_GET_BYTE_ARRAY_REGION_IDX)?);
    let mut out = [0u8; 32];
    fp(env, arr, 0, 32, out.as_mut_ptr() as *mut JByte);
    Some(out)
}

unsafe fn jni_read_bytes_into(env: *mut JniEnv, arr: JByteArray, dst: &mut Vec<u8>) -> bool {
    let Some(len) = jni_get_array_length(env, arr) else {
        return false;
    };
    if len == 0 || len > MAX_JNI_PACKET_LEN {
        return false;
    }
    let Some(slot) = jni_vtable_slot(env, JNI_GET_BYTE_ARRAY_REGION_IDX) else {
        return false;
    };
    let fp: FnGetByteArrayRegion = std::mem::transmute(slot);
    dst.clear();
    dst.resize(len, 0);
    fp(env, arr, 0, len as JSize, dst.as_mut_ptr() as *mut JByte);
    true
}

unsafe fn jni_new_byte_array_from_slice(env: *mut JniEnv, data: &[u8]) -> JByteArray {
    if data.len() > i32::MAX as usize {
        return ptr::null_mut();
    }
    let Some(new_slot) = jni_vtable_slot(env, JNI_NEW_BYTE_ARRAY_IDX) else {
        return ptr::null_mut();
    };
    let Some(set_slot) = jni_vtable_slot(env, JNI_SET_BYTE_ARRAY_REGION_IDX) else {
        return ptr::null_mut();
    };
    let new_arr: FnNewByteArray = std::mem::transmute(new_slot);
    let set_region: FnSetByteArrayRegion = std::mem::transmute(set_slot);

    let len = data.len() as JSize;
    let out = new_arr(env, len);
    if out.is_null() {
        return ptr::null_mut();
    }
    if len > 0 {
        set_region(env, out, 0, len, data.as_ptr() as *const JByte);
    }
    out
}

#[inline]
fn zeroize_key32(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativeAbiVersion() -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativeAbiVersion(
    _env: *mut JniEnv,
    _cls: JClass,
) -> JInt {
    qveil_tun_abi_version() as JInt
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativePeerNew(Int, Int, ByteArray, ByteArray) -> Long`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerNew(
    env: *mut JniEnv,
    _cls: JClass,
    local_idx: JInt,
    remote_idx: JInt,
    psk32: JByteArray,
    header_key32: JByteArray,
) -> JLong {
    let Some(mut psk) = jni_read_exact_32(env, psk32) else {
        return 0;
    };
    let Some(mut hkey) = jni_read_exact_32(env, header_key32) else {
        zeroize_key32(&mut psk);
        return 0;
    };
    let peer = qveil_tun_peer_new(
        local_idx as u32,
        remote_idx as u32,
        psk.as_ptr(),
        hkey.as_ptr(),
    );
    zeroize_key32(&mut psk);
    zeroize_key32(&mut hkey);
    peer as usize as JLong
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativePeerFree(Long)`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerFree(
    _env: *mut JniEnv,
    _cls: JClass,
    peer_ptr: JLong,
) {
    if peer_ptr != 0 {
        qveil_tun_peer_free(peer_ptr as usize as *mut QVeilUdpPeer);
    }
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativePeerRotatePsk(Long, ByteArray) -> Int`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerRotatePsk(
    env: *mut JniEnv,
    _cls: JClass,
    peer_ptr: JLong,
    next_psk32: JByteArray,
) -> JInt {
    if peer_ptr == 0 {
        return 0;
    }
    let Some(mut psk) = jni_read_exact_32(env, next_psk32) else {
        return 0;
    };
    let epoch = qveil_tun_peer_rotate_psk(peer_ptr as usize as *mut QVeilUdpPeer, psk.as_ptr());
    zeroize_key32(&mut psk);
    epoch as JInt
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativePeerSeal(Long, ByteArray) -> ByteArray?`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerSeal(
    env: *mut JniEnv,
    _cls: JClass,
    peer_ptr: JLong,
    ip_packet: JByteArray,
) -> JByteArray {
    if peer_ptr == 0 {
        return ptr::null_mut();
    }
    let peer = &*(peer_ptr as usize as *const QVeilUdpPeer);
    let mut plain = peer.pool.get();
    if !jni_read_bytes_into(env, ip_packet, &mut plain) {
        peer.pool.put(plain);
        return ptr::null_mut();
    }
    let mut wire = peer.pool.get();
    peer.seal_l3_packet(&plain, &mut wire);
    let out = jni_new_byte_array_from_slice(env, &wire);
    peer.pool.put(plain);
    peer.pool.put(wire);
    out
}

/// JNI: `net.tsotchke.qveil.QVeilNativeTun.nativePeerOpen(Long, ByteArray) -> ByteArray?`
#[no_mangle]
pub unsafe extern "system" fn Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerOpen(
    env: *mut JniEnv,
    _cls: JClass,
    peer_ptr: JLong,
    wire_packet: JByteArray,
) -> JByteArray {
    if peer_ptr == 0 {
        return ptr::null_mut();
    }
    let peer = &*(peer_ptr as usize as *const QVeilUdpPeer);
    let mut wire = peer.pool.get();
    if !jni_read_bytes_into(env, wire_packet, &mut wire) {
        peer.pool.put(wire);
        return ptr::null_mut();
    }
    let mut plain = peer.pool.get();
    let ok = peer.open_l3_packet(&wire, &mut plain);
    let out = if ok {
        jni_new_byte_array_from_slice(env, &plain)
    } else {
        ptr::null_mut()
    };
    peer.pool.put(wire);
    peer.pool.put(plain);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "system" fn mock_get_array_length(_env: *mut JniEnv, array: JByteArray) -> JSize {
        if array.is_null() {
            return 0;
        }
        let v = &*(array as *const Vec<u8>);
        v.len() as JSize
    }

    unsafe extern "system" fn mock_new_byte_array(_env: *mut JniEnv, len: JSize) -> JByteArray {
        let v = Box::new(vec![0u8; len as usize]);
        Box::into_raw(v) as JByteArray
    }

    unsafe extern "system" fn mock_get_byte_array_region(
        _env: *mut JniEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *mut JByte,
    ) {
        let v = &*(array as *const Vec<u8>);
        ptr::copy_nonoverlapping(
            v.as_ptr().add(start as usize),
            buf as *mut u8,
            len as usize,
        );
    }

    unsafe extern "system" fn mock_set_byte_array_region(
        _env: *mut JniEnv,
        array: JByteArray,
        start: JSize,
        len: JSize,
        buf: *const JByte,
    ) {
        let v = &mut *(array as *mut Vec<u8>);
        ptr::copy_nonoverlapping(
            buf as *const u8,
            v.as_mut_ptr().add(start as usize),
            len as usize,
        );
    }

    fn make_mock_vtable() -> [*const c_void; 234] {
        let mut tbl = [ptr::null(); 234];
        tbl[JNI_GET_ARRAY_LENGTH_IDX] = mock_get_array_length as *const c_void;
        tbl[JNI_NEW_BYTE_ARRAY_IDX] = mock_new_byte_array as *const c_void;
        tbl[JNI_GET_BYTE_ARRAY_REGION_IDX] = mock_get_byte_array_region as *const c_void;
        tbl[JNI_SET_BYTE_ARRAY_REGION_IDX] = mock_set_byte_array_region as *const c_void;
        tbl
    }

    fn to_jbytes(data: &[u8]) -> JByteArray {
        Box::into_raw(Box::new(data.to_vec())) as JByteArray
    }

    unsafe fn free_jbytes(arr: JByteArray) -> Vec<u8> {
        *Box::from_raw(arr as *mut Vec<u8>)
    }

    #[test]
    fn jni_bridge_full_roundtrip_and_zero_drop_rekey() {
        let vtable = make_mock_vtable();
        let mut env_ptr: JniEnv = vtable.as_ptr();
        let env: *mut JniEnv = &mut env_ptr;

        unsafe {
            assert_eq!(
                Java_net_tsotchke_qveil_QVeilNativeTun_nativeAbiVersion(env, ptr::null_mut()),
                0x0002_0002
            );

            let psk1 = to_jbytes(&[0x11u8; 32]);
            let psk2 = to_jbytes(&[0x22u8; 32]);
            let hkey = to_jbytes(&[0x33u8; 32]);
            let bad_key = to_jbytes(&[0x44u8; 16]);

            // Reject wrong-length PSK
            assert_eq!(
                Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerNew(
                    env,
                    ptr::null_mut(),
                    10,
                    20,
                    bad_key,
                    hkey
                ),
                0
            );

            let tx = Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerNew(
                env,
                ptr::null_mut(),
                10,
                20,
                psk1,
                hkey,
            );
            let rx = Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerNew(
                env,
                ptr::null_mut(),
                20,
                10,
                psk1,
                hkey,
            );
            assert!(tx != 0 && rx != 0);

            let pkt_data = vec![0x45u8; 1280];
            let pkt_j = to_jbytes(&pkt_data);
            let wire_j = Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerSeal(
                env,
                ptr::null_mut(),
                tx,
                pkt_j,
            );
            assert!(!wire_j.is_null());

            // Rotate receiver PSK before opening in-flight epoch-1 packet (zero drop!)
            assert_eq!(
                Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerRotatePsk(
                    env,
                    ptr::null_mut(),
                    rx,
                    psk2
                ),
                2
            );

            let plain_j = Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerOpen(
                env,
                ptr::null_mut(),
                rx,
                wire_j,
            );
            assert!(!plain_j.is_null());
            let plain = free_jbytes(plain_j);
            assert_eq!(plain, pkt_data);

            // Replay MUST return null
            let replay_j = Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerOpen(
                env,
                ptr::null_mut(),
                rx,
                wire_j,
            );
            assert!(replay_j.is_null());

            Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerFree(env, ptr::null_mut(), tx);
            Java_net_tsotchke_qveil_QVeilNativeTun_nativePeerFree(env, ptr::null_mut(), rx);

            let _ = free_jbytes(psk1);
            let _ = free_jbytes(psk2);
            let _ = free_jbytes(hkey);
            let _ = free_jbytes(bad_key);
            let _ = free_jbytes(pkt_j);
            let _ = free_jbytes(wire_j);
        }
    }
}
