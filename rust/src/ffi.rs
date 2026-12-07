//! Thin C-ABI bridge for Apple Silicon `NEPacketTunnelProvider` backed by Lean-generated `verified_core`.

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use anyhow::{bail, Result};
use bytes::Bytes;
use tokio::runtime::Runtime;
use zeroize::Zeroize;

use crate::verified_core::MAX_TUNNEL_MTU;
use crate::{connect_client, mint_identity, send_ip_packet, validate_client_egress, validate_server_downstream, ClientConfig};

pub type PacketCallback = Option<extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize)>;
pub type EventCallback = Option<extern "C" fn(ctx: *mut c_void)>;

struct CtxGuard { ptr: *mut c_void, release: extern "C" fn(*mut c_void) }
unsafe impl Send for CtxGuard {}
unsafe impl Sync for CtxGuard {}
impl Drop for CtxGuard { fn drop(&mut self) { (self.release)(self.ptr); } }

pub struct JpTunnelHandle {
    rt: Runtime,
    conn: quinn::Connection,
    assigned_ip: Ipv4Addr,
    pinned_profile_json: std::sync::Mutex<Option<zeroize::Zeroizing<String>>>,
    _endpoint: quinn::Endpoint,
}

#[inline]
fn valid_send_args(handle: *mut JpTunnelHandle, data: *const u8, len: usize) -> bool {
    !handle.is_null() && !data.is_null() && len > 0 && len <= MAX_TUNNEL_MTU
}

unsafe fn start_inner(
    cfg_ptr: *const c_char, on_pkt: extern "C" fn(*mut c_void, *const u8, usize),
    on_disc: extern "C" fn(*mut c_void), guard: CtxGuard, out_ip: *mut u8, out_mtu: *mut u16,
) -> Result<*mut JpTunnelHandle> {
    if cfg_ptr.is_null() || out_ip.is_null() || out_mtu.is_null() { bail!("null arg"); }
    let cfg: ClientConfig = serde_json::from_str(CStr::from_ptr(cfg_ptr).to_str()?)?;
    let rt = Runtime::new()?;
    let (endpoint, conn, session) = rt.block_on(connect_client(&cfg))?;

    std::ptr::copy_nonoverlapping(session.assigned_vpn_ip.octets().as_ptr(), out_ip, 4);
    *out_mtu = session.mtu;

    let rx_conn = conn.clone();
    let assigned_ip = session.assigned_vpn_ip;
    rt.spawn(async move {
        let _guard = guard;
        while let Ok(pkt) = rx_conn.read_datagram().await {
            if validate_server_downstream(&pkt, assigned_ip).is_some() {
                on_pkt(_guard.ptr, pkt.as_ptr(), pkt.len());
            }
        }
        on_disc(_guard.ptr);
    });

    let pinned_profile_json = if cfg.pinned_server_cert_sha512_hex.is_none() {
        let mut updated = cfg.clone();
        updated.server_addr = format!("REPLACE_WITH_DROPLET_IP:{}", crate::verified_core::VPN_PORT);
        updated.pinned_server_cert_sha512_hex = Some(session.server_cert_sha512_hex.clone());
        updated.pinned_server_mldsa87_pub_hex = Some(session.server_mldsa87_pub_hex.clone());
        Some(zeroize::Zeroizing::new(serde_json::to_string_pretty(&updated)?))
    } else {
        None
    };

    Ok(Box::into_raw(Box::new(JpTunnelHandle {
        rt, conn, assigned_ip, pinned_profile_json: std::sync::Mutex::new(pinned_profile_json), _endpoint: endpoint,
    })))
}

#[no_mangle]
pub unsafe extern "C" fn jp_tunnel_start(
    config_json_utf8: *const c_char, on_downstream_packet: PacketCallback,
    on_disconnected: EventCallback, on_release_ctx: EventCallback,
    user_ctx: *mut c_void, out_ipv4_4bytes: *mut u8, out_mtu: *mut u16,
    out_err_utf8: *mut *mut c_char,
) -> *mut JpTunnelHandle {
    if !out_err_utf8.is_null() { *out_err_utf8 = std::ptr::null_mut(); }
    let write_err = |msg: &str| {
        if !out_err_utf8.is_null() {
            if let Ok(c) = CString::new(msg.replace('\0', " ")) {
                *out_err_utf8 = c.into_raw();
            }
        }
    };
    let Some(rel) = on_release_ctx else { write_err("missing release callback"); return std::ptr::null_mut(); };
    let guard = CtxGuard { ptr: user_ctx, release: rel };
    match catch_unwind(AssertUnwindSafe(move || {
        let (Some(on_pkt), Some(on_disc)) = (on_downstream_packet, on_disconnected) else {
            bail!("missing packet/disconnect callback");
        };
        start_inner(config_json_utf8, on_pkt, on_disc, guard, out_ipv4_4bytes, out_mtu)
    })) {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => { write_err(&format!("{e:#}")); std::ptr::null_mut() }
        Err(_) => { write_err("panic in jp_tunnel_start"); std::ptr::null_mut() }
    }
}

#[no_mangle]
pub unsafe extern "C" fn jp_tunnel_send_packet(handle: *mut JpTunnelHandle, data: *const u8, len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if !valid_send_args(handle, data, len) { return -1; }
        let pkt = slice::from_raw_parts(data, len);
        if validate_client_egress(pkt, (*handle).assigned_ip).is_none() { return -1; }
        if send_ip_packet(&(*handle).conn, Bytes::copy_from_slice(pkt)).is_ok() { 0 } else { -1 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn jp_tunnel_take_pinned_profile(handle: *mut JpTunnelHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() { return std::ptr::null_mut(); }
        let Ok(mut slot) = (*handle).pinned_profile_json.lock() else { return std::ptr::null_mut(); };
        let Some(json) = slot.take() else { return std::ptr::null_mut(); };
        CString::new(json.as_str()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn jp_tunnel_stop(handle: *mut JpTunnelHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() { return; }
        let boxed = Box::from_raw(handle);
        boxed.conn.close(0u32.into(), b"disconnect");
        boxed.rt.shutdown_timeout(std::time::Duration::from_secs(2));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn jp_mint_identity(
    peer_name_utf8: *const c_char,
    release_url_utf8: *const c_char,
    release_sha512_utf8: *const c_char,
    out_client_json: *mut *mut c_char,
    out_cloud_init_yaml: *mut *mut c_char,
) -> i32 {
    if !out_client_json.is_null() { *out_client_json = std::ptr::null_mut(); }
    if !out_cloud_init_yaml.is_null() { *out_cloud_init_yaml = std::ptr::null_mut(); }
    catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        if peer_name_utf8.is_null() || release_url_utf8.is_null() || release_sha512_utf8.is_null()
            || out_client_json.is_null() || out_cloud_init_yaml.is_null()
        {
            bail!("null arg");
        }
        let peer = CStr::from_ptr(peer_name_utf8).to_str()?;
        let url = CStr::from_ptr(release_url_utf8).to_str()?;
        let sha = CStr::from_ptr(release_sha512_utf8).to_str()?;
        let (cli, ci) = mint_identity(peer, url, sha)?;
        let c_cli = CString::new(cli.as_str())?;
        let c_ci = CString::new(ci.as_str())?;
        *out_client_json = c_cli.into_raw();
        *out_cloud_init_yaml = c_ci.into_raw();
        Ok(())
    }))
    .ok()
    .and_then(Result::ok)
    .map_or(-1, |_| 0)
}

#[no_mangle]
pub unsafe extern "C" fn jp_free_string(s: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !s.is_null() {
            let mut bytes = CString::from_raw(s).into_bytes_with_nul();
            bytes.zeroize();
        }
    }));
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    #[kani::proof]
    fn kani_ffi_send_guards() {
        let len: usize = kani::any();
        let data = [0u8; 4];
        let fake = 0x1000usize as *mut JpTunnelHandle;
        assert!(!valid_send_args(std::ptr::null_mut(), data.as_ptr(), len));
        assert!(!valid_send_args(fake, std::ptr::null(), len));
        assert_eq!(valid_send_args(fake, data.as_ptr(), len), len > 0 && len <= MAX_TUNNEL_MTU);
    }
}
