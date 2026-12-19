//! The system's DNS-SD responder (mDNSResponder on macOS and iOS) through `dns_sd.h`, the C API every Apple
//! framework sits on. libSystem carries the symbols, so nothing is linked beyond std and libc.
//!
//! One registration is held while a helper serves; a browse resolves each instance it is told of and hands it over
//! as soon as it is resolved. Every callback runs on the browsing thread, inside `DNSServiceProcessResult`.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{parse_rdata, DnsSdError, Interface, Record, Resolved, SERVICE_TYPE};

#[repr(C)]
struct Opaque {
    _private: [u8; 0],
}

type ServiceRef = *mut Opaque;
type Flags = u32;
type ErrorCode = i32;

type BrowseReply = unsafe extern "C" fn(
    ServiceRef,
    Flags,
    u32,
    ErrorCode,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
type ResolveReply = unsafe extern "C" fn(
    ServiceRef,
    Flags,
    u32,
    ErrorCode,
    *const c_char,
    *const c_char,
    u16,
    u16,
    *const u8,
    *mut c_void,
);

extern "C" {
    fn DNSServiceRegister(
        sd_ref: *mut ServiceRef,
        flags: Flags,
        interface_index: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        txt_len: u16,
        txt_record: *const c_void,
        callback: *const c_void,
        context: *mut c_void,
    ) -> ErrorCode;
    fn DNSServiceBrowse(
        sd_ref: *mut ServiceRef,
        flags: Flags,
        interface_index: u32,
        regtype: *const c_char,
        domain: *const c_char,
        callback: Option<BrowseReply>,
        context: *mut c_void,
    ) -> ErrorCode;
    fn DNSServiceResolve(
        sd_ref: *mut ServiceRef,
        flags: Flags,
        interface_index: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        callback: Option<ResolveReply>,
        context: *mut c_void,
    ) -> ErrorCode;
    fn DNSServiceRefSockFD(sd_ref: ServiceRef) -> c_int;
    fn DNSServiceProcessResult(sd_ref: ServiceRef) -> ErrorCode;
    fn DNSServiceRefDeallocate(sd_ref: ServiceRef);
}

/// kDNSServiceFlagsAdd.
const FLAG_ADD: Flags = 0x2;
/// kDNSServiceErr_BadParam.
const BAD_PARAM: ErrorCode = -65540;
/// One poll's longest wait: how soon a dropped browse is noticed.
const TICK: Duration = Duration::from_millis(100);

fn index(interface: Interface) -> u32 {
    match interface {
        Interface::Any => 0,
        // kDNSServiceInterfaceIndexLocalOnly
        Interface::LocalOnly => u32::MAX,
    }
}

/// A registration: the record is served while this is held.
pub(crate) struct Registration {
    sd: ServiceRef,
}

// SAFETY: a DNSServiceRef is a handle the responder's client library owns; this type only ever deallocates it,
// once, in Drop, from whichever thread holds it.
unsafe impl Send for Registration {}
// SAFETY: no method takes `&self`; a shared reference can do nothing with the handle.
unsafe impl Sync for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: `sd` came from a successful DNSServiceRegister and is deallocated exactly once, here.
        unsafe { DNSServiceRefDeallocate(self.sd) }
    }
}

pub(crate) fn register(record: &Record, interface: Interface) -> Result<Registration, DnsSdError> {
    let name = CString::new(record.instance.as_str()).map_err(|_| DnsSdError::System(BAD_PARAM))?;
    let regtype = CString::new(SERVICE_TYPE).map_err(|_| DnsSdError::System(BAD_PARAM))?;
    let rdata = record.rdata();
    let txt_len = u16::try_from(rdata.len()).map_err(|_| DnsSdError::System(BAD_PARAM))?;
    let mut sd: ServiceRef = ptr::null_mut();
    // SAFETY: every pointer is valid for the call (the CStrings and the rdata outlive it); a NULL callback is
    // allowed (dns_sd.h: the client is then not told of renames); the responder copies what it needs.
    let error = unsafe {
        DNSServiceRegister(
            &mut sd,
            0,
            index(interface),
            name.as_ptr(),
            regtype.as_ptr(),
            ptr::null(),
            ptr::null(),
            record.port.to_be(),
            txt_len,
            rdata.as_ptr().cast(),
            ptr::null(),
            ptr::null_mut(),
        )
    };
    if error != 0 || sd.is_null() {
        return Err(DnsSdError::System(error));
    }
    Ok(Registration { sd })
}

#[derive(Default)]
struct State {
    /// (instance, regtype, domain, interface index) as the browse named them.
    named: Vec<(CString, CString, CString, u32)>,
    resolved: Vec<Resolved>,
    error: Option<ErrorCode>,
}

struct Resolving {
    state: *mut State,
    instance: String,
    done: bool,
}

fn owned(text: *const c_char) -> Option<CString> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the responder's library passes NUL-terminated strings valid for the callback's duration.
    Some(unsafe { CStr::from_ptr(text) }.to_owned())
}

unsafe extern "C" fn on_browse(
    _sd: ServiceRef,
    flags: Flags,
    interface_index: u32,
    error: ErrorCode,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    context: *mut c_void,
) {
    // SAFETY: `context` is the State `browse` boxed, alive until after its last DNSServiceProcessResult.
    let state = unsafe { &mut *context.cast::<State>() };
    if error != 0 {
        state.error = Some(error);
        return;
    }
    if flags & FLAG_ADD == 0 {
        return;
    }
    let (Some(name), Some(regtype), Some(domain)) = (owned(name), owned(regtype), owned(domain))
    else {
        return;
    };
    if state.named.len() < crate::FOUND_MAX
        && !state
            .named
            .iter()
            .any(|n| n.0 == name && n.3 == interface_index)
    {
        state.named.push((name, regtype, domain, interface_index));
    }
}

unsafe extern "C" fn on_resolve(
    _sd: ServiceRef,
    _flags: Flags,
    _interface_index: u32,
    error: ErrorCode,
    _fullname: *const c_char,
    host: *const c_char,
    port: u16,
    txt_len: u16,
    txt: *const u8,
    context: *mut c_void,
) {
    // SAFETY: `context` is a Resolving `browse` keeps boxed until after its resolve is deallocated.
    let resolving = unsafe { &mut *context.cast::<Resolving>() };
    resolving.done = true;
    if error != 0 {
        return;
    }
    let rdata = if txt.is_null() {
        &[][..]
    } else {
        // SAFETY: the library passes `txt_len` readable bytes at `txt` for the callback's duration.
        unsafe { std::slice::from_raw_parts(txt, usize::from(txt_len)) }
    };
    let resolved = Resolved {
        instance: resolving.instance.clone(),
        host: owned(host)
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_default(),
        port: u16::from_be(port),
        txt: parse_rdata(rdata),
    };
    // SAFETY: the State outlives every resolve (see `browse`); callbacks run one at a time on this thread.
    unsafe { &mut *resolving.state }.resolved.push(resolved);
}

pub(crate) fn browse_deadline(now: Instant, window: Duration) -> Option<Instant> {
    now.checked_add(window)
}

pub(crate) fn poll_wait(now: Instant, deadline: Option<Instant>) -> Duration {
    deadline.map_or(TICK, |d| TICK.min(d.saturating_duration_since(now)))
}

/// Browse [`SERVICE_TYPE`] on `interface` for at most `window`, or until `stop` is set, handing each instance to
/// `found` once, as it is resolved.
pub(crate) fn browse(
    interface: Interface,
    window: Duration,
    stop: &AtomicBool,
    mut found: impl FnMut(Resolved),
) -> Result<(), DnsSdError> {
    let regtype = CString::new(SERVICE_TYPE).map_err(|_| DnsSdError::System(BAD_PARAM))?;
    let state: *mut State = Box::into_raw(Box::default());
    let mut browse_ref: ServiceRef = ptr::null_mut();
    // SAFETY: valid pointers for the call; `state` stays alive (reclaimed below) past the browse's deallocation.
    let error = unsafe {
        DNSServiceBrowse(
            &mut browse_ref,
            0,
            index(interface),
            regtype.as_ptr(),
            ptr::null(),
            Some(on_browse),
            state.cast(),
        )
    };
    if error != 0 || browse_ref.is_null() {
        // SAFETY: nothing else holds `state` (the browse never started).
        drop(unsafe { Box::from_raw(state) });
        return Err(DnsSdError::System(error));
    }
    let mut resolves: Vec<(ServiceRef, Box<Resolving>)> = Vec::new();
    let mut started = 0usize;
    let mut told: Vec<Resolved> = Vec::new();
    let deadline = browse_deadline(Instant::now(), window);
    let failed = loop {
        let now = Instant::now();
        // SAFETY: between callbacks only this loop touches `state`.
        let st = unsafe { &mut *state };
        for resolved in st.resolved.drain(..) {
            if !told.contains(&resolved) && told.len() < crate::FOUND_MAX.saturating_mul(4) {
                told.push(resolved.clone());
                found(resolved);
            }
        }
        if let Some(error) = st.error {
            break Some(error);
        }
        if deadline.is_some_and(|d| now >= d) || stop.load(Ordering::Relaxed) {
            break None;
        }
        while started < st.named.len() {
            let (name, regtype, domain, interface_index) = &st.named[started];
            started += 1;
            let mut resolving = Box::new(Resolving {
                state,
                instance: name.to_string_lossy().into_owned(),
                done: false,
            });
            let mut resolve_ref: ServiceRef = ptr::null_mut();
            let context: *mut Resolving = &mut *resolving;
            // SAFETY: valid pointers for the call; `resolving` stays boxed in `resolves` until its ref is
            // deallocated.
            let error = unsafe {
                DNSServiceResolve(
                    &mut resolve_ref,
                    0,
                    *interface_index,
                    name.as_ptr(),
                    regtype.as_ptr(),
                    domain.as_ptr(),
                    Some(on_resolve),
                    context.cast(),
                )
            };
            if error == 0 && !resolve_ref.is_null() {
                resolves.push((resolve_ref, resolving));
            }
        }
        let refs: Vec<ServiceRef> = std::iter::once(browse_ref)
            .chain(resolves.iter().filter(|(_, r)| !r.done).map(|(sd, _)| *sd))
            .collect();
        let mut fds: Vec<libc::pollfd> = refs
            .iter()
            .map(|sd| libc::pollfd {
                // SAFETY: each ref is live (deallocated only after this loop).
                fd: unsafe { DNSServiceRefSockFD(*sd) },
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let wait = poll_wait(now, deadline);
        let wait_ms = if !wait.is_zero() && wait.as_millis() == 0 {
            1
        } else {
            c_int::try_from(wait.as_millis()).unwrap_or(c_int::MAX)
        };
        let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
        // SAFETY: `fds` is a valid array of `nfds` pollfd structs for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, wait_ms) };
        if ready < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) {
                continue;
            }
            break Some(err.unwrap_or(BAD_PARAM));
        }
        if ready > 0 {
            let mut fatal = None;
            for (fd, sd) in fds.iter().zip(&refs) {
                let bad_revents =
                    fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0;
                if bad_revents || fd.revents & libc::POLLIN != 0 {
                    // SAFETY: the ref is live; its callback runs here, on this thread, against live contexts.
                    let processed = unsafe { DNSServiceProcessResult(*sd) };
                    if processed != 0 || bad_revents {
                        if *sd == browse_ref {
                            fatal = Some(if processed != 0 { processed } else { BAD_PARAM });
                            break;
                        }
                        if let Some((_, resolving)) =
                            resolves.iter_mut().find(|(res_sd, _)| res_sd == sd)
                        {
                            resolving.done = true;
                        }
                    }
                }
            }
            if let Some(err) = fatal {
                break Some(err);
            }
        }
    };
    for (resolve_ref, _resolving) in &resolves {
        // SAFETY: each resolve ref is deallocated once, before its context box is dropped below.
        unsafe { DNSServiceRefDeallocate(*resolve_ref) };
    }
    drop(resolves);
    // SAFETY: deallocated once, before `state` is reclaimed.
    unsafe { DNSServiceRefDeallocate(browse_ref) };
    // SAFETY: every callback that could see `state` is gone with its ref.
    drop(unsafe { Box::from_raw(state) });
    match failed {
        Some(error) => Err(DnsSdError::System(error)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browse_deadline_and_poll_wait_saturate_without_panic_at_duration_max() {
        let now = Instant::now();
        assert!(browse_deadline(now, Duration::MAX).is_none());
        assert_eq!(poll_wait(now, None), TICK);
        let zero = browse_deadline(now, Duration::ZERO).expect("zero deadline");
        assert_eq!(poll_wait(now, Some(zero)), Duration::ZERO);
        let mut seed = 0x51a7_d00d_cafe_u64;
        for _ in 0..256 {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let r = z ^ (z >> 31);
            let window = match r % 5 {
                0 => Duration::ZERO,
                1 => Duration::MAX,
                2 => Duration::from_secs(u64::MAX / 2),
                3 => Duration::from_millis(r % 500),
                _ => Duration::from_nanos(r),
            };
            let deadline = browse_deadline(now, window);
            let wait = poll_wait(now, deadline);
            assert!(wait <= TICK);
        }
    }
}
