//! The system's Bonjour (macOS's mDNSResponder) through `dns_sd.h`, the C API every Apple framework sits on: one
//! registration a gateway holds while it serves, and a bounded browse-then-resolve that a client runs for a couple of
//! seconds. The daemon does the multicast, so nothing here opens a socket of its own, and a second responder never
//! fights the system's for port 5353. libSystem carries the symbols; nothing is linked beyond std.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use std::time::{Duration, Instant};

use crate::nearby::{Advertisement, BrowseError, Browser, Resolved, SERVICE_TYPE};

#[repr(C)]
struct DnsServiceOpaque {
    _private: [u8; 0],
}

type DnsServiceRef = *mut DnsServiceOpaque;
type DnsServiceFlags = u32;
type DnsServiceError = i32;

type RegisterReply = unsafe extern "C" fn(
    DnsServiceRef,
    DnsServiceFlags,
    DnsServiceError,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
type BrowseReply = unsafe extern "C" fn(
    DnsServiceRef,
    DnsServiceFlags,
    u32,
    DnsServiceError,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
type ResolveReply = unsafe extern "C" fn(
    DnsServiceRef,
    DnsServiceFlags,
    u32,
    DnsServiceError,
    *const c_char,
    *const c_char,
    u16,
    u16,
    *const u8,
    *mut c_void,
);

extern "C" {
    fn DNSServiceRegister(
        sd_ref: *mut DnsServiceRef,
        flags: DnsServiceFlags,
        interface_index: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        txt_len: u16,
        txt_record: *const c_void,
        callback: Option<RegisterReply>,
        context: *mut c_void,
    ) -> DnsServiceError;
    fn DNSServiceBrowse(
        sd_ref: *mut DnsServiceRef,
        flags: DnsServiceFlags,
        interface_index: u32,
        regtype: *const c_char,
        domain: *const c_char,
        callback: Option<BrowseReply>,
        context: *mut c_void,
    ) -> DnsServiceError;
    fn DNSServiceResolve(
        sd_ref: *mut DnsServiceRef,
        flags: DnsServiceFlags,
        interface_index: u32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        callback: Option<ResolveReply>,
        context: *mut c_void,
    ) -> DnsServiceError;
    fn DNSServiceRefSockFD(sd_ref: DnsServiceRef) -> c_int;
    fn DNSServiceProcessResult(sd_ref: DnsServiceRef) -> DnsServiceError;
    fn DNSServiceRefDeallocate(sd_ref: DnsServiceRef);
}

/// kDNSServiceFlagsAdd.
const FLAG_ADD: DnsServiceFlags = 0x2;
/// How long the browse waits, once everything found is resolved, for anything more before it answers early.
const SETTLE: Duration = Duration::from_millis(300);
/// One poll's longest wait.
const TICK: Duration = Duration::from_millis(100);

/// Which interfaces a registration or a browse uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    /// Every interface: the home network.
    Any,
    /// This Mac only (kDNSServiceInterfaceIndexLocalOnly): nothing leaves it; the real-Bonjour test's scope.
    LocalOnly,
}

impl Interface {
    fn index(self) -> u32 {
        match self {
            Interface::Any => 0,
            Interface::LocalOnly => u32::MAX,
        }
    }
}

/// A registration: the record is served while this is held, and withdrawn when it is dropped.
pub struct Registration {
    sd: DnsServiceRef,
}

// SAFETY: a DNSServiceRef is a handle the daemon's client library owns; this type only ever deallocates it, once, in
// Drop, from whichever thread holds it.
unsafe impl Send for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: `sd` came from a successful DNSServiceRegister and is deallocated exactly once, here.
        unsafe { DNSServiceRefDeallocate(self.sd) }
    }
}

/// Register `ad` with the system's Bonjour. Bonjour renames the instance (`Vulpine gateway (2)`) on a clash.
pub fn register(ad: &Advertisement, interface: Interface) -> Result<Registration, BrowseError> {
    let name =
        CString::new(ad.instance.as_str()).map_err(|_interior_nul| BrowseError::System(-65540))?;
    let regtype =
        CString::new(SERVICE_TYPE).map_err(|_interior_nul| BrowseError::System(-65540))?;
    let rdata = ad.txt.to_rdata();
    let txt_len = u16::try_from(rdata.len()).map_err(|_too_long| BrowseError::System(-65540))?;
    let mut sd: DnsServiceRef = ptr::null_mut();
    // SAFETY: every pointer is valid for the call (the CStrings and the rdata outlive it); a NULL callback is allowed
    // (dns_sd.h: the client is then not told of renames or asynchronous failures); the daemon copies what it needs.
    let error = unsafe {
        DNSServiceRegister(
            &mut sd,
            0,
            interface.index(),
            name.as_ptr(),
            regtype.as_ptr(),
            ptr::null(),
            ptr::null(),
            ad.port.to_be(),
            txt_len,
            rdata.as_ptr().cast(),
            None,
            ptr::null_mut(),
        )
    };
    if error != 0 || sd.is_null() {
        return Err(BrowseError::System(error));
    }
    Ok(Registration { sd })
}

#[derive(Default)]
struct BrowseState {
    /// (instance, regtype, domain, interface index) as the browse named them.
    found: Vec<(CString, CString, CString, u32)>,
    resolved: Vec<Resolved>,
    error: Option<DnsServiceError>,
}

struct ResolveContext {
    state: *mut BrowseState,
    instance: String,
    done: bool,
}

fn owned(text: *const c_char) -> Option<CString> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the daemon's library passes NUL-terminated strings valid for the callback's duration.
    Some(unsafe { CStr::from_ptr(text) }.to_owned())
}

unsafe extern "C" fn on_browse(
    _sd: DnsServiceRef,
    flags: DnsServiceFlags,
    interface_index: u32,
    error: DnsServiceError,
    name: *const c_char,
    regtype: *const c_char,
    domain: *const c_char,
    context: *mut c_void,
) {
    // SAFETY: `context` is the BrowseState pointer `browse` passed, alive until after its last DNSServiceProcessResult.
    let state = unsafe { &mut *context.cast::<BrowseState>() };
    if error != 0 {
        state.error = Some(error);
        return;
    }
    let (Some(name), Some(regtype), Some(domain)) = (owned(name), owned(regtype), owned(domain))
    else {
        return;
    };
    const MAX_FOUND: usize = crate::nearby::NEARBY_MAX * 2;
    if flags & FLAG_ADD != 0 {
        if state.found.len() < MAX_FOUND
            && !state
                .found
                .iter()
                .any(|f| f.0 == name && f.3 == interface_index)
        {
            state.found.push((name, regtype, domain, interface_index));
        }
    } else {
        let instance = name.to_string_lossy().into_owned();
        state.resolved.retain(|r| r.instance != instance);
    }
}

unsafe extern "C" fn on_resolve(
    _sd: DnsServiceRef,
    _flags: DnsServiceFlags,
    _interface_index: u32,
    error: DnsServiceError,
    _fullname: *const c_char,
    host: *const c_char,
    port: u16,
    txt_len: u16,
    txt: *const u8,
    context: *mut c_void,
) {
    // SAFETY: `context` is a ResolveContext `browse` keeps boxed until after its resolve is deallocated.
    let ctx = unsafe { &mut *context.cast::<ResolveContext>() };
    ctx.done = true;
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
        instance: ctx.instance.clone(),
        host: owned(host)
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_default(),
        port: u16::from_be(port),
        txt: crate::txt::parse_rdata(rdata),
    };
    // SAFETY: the BrowseState outlives every resolve (see `browse`); callbacks run one at a time on this thread.
    let state = unsafe { &mut *ctx.state };
    if !state
        .resolved
        .iter()
        .any(|r| r.instance == resolved.instance)
    {
        state.resolved.push(resolved);
    }
}

/// Browse `_vulpine._tcp` on `interface` for at most `window`, resolving each instance found.
pub fn browse(window: Duration, interface: Interface) -> Result<Vec<Resolved>, BrowseError> {
    let regtype =
        CString::new(SERVICE_TYPE).map_err(|_interior_nul| BrowseError::System(-65540))?;
    let state: *mut BrowseState = Box::into_raw(Box::default());
    let mut browse_ref: DnsServiceRef = ptr::null_mut();
    // SAFETY: valid pointers for the call; `state` stays alive (reclaimed below) past the browse's deallocation.
    let error = unsafe {
        DNSServiceBrowse(
            &mut browse_ref,
            0,
            interface.index(),
            regtype.as_ptr(),
            ptr::null(),
            Some(on_browse),
            state.cast(),
        )
    };
    if error != 0 || browse_ref.is_null() {
        // SAFETY: nothing else holds `state` (the browse never started).
        drop(unsafe { Box::from_raw(state) });
        return Err(BrowseError::System(error));
    }
    let mut resolves: Vec<(DnsServiceRef, Box<ResolveContext>)> = Vec::new();
    let mut started = 0usize;
    let bounded_window = window.min(Duration::from_secs(3600));
    let deadline = Instant::now()
        .checked_add(bounded_window)
        .unwrap_or_else(Instant::now);
    let mut last_event = Instant::now();
    loop {
        let now = Instant::now();
        // SAFETY: between callbacks only this loop touches `state`.
        let st = unsafe { &mut *state };
        if now >= deadline || st.error.is_some() {
            break;
        }
        // Reclaim finished resolve FDs immediately so we never exhaust RLIMIT_NOFILE.
        resolves.retain(|(resolve_ref, ctx)| {
            if ctx.done {
                // SAFETY: each finished resolve ref is deallocated once before its ctx is dropped.
                unsafe { DNSServiceRefDeallocate(*resolve_ref) };
                false
            } else {
                true
            }
        });
        while started < st.found.len() {
            let (name, regtype, domain, index) = &st.found[started];
            started += 1;
            let mut ctx = Box::new(ResolveContext {
                state,
                instance: name.to_string_lossy().into_owned(),
                done: false,
            });
            let mut resolve_ref: DnsServiceRef = ptr::null_mut();
            let ctx_ptr: *mut ResolveContext = &mut *ctx;
            // SAFETY: valid pointers for the call; `ctx` is kept boxed in `resolves` until this ref is deallocated.
            let error = unsafe {
                DNSServiceResolve(
                    &mut resolve_ref,
                    0,
                    *index,
                    name.as_ptr(),
                    regtype.as_ptr(),
                    domain.as_ptr(),
                    Some(on_resolve),
                    ctx_ptr.cast(),
                )
            };
            if error == 0 && !resolve_ref.is_null() {
                resolves.push((resolve_ref, ctx));
            }
        }
        let all_done = started > 0 && resolves.is_empty();
        if all_done && now.duration_since(last_event) >= SETTLE {
            break;
        }
        let mut refs: Vec<DnsServiceRef> = vec![browse_ref];
        refs.extend(resolves.iter().map(|(r, _)| *r));
        let mut fds: Vec<libc::pollfd> = refs
            .iter()
            .map(|r| libc::pollfd {
                // SAFETY: each ref is live (deallocated only after this loop).
                fd: unsafe { DNSServiceRefSockFD(*r) },
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let wait = TICK.min(deadline.saturating_duration_since(now));
        let wait_ms = c_int::try_from(wait.as_millis()).unwrap_or(c_int::MAX);
        let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
        // SAFETY: `fds` is a valid array of `nfds` pollfd structs for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, wait_ms) };
        if ready > 0 {
            for (idx, (fd, sd)) in fds.iter().zip(&refs).enumerate() {
                if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
                    && fd.revents & libc::POLLIN == 0
                {
                    if idx == 0 {
                        st.error = Some(-65563);
                    } else if let Some((_, ctx)) = resolves.get_mut(idx - 1) {
                        ctx.done = true;
                    }
                    continue;
                }
                if fd.revents & libc::POLLIN != 0 {
                    // SAFETY: the ref is live; its callback runs here, on this thread, against live contexts.
                    let rc = unsafe { DNSServiceProcessResult(*sd) };
                    if rc != 0 {
                        if idx == 0 {
                            st.error = Some(rc);
                        } else if let Some((_, ctx)) = resolves.get_mut(idx - 1) {
                            ctx.done = true;
                        }
                    } else {
                        last_event = Instant::now();
                    }
                }
            }
        }
    }
    for (resolve_ref, _ctx) in &resolves {
        // SAFETY: each resolve ref is deallocated once, before its context box is dropped below.
        unsafe { DNSServiceRefDeallocate(*resolve_ref) };
    }
    drop(resolves);
    // SAFETY: deallocated once, before `state` is reclaimed.
    unsafe { DNSServiceRefDeallocate(browse_ref) };
    // SAFETY: every callback that could see `state` is gone with its ref.
    let state = unsafe { Box::from_raw(state) };
    match state.error {
        Some(error) if state.resolved.is_empty() => Err(BrowseError::System(error)),
        _ => Ok(state.resolved),
    }
}

/// The system's Bonjour as a [`Browser`].
#[derive(Debug, Clone, Copy)]
pub struct SystemBrowser {
    pub interface: Interface,
}

impl Default for SystemBrowser {
    fn default() -> Self {
        Self {
            interface: Interface::Any,
        }
    }
}

impl Browser for SystemBrowser {
    fn browse(&self, window: Duration) -> Result<Vec<Resolved>, BrowseError> {
        browse(window, self.interface)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nearby::nearby;
    use crate::txt::ServiceTxt;

    /// The real daemon, on this Mac only: a registration is browsed and resolved within 2 s, and gone once dropped.
    /// Ignored by default (it needs a running mDNSResponder, which a sandboxed runner may not reach); run with
    /// `cargo test -p reach_nearby -- --ignored`.
    #[test]
    #[ignore = "needs the system's mDNSResponder"]
    fn the_system_bonjour_lists_a_local_only_registration() {
        let txt = ServiceTxt {
            gateway_id: "testtest23".into(),
            protocol_version: 5,
            pairing: false,
        };
        let mut ad = Advertisement::gateway(18781, &txt).unwrap();
        ad.instance = "Vulpine gateway test".into();
        let held = register(&ad, Interface::LocalOnly).expect("register");
        let browser = SystemBrowser {
            interface: Interface::LocalOnly,
        };
        let started = Instant::now();
        let rows = nearby(&browser, Duration::from_secs(2), 5).expect("browse");
        assert!(started.elapsed() <= Duration::from_millis(2_300));
        assert!(
            rows.iter()
                .any(|r| r.gateway_id == "testtest23" && r.port == 18781),
            "{rows:?}"
        );
        drop(held);
        std::thread::sleep(Duration::from_millis(300));
        let rows = nearby(&browser, Duration::from_millis(800), 5).expect("browse");
        assert!(
            !rows.iter().any(|r| r.gateway_id == "testtest23"),
            "{rows:?}"
        );
    }
}
