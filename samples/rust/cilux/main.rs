// SPDX-License-Identifier: GPL-2.0

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};
use kernel::bindings;
use kernel::debugfs::Scope;
use kernel::ffi::{c_char, c_int};
use kernel::prelude::*;
use kernel::str::CStr;
use kernel::sync::{SpinLock, new_spinlock};

mod render;
mod state;

const TRACE_EXEC: u32 = 1 << 0;
const TRACE_EXIT: u32 = 1 << 1;
const TRACE_MODULE: u32 = 1 << 2;
const TRACE_OOM: u32 = 1 << 3;
const SUPPORTED_MASK: u32 = TRACE_EXEC | TRACE_EXIT | TRACE_MODULE | TRACE_OOM;
const INITIAL_MASK: u32 = SUPPORTED_MASK;

static GLOBAL_STATE: AtomicPtr<SpinLock<state::ModuleState>> = AtomicPtr::new(ptr::null_mut());

unsafe extern "C" {
    fn cilux_trace_init() -> c_int;
    fn cilux_trace_exit();
    fn cilux_genl_init() -> c_int;
    fn cilux_genl_exit();
}

module! {
    type: CiluxModule,
    name: "rust_cilux",
    authors: ["OpenAI"],
    description: "Cilux research harness sample module",
    license: "GPL",
}

struct CiluxModule {
    _scope: Pin<KBox<Scope<SpinLock<state::ModuleState>>>>,
}

impl kernel::Module for CiluxModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        let scope = KBox::pin_init(
            Scope::dir(
                new_spinlock!(state::ModuleState::new(SUPPORTED_MASK, INITIAL_MASK)),
                c"cilux",
                |state, dir| render::populate_debugfs(dir, state),
            ),
            GFP_KERNEL,
        )?;

        let state_ptr = (&**scope as *const SpinLock<state::ModuleState>).cast_mut();
        GLOBAL_STATE.store(state_ptr, Ordering::Release);

        let trace_ret = unsafe { cilux_trace_init() };
        if trace_ret != 0 {
            pr_warn!("cilux: trace init unavailable (errno {}), continuing without live trace subscriptions\n", trace_ret);
        }

        let genl_ret = unsafe { cilux_genl_init() };
        if genl_ret != 0 {
            pr_err!("cilux: genl init failed with errno {}\n", genl_ret);
            unsafe { cilux_trace_exit() };
            GLOBAL_STATE.store(ptr::null_mut(), Ordering::Release);
            return Err(Error::from_errno(genl_ret));
        }

        with_state(|state| {
            state.record_module_load(unsafe { bindings::ktime_get() as u64 }, Some(c"rust_cilux"), 0);
        });

        Ok(Self { _scope: scope })
    }
}

impl Drop for CiluxModule {
    fn drop(&mut self) {
        unsafe {
            cilux_genl_exit();
            cilux_trace_exit();
        }
        GLOBAL_STATE.store(ptr::null_mut(), Ordering::Release);
    }
}

fn with_state(f: impl FnOnce(&mut state::ModuleState)) {
    let ptr = GLOBAL_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return;
    }

    let state = unsafe { &*ptr };
    let mut guard = state.lock();
    f(&mut guard);
}

fn get_u32(f: impl FnOnce(&state::ModuleState) -> u32) -> u32 {
    let ptr = GLOBAL_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return 0;
    }

    let state = unsafe { &*ptr };
    let guard = state.lock();
    f(&guard)
}

#[no_mangle]
pub extern "C" fn cilux_rust_set_trace_mask(trace_mask: u32) -> c_int {
    let ptr = GLOBAL_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return -(bindings::ENODEV as c_int);
    }

    let state = unsafe { &*ptr };
    let mut guard = state.lock();
    match guard.set_trace_mask(trace_mask) {
        Ok(()) => 0,
        Err(err) => -err.to_errno(),
    }
}

#[no_mangle]
pub extern "C" fn cilux_rust_get_trace_mask() -> u32 {
    get_u32(|state| state.trace_mask)
}

#[no_mangle]
pub extern "C" fn cilux_rust_get_supported_mask() -> u32 {
    get_u32(|state| state.supported_mask)
}

#[no_mangle]
pub extern "C" fn cilux_rust_get_drop_count() -> u32 {
    get_u32(|state| state.drops)
}

#[no_mangle]
pub extern "C" fn cilux_rust_get_event_count() -> u32 {
    get_u32(|state| state.len as u32)
}

#[no_mangle]
pub extern "C" fn cilux_rust_get_ring_capacity() -> u32 {
    state::EVENT_RING_CAPACITY as u32
}

#[no_mangle]
pub extern "C" fn cilux_rust_clear_events() {
    with_state(|state| state.clear_events());
}

#[no_mangle]
pub unsafe extern "C" fn cilux_rust_emit_exec(
    ts_ns: u64,
    pid: c_int,
    old_pid: c_int,
    comm: *const c_char,
    filename: *const c_char,
) {
    with_state(|state| {
        state.record_exec(
            ts_ns,
            pid,
            old_pid,
            unsafe { cstr_from_ptr(comm) },
            unsafe { cstr_from_ptr(filename) },
        );
    });
}

#[no_mangle]
pub unsafe extern "C" fn cilux_rust_emit_exit(
    ts_ns: u64,
    pid: c_int,
    comm: *const c_char,
    group_dead: bool,
) {
    with_state(|state| {
        state.record_exit(ts_ns, pid, unsafe { cstr_from_ptr(comm) }, group_dead);
    });
}

#[no_mangle]
pub unsafe extern "C" fn cilux_rust_emit_module_load(
    ts_ns: u64,
    name: *const c_char,
    taints: u32,
) {
    with_state(|state| {
        state.record_module_load(ts_ns, unsafe { cstr_from_ptr(name) }, taints);
    });
}

#[no_mangle]
pub unsafe extern "C" fn cilux_rust_emit_module_free(ts_ns: u64, name: *const c_char) {
    with_state(|state| {
        state.record_module_free(ts_ns, unsafe { cstr_from_ptr(name) });
    });
}

#[no_mangle]
#[expect(clippy::too_many_arguments, reason = "C bridge for OOM tracepoint")]
pub unsafe extern "C" fn cilux_rust_emit_oom(
    ts_ns: u64,
    pid: c_int,
    comm: *const c_char,
    uid: u32,
    total_vm_kb: u64,
    anon_rss_kb: u64,
    file_rss_kb: u64,
    shmem_rss_kb: u64,
    pgtables_kb: u64,
    oom_score_adj: c_int,
) {
    with_state(|state| {
        state.record_oom(
            ts_ns,
            pid,
            unsafe { cstr_from_ptr(comm) },
            uid,
            total_vm_kb,
            anon_rss_kb,
            file_rss_kb,
            shmem_rss_kb,
            pgtables_kb,
            oom_score_adj,
        );
    });
}

unsafe fn cstr_from_ptr<'a>(ptr: *const c_char) -> Option<&'a CStr> {
    if ptr.is_null() {
        return None;
    }

    Some(unsafe { CStr::from_char_ptr(ptr) })
}
