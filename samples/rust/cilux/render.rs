// SPDX-License-Identifier: GPL-2.0

use crate::state::{EventKind, EventPayload, ModuleState};
use kernel::debugfs::ScopedDir;
use kernel::fmt;
use kernel::str::BStr;
use kernel::sync::SpinLock;

fn trim(bytes: &[u8], len: usize) -> &[u8] {
    &bytes[..core::cmp::min(bytes.len(), len)]
}

fn write_json_bytes(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    write!(f, "\"")?;
    for byte in bytes {
        match *byte {
            b'"' => write!(f, "\\\"")?,
            b'\\' => write!(f, "\\\\")?,
            b'\n' => write!(f, "\\n")?,
            b'\r' => write!(f, "\\r")?,
            b'\t' => write!(f, "\\t")?,
            0x20..=0x7e => write!(f, "{}", *byte as char)?,
            _ => write!(f, "\\u{:04x}", *byte as u16)?,
        }
    }
    write!(f, "\"")
}

fn mask_names(mask: u32) -> [&'static str; 4] {
    let mut out = [""; 4];
    let mut idx = 0;
    for (bit, name) in [
        (crate::TRACE_EXEC, "sched_process_exec"),
        (crate::TRACE_EXIT, "sched_process_exit"),
        (crate::TRACE_MODULE, "module"),
        (crate::TRACE_OOM, "mark_victim"),
    ] {
        if mask & bit != 0 {
            out[idx] = name;
            idx += 1;
        }
    }
    out
}

pub fn populate_debugfs<'a, 'b>(dir: &'b ScopedDir<'a, 'b>, state: &'a SpinLock<ModuleState>) {
    dir.read_callback_file(c"caps.json", state, &render_caps_json);
    dir.read_callback_file(c"state.json", state, &render_state_json);
    dir.read_callback_file(c"events.ndjson", state, &render_events_ndjson);
}

fn render_caps_json(state: &SpinLock<ModuleState>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let state = state.lock();
    write!(
        f,
        "{{\"version\":1,\"genl\":{{\"family\":\"cilux\",\"version\":1}},\"ring_capacity\":{},\"supported\":{{\"sched_process_exec\":{},\"sched_process_exit\":{},\"module\":{},\"mark_victim\":{}}},\"trace_mask_bits\":{{\"sched_process_exec\":{},\"sched_process_exit\":{},\"module\":{},\"mark_victim\":{}}}}}\n",
        crate::state::EVENT_RING_CAPACITY,
        state.supported_mask & crate::TRACE_EXEC != 0,
        state.supported_mask & crate::TRACE_EXIT != 0,
        state.supported_mask & crate::TRACE_MODULE != 0,
        state.supported_mask & crate::TRACE_OOM != 0,
        crate::TRACE_EXEC,
        crate::TRACE_EXIT,
        crate::TRACE_MODULE,
        crate::TRACE_OOM,
    )
}

fn render_state_json(state: &SpinLock<ModuleState>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let state = state.lock();
    let names = mask_names(state.trace_mask);

    write!(
        f,
        "{{\"trace_mask\":{},\"trace_mask_names\":[",
        state.trace_mask
    )?;
    for (idx, name) in names.into_iter().filter(|name| !name.is_empty()).enumerate() {
        if idx > 0 {
            write!(f, ",")?;
        }
        write!(f, "\"{name}\"")?;
    }
    write!(
        f,
        "],\"supported_mask\":{},\"drops\":{},\"event_count\":{},\"sequence\":{},\"ring_capacity\":{}}}\n",
        state.supported_mask,
        state.drops,
        state.len,
        state.sequence,
        crate::state::EVENT_RING_CAPACITY
    )
}

fn render_events_ndjson(state: &SpinLock<ModuleState>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let state = state.lock();
    for idx in state.iter_indices() {
        let event = state.ring[idx];
        write!(
            f,
            "{{\"ts_ns\":{},\"kind\":\"{}\",\"pid\":{},\"comm\":",
            event.ts_ns,
            event.kind.as_str(),
            event.pid
        )?;
        write_json_bytes(f, trim(&event.comm, event.comm_len as usize))?;

        match event.payload {
            EventPayload::None => {}
            EventPayload::Exit { group_dead } => {
                write!(f, ",\"payload\":{{\"group_dead\":{group_dead}}}")?;
            }
            EventPayload::Exec(payload) => {
                write!(
                    f,
                    ",\"payload\":{{\"old_pid\":{},\"filename\":",
                    payload.old_pid
                )?;
                write_json_bytes(f, trim(&payload.filename, payload.filename_len as usize))?;
                write!(f, "}}")?;
            }
            EventPayload::Module(payload) => {
                write!(f, ",\"payload\":{{\"name\":")?;
                write_json_bytes(f, trim(&payload.name, payload.name_len as usize))?;
                if event.kind == EventKind::ModuleLoad {
                    write!(f, ",\"taints\":{}", payload.taints)?;
                }
                write!(f, "}}")?;
            }
            EventPayload::Oom(payload) => {
                write!(
                    f,
                    ",\"payload\":{{\"uid\":{},\"total_vm_kb\":{},\"anon_rss_kb\":{},\"file_rss_kb\":{},\"shmem_rss_kb\":{},\"pgtables_kb\":{},\"oom_score_adj\":{}}}",
                    payload.uid,
                    payload.total_vm_kb,
                    payload.anon_rss_kb,
                    payload.file_rss_kb,
                    payload.shmem_rss_kb,
                    payload.pgtables_kb,
                    payload.oom_score_adj
                )?;
            }
        }

        write!(f, "}}\n")?;
    }
    Ok(())
}

#[allow(dead_code)]
fn _debug_bstr(bytes: &[u8]) -> &BStr {
    BStr::from_bytes(bytes)
}
