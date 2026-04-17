// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::str::CStr;

pub const EVENT_RING_CAPACITY: usize = 16;
pub const COMM_CAPACITY: usize = 16;
pub const PATH_CAPACITY: usize = 96;
pub const MODULE_NAME_CAPACITY: usize = 64;

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EventKind {
    Exec,
    Exit,
    ModuleLoad,
    ModuleFree,
    Oom,
}

impl EventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "sched_process_exec",
            Self::Exit => "sched_process_exit",
            Self::ModuleLoad => "module_load",
            Self::ModuleFree => "module_free",
            Self::Oom => "mark_victim",
        }
    }
}

#[derive(Copy, Clone)]
pub struct ExecPayload {
    pub old_pid: i32,
    pub filename_len: u16,
    pub filename: [u8; PATH_CAPACITY],
}

impl ExecPayload {
    pub const fn empty() -> Self {
        Self {
            old_pid: 0,
            filename_len: 0,
            filename: [0; PATH_CAPACITY],
        }
    }
}

#[derive(Copy, Clone)]
pub struct ModulePayload {
    pub taints: u32,
    pub name_len: u8,
    pub name: [u8; MODULE_NAME_CAPACITY],
}

impl ModulePayload {
    pub const fn empty() -> Self {
        Self {
            taints: 0,
            name_len: 0,
            name: [0; MODULE_NAME_CAPACITY],
        }
    }
}

#[derive(Copy, Clone)]
pub struct OomPayload {
    pub uid: u32,
    pub total_vm_kb: u64,
    pub anon_rss_kb: u64,
    pub file_rss_kb: u64,
    pub shmem_rss_kb: u64,
    pub pgtables_kb: u64,
    pub oom_score_adj: i32,
}

impl OomPayload {
    pub const fn empty() -> Self {
        Self {
            uid: 0,
            total_vm_kb: 0,
            anon_rss_kb: 0,
            file_rss_kb: 0,
            shmem_rss_kb: 0,
            pgtables_kb: 0,
            oom_score_adj: 0,
        }
    }
}

#[derive(Copy, Clone)]
pub enum EventPayload {
    None,
    Exec(ExecPayload),
    Exit { group_dead: bool },
    Module(ModulePayload),
    Oom(OomPayload),
}

impl EventPayload {
    pub const fn none() -> Self {
        Self::None
    }
}

#[derive(Copy, Clone)]
pub struct EventRecord {
    pub ts_ns: u64,
    pub kind: EventKind,
    pub pid: i32,
    pub comm_len: u8,
    pub comm: [u8; COMM_CAPACITY],
    pub payload: EventPayload,
}

impl EventRecord {
    pub const EMPTY: Self = Self {
        ts_ns: 0,
        kind: EventKind::Exec,
        pid: 0,
        comm_len: 0,
        comm: [0; COMM_CAPACITY],
        payload: EventPayload::None,
    };
}

pub struct ModuleState {
    pub trace_mask: u32,
    pub supported_mask: u32,
    pub drops: u32,
    pub next_index: usize,
    pub len: usize,
    pub sequence: u64,
    pub ring: [EventRecord; EVENT_RING_CAPACITY],
}

impl ModuleState {
    pub const fn new(supported_mask: u32, initial_mask: u32) -> Self {
        Self {
            trace_mask: initial_mask,
            supported_mask,
            drops: 0,
            next_index: 0,
            len: 0,
            sequence: 0,
            ring: [EventRecord::EMPTY; EVENT_RING_CAPACITY],
        }
    }

    pub fn set_trace_mask(&mut self, trace_mask: u32) -> Result {
        if trace_mask & !self.supported_mask != 0 {
            return Err(EINVAL);
        }
        self.trace_mask = trace_mask;
        Ok(())
    }

    pub fn clear_events(&mut self) {
        self.drops = 0;
        self.next_index = 0;
        self.len = 0;
        self.sequence = 0;
        self.ring = [EventRecord::EMPTY; EVENT_RING_CAPACITY];
    }

    pub fn record_exec(
        &mut self,
        ts_ns: u64,
        pid: i32,
        old_pid: i32,
        comm: Option<&CStr>,
        filename: Option<&CStr>,
    ) {
        if self.trace_mask & super::TRACE_EXEC == 0 {
            return;
        }

        let mut payload = ExecPayload::empty();
        let mut comm_buf = [0; COMM_CAPACITY];
        payload.old_pid = old_pid;
        payload.filename_len = copy_cstr_into(filename, &mut payload.filename) as u16;
        self.record(EventRecord {
            ts_ns,
            kind: EventKind::Exec,
            pid,
            comm_len: copy_cstr_into(comm, &mut comm_buf) as u8,
            comm: comm_buf,
            payload: EventPayload::Exec(payload),
        });
    }

    pub fn record_exit(&mut self, ts_ns: u64, pid: i32, comm: Option<&CStr>, group_dead: bool) {
        if self.trace_mask & super::TRACE_EXIT == 0 {
            return;
        }

        let mut comm_buf = [0; COMM_CAPACITY];
        self.record(EventRecord {
            ts_ns,
            kind: EventKind::Exit,
            pid,
            comm_len: copy_cstr_into(comm, &mut comm_buf) as u8,
            comm: comm_buf,
            payload: EventPayload::Exit { group_dead },
        });
    }

    pub fn record_module_load(&mut self, ts_ns: u64, name: Option<&CStr>, taints: u32) {
        if self.trace_mask & super::TRACE_MODULE == 0 {
            return;
        }

        let mut payload = ModulePayload::empty();
        payload.taints = taints;
        payload.name_len = copy_cstr_into(name, &mut payload.name) as u8;
        self.record(EventRecord {
            ts_ns,
            kind: EventKind::ModuleLoad,
            pid: 0,
            comm_len: 0,
            comm: [0; COMM_CAPACITY],
            payload: EventPayload::Module(payload),
        });
    }

    pub fn record_module_free(&mut self, ts_ns: u64, name: Option<&CStr>) {
        if self.trace_mask & super::TRACE_MODULE == 0 {
            return;
        }

        let mut payload = ModulePayload::empty();
        payload.name_len = copy_cstr_into(name, &mut payload.name) as u8;
        self.record(EventRecord {
            ts_ns,
            kind: EventKind::ModuleFree,
            pid: 0,
            comm_len: 0,
            comm: [0; COMM_CAPACITY],
            payload: EventPayload::Module(payload),
        });
    }

    #[expect(clippy::too_many_arguments, reason = "fixed FFI event shape")]
    pub fn record_oom(
        &mut self,
        ts_ns: u64,
        pid: i32,
        comm: Option<&CStr>,
        uid: u32,
        total_vm_kb: u64,
        anon_rss_kb: u64,
        file_rss_kb: u64,
        shmem_rss_kb: u64,
        pgtables_kb: u64,
        oom_score_adj: i32,
    ) {
        if self.trace_mask & super::TRACE_OOM == 0 {
            return;
        }

        let mut comm_buf = [0; COMM_CAPACITY];
        self.record(EventRecord {
            ts_ns,
            kind: EventKind::Oom,
            pid,
            comm_len: copy_cstr_into(comm, &mut comm_buf) as u8,
            comm: comm_buf,
            payload: EventPayload::Oom(OomPayload {
                uid,
                total_vm_kb,
                anon_rss_kb,
                file_rss_kb,
                shmem_rss_kb,
                pgtables_kb,
                oom_score_adj,
            }),
        });
    }

    fn record(&mut self, record: EventRecord) {
        if self.len == EVENT_RING_CAPACITY {
            self.drops = self.drops.saturating_add(1);
        }
        self.ring[self.next_index] = record;
        self.next_index = (self.next_index + 1) % EVENT_RING_CAPACITY;
        if self.len < EVENT_RING_CAPACITY {
            self.len += 1;
        }
        self.sequence = self.sequence.saturating_add(1);
    }

    pub fn iter_indices(&self) -> EventIndexIter {
        let start = if self.len < EVENT_RING_CAPACITY {
            0
        } else {
            self.next_index
        };

        EventIndexIter {
            produced: 0,
            len: self.len,
            start,
        }
    }

}

pub struct EventIndexIter {
    produced: usize,
    len: usize,
    start: usize,
}

impl Iterator for EventIndexIter {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        if self.produced >= self.len {
            return None;
        }

        let idx = (self.start + self.produced) % EVENT_RING_CAPACITY;
        self.produced += 1;
        Some(idx)
    }
}

fn copy_cstr_into(src: Option<&CStr>, dst: &mut [u8]) -> usize {
    dst.fill(0);
    let Some(src) = src else {
        return 0;
    };

    let bytes = src.to_bytes();
    let count = core::cmp::min(bytes.len(), dst.len());
    dst[..count].copy_from_slice(&bytes[..count]);
    count
}
