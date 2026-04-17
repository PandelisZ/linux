/* SPDX-License-Identifier: GPL-2.0 */

#ifndef _SAMPLES_RUST_CILUX_BRIDGE_H
#define _SAMPLES_RUST_CILUX_BRIDGE_H

#include <linux/types.h>

#define CILUX_TRACE_EXEC	(1U << 0)
#define CILUX_TRACE_EXIT	(1U << 1)
#define CILUX_TRACE_MODULE	(1U << 2)
#define CILUX_TRACE_OOM		(1U << 3)

int cilux_trace_init(void);
void cilux_trace_exit(void);

int cilux_genl_init(void);
void cilux_genl_exit(void);

void cilux_rust_emit_exec(u64 ts_ns, int pid, int old_pid,
			  const char *comm, const char *filename);
void cilux_rust_emit_exit(u64 ts_ns, int pid, const char *comm, bool group_dead);
void cilux_rust_emit_module_load(u64 ts_ns, const char *name, u32 taints);
void cilux_rust_emit_module_free(u64 ts_ns, const char *name);
void cilux_rust_emit_oom(u64 ts_ns, int pid, const char *comm, u32 uid,
			 u64 total_vm_kb, u64 anon_rss_kb, u64 file_rss_kb,
			 u64 shmem_rss_kb, u64 pgtables_kb, int oom_score_adj);

int cilux_rust_set_trace_mask(u32 trace_mask);
u32 cilux_rust_get_trace_mask(void);
u32 cilux_rust_get_supported_mask(void);
u32 cilux_rust_get_drop_count(void);
u32 cilux_rust_get_event_count(void);
u32 cilux_rust_get_ring_capacity(void);
void cilux_rust_clear_events(void);

#endif /* _SAMPLES_RUST_CILUX_BRIDGE_H */
