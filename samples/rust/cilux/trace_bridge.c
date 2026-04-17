// SPDX-License-Identifier: GPL-2.0

#include <linux/binfmts.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/sched/task.h>
#include <trace/events/module.h>
#include <trace/events/oom.h>
#include <trace/events/sched.h>

#include "bridge.h"

static bool exec_registered;
static bool exit_registered;
static bool module_load_registered;
static bool module_free_registered;
static bool oom_registered;

static void cilux_sched_process_exec(void *data, struct task_struct *task,
				     pid_t old_pid, struct linux_binprm *bprm)
{
	cilux_rust_emit_exec(ktime_get_ns(), task->pid, old_pid, task->comm,
			     bprm ? bprm->filename : NULL);
}

static void cilux_sched_process_exit(void *data, struct task_struct *task,
				     bool group_dead)
{
	cilux_rust_emit_exit(ktime_get_ns(), task->pid, task->comm, group_dead);
}

static void cilux_module_load(void *data, struct module *mod)
{
	cilux_rust_emit_module_load(ktime_get_ns(), mod->name, mod->taints);
}

static void cilux_module_free(void *data, struct module *mod)
{
	cilux_rust_emit_module_free(ktime_get_ns(), mod->name);
}

static void cilux_mark_victim(void *data, struct task_struct *task, uid_t uid)
{
	if (!task || !task->mm || !task->signal)
		return;

	cilux_rust_emit_oom(
		ktime_get_ns(), task->pid, task->comm, uid,
		(unsigned long long)task->mm->total_vm << (PAGE_SHIFT - 10),
		(unsigned long long)get_mm_counter(task->mm, MM_ANONPAGES)
			<< (PAGE_SHIFT - 10),
		(unsigned long long)get_mm_counter(task->mm, MM_FILEPAGES)
			<< (PAGE_SHIFT - 10),
		(unsigned long long)get_mm_counter(task->mm, MM_SHMEMPAGES)
			<< (PAGE_SHIFT - 10),
		(unsigned long long)(mm_pgtables_bytes(task->mm) >> 10),
		task->signal->oom_score_adj);
}

void cilux_trace_exit(void)
{
	if (oom_registered) {
		unregister_trace_mark_victim(cilux_mark_victim, NULL);
		oom_registered = false;
	}
	if (module_free_registered) {
		unregister_trace_module_free(cilux_module_free, NULL);
		module_free_registered = false;
	}
	if (module_load_registered) {
		unregister_trace_module_load(cilux_module_load, NULL);
		module_load_registered = false;
	}
	if (exit_registered) {
		unregister_trace_sched_process_exit(cilux_sched_process_exit, NULL);
		exit_registered = false;
	}
	if (exec_registered) {
		unregister_trace_sched_process_exec(cilux_sched_process_exec, NULL);
		exec_registered = false;
	}
}

int cilux_trace_init(void)
{
	int ret;

	ret = register_trace_sched_process_exec(cilux_sched_process_exec, NULL);
	if (ret)
		return ret;
	exec_registered = true;

	ret = register_trace_sched_process_exit(cilux_sched_process_exit, NULL);
	if (ret)
		goto err;
	exit_registered = true;

	ret = register_trace_module_load(cilux_module_load, NULL);
	if (ret)
		goto err;
	module_load_registered = true;

	ret = register_trace_module_free(cilux_module_free, NULL);
	if (ret)
		goto err;
	module_free_registered = true;

	ret = register_trace_mark_victim(cilux_mark_victim, NULL);
	if (ret)
		goto err;
	oom_registered = true;

	return 0;

err:
	cilux_trace_exit();
	return ret;
}
