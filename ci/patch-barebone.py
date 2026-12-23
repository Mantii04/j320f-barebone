#!/usr/bin/env python3
# Adapts frida-core 17.32.1's barebone agent to the J320F kernel (3.10.100, armv7).
#
# Usage: python3 ci/patch-barebone.py <frida-core checkout>

import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else 'frida-core')
kernel_root = Path(sys.argv[2]) if len(sys.argv) > 2 else None


def patch(rel, subs, base=None):
    p = (base or root) / rel
    s = p.read_text()
    for old, new in subs:
        assert old in s, (rel, old[:100])
        s = s.replace(old, new, 1)
    p.write_text(s)
    print('patched', p)


# ---------------------------------------------------------------------------
# Kernel module: frida-kmod.c
# ---------------------------------------------------------------------------

COMPAT = r'''
#if LINUX_VERSION_CODE < KERNEL_VERSION (4, 0, 0)
# define kasan_reset_tag(x) (x)
# define __pa_symbol(x) __pa((unsigned long) (x))
# define __nocfi
# define refcount_t atomic_t
# define __poll_t unsigned int
# ifndef EPOLLIN
#  define EPOLLIN POLLIN
#  define EPOLLOUT POLLOUT
#  define EPOLLRDNORM POLLRDNORM
#  define EPOLLWRNORM POLLWRNORM
# endif
int set_memory_ro (unsigned long addr, int numpages);
int set_memory_rw (unsigned long addr, int numpages);
int set_memory_x (unsigned long addr, int numpages);
int set_memory_nx (unsigned long addr, int numpages);
static inline void * frida_kvmalloc (size_t size, gfp_t flags)
{
  void * p = kmalloc (size, flags);
  if (p == NULL)
    p = __vmalloc (size, flags, PAGE_KERNEL);
  return p;
}
# define kvmalloc(size, flags) frida_kvmalloc (size, flags)
# define kvmalloc_array(n, size, flags) ((n) != 0 ? frida_kvmalloc ((n) * (size), flags) : NULL)
# define kvzalloc(size, flags) frida_kvmalloc (size, (flags) | __GFP_ZERO)
static inline void frida_kvfree (void * p)
{
  if (is_vmalloc_addr (p))
    vfree (p);
  else
    kfree (p);
}
# define kvfree(p) frida_kvfree ((void *) (p))
#endif
'''

ALIASES = r'''
static const char *
frida_kernel_symbol_alias (const char * name)
{
  static const char * const aliases[][2] =
  {
    { "prepare_to_wait_event", "prepare_to_wait" },
    { "ktime_get_mono_fast_ns", "frida_ktime_get_mono_fast_ns" },
    { "getnstimeofday64", "ktime_get_real_ts64" },
    { "_printk", "printk" },
    { "copy_from_kernel_nofault", "probe_kernel_read" },
    { "kthread_use_mm", "use_mm" },
    { "kthread_unuse_mm", "unuse_mm" },
    { "__set_task_comm", "set_task_comm" },
    { "arm_copy_to_user", "__copy_to_user" },
    { "arm_copy_from_user", "__copy_from_user" },
  };
  unsigned int i;

  for (i = 0; i != ARRAY_SIZE (aliases); i++)
  {
    if (strcmp (name, aliases[i][0]) == 0)
      return aliases[i][1];
  }

  return name;
}

'''

patch('src/barebone/agent/linux/frida-kmod.c', [
    ('#include <linux/kasan.h>\n', ''),
    ('#include <linux/set_memory.h>\n', ''),
    ('#include <linux/sched/signal.h>\n', ''),

    # Mark the transport legs: write from the server, wake, and the read wait.
    ("""  if (res != 0)
    return res;

  frida_wake_agent ();

  return copied;""",
     """  if (res != 0)
    return res;

  if (size >= 12)
    {
      u8 head [12];
      if (copy_from_user (head, buffer, sizeof (head)) == 0)
        {
          u32 len, dest;
          u16 req;
          memcpy (&len, head, 4);
          memcpy (&req, head + 6, 2);
          memcpy (&dest, head + 8, 4);
          printk (KERN_INFO "frida: kmod wrote %u len %u cmd %u req %u dest %u\\n",
              copied, len, head[4], req, dest);
        }
    }
  frida_wake_agent ();

  return copied;"""),

    ("""  while (kfifo_is_empty (&frida_to_client))
    {
      if ((file->f_flags & O_NONBLOCK) != 0)
        return -EAGAIN;

      if (wait_event_interruptible (frida_readable_wq, !kfifo_is_empty (&frida_to_client)) != 0)
        return -ERESTARTSYS;
    }""",
     """  while (kfifo_is_empty (&frida_to_client))
    {
      if ((file->f_flags & O_NONBLOCK) != 0)
        return -EAGAIN;

      printk (KERN_INFO "frida: kmod read waits\\n");
      if (wait_event_interruptible (frida_readable_wq, !kfifo_is_empty (&frida_to_client)) != 0)
      {
        printk (KERN_INFO "frida: kmod read restarted\\n");
        return -ERESTARTSYS;
      }
      printk (KERN_INFO "frida: kmod read woke\\n");
    }"""),

    ('#include <linux/wait.h>\n', '#include <linux/wait.h>\n' + COMPAT),

    ('''#elif defined (CONFIG_ARM64)
# define FRIDA_R_ABSOLUTE R_AARCH64_ABS64
# define FRIDA_R_RELATIVE R_AARCH64_RELATIVE
#endif''', '''#elif defined (CONFIG_ARM64)
# define FRIDA_R_ABSOLUTE R_AARCH64_ABS64
# define FRIDA_R_RELATIVE R_AARCH64_RELATIVE
#elif defined (CONFIG_ARM)
# ifndef R_ARM_RELATIVE
#  define R_ARM_RELATIVE 23
# endif
# define FRIDA_R_ABSOLUTE R_ARM_ABS32
# define FRIDA_R_RELATIVE R_ARM_RELATIVE
#endif'''),

    ('  return __vmalloc (size, GFP_KERNEL);', '''#if LINUX_VERSION_CODE < KERNEL_VERSION (4, 0, 0)
  return __vmalloc (size, GFP_KERNEL, PAGE_KERNEL_EXEC);
#else
  return __vmalloc (size, GFP_KERNEL);
#endif'''),

    ('''  frida_set_memory_ro_impl (start, n_pages);
  frida_set_memory_x_impl (start, n_pages);''', '''  if (frida_set_memory_ro_impl != NULL)
    frida_set_memory_ro_impl (start, n_pages);
  if (frida_set_memory_x_impl != NULL)
    frida_set_memory_x_impl (start, n_pages);'''),

    ('''  frida_set_memory_nx_impl (start, n_pages);
  frida_set_memory_rw_impl (start, n_pages);''', '''  if (frida_set_memory_nx_impl != NULL)
    frida_set_memory_nx_impl (start, n_pages);
  if (frida_set_memory_rw_impl != NULL)
    frida_set_memory_rw_impl (start, n_pages);'''),

    ('''  struct kprobe kp = { .symbol_name = name };
  void * address;

  if (register_kprobe (&kp) < 0)
    return NULL;
  address = kp.addr;
  unregister_kprobe (&kp);

  return frida_unseal_landing_pad (frida_rewind_to_function_entry (address));''',
     '''  void * address = (void *) kallsyms_lookup_name (name);

  if (address == NULL)
    return NULL;

  return frida_unseal_landing_pad (frida_rewind_to_function_entry (address));'''),

    ('''static void
frida_fill_kernel_addresses (''', ALIASES.lstrip('\n') + '''static void
frida_fill_kernel_addresses ('''),

    ('''static const struct frida_layout_entry frida_kmod_layout[] =''', '''#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/time.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/tracepoint.h>
#include <linux/fdtable.h>

static void frida_leave_a_trail (const char * text, int len);

/* 3.10 has no get_task_exe_file(), file_path() or ktime_get_real_ts64(),
 * so give the agent the same contract under those names. */
struct file *
get_task_exe_file (struct task_struct * task)
{
  struct file * exe_file = NULL;
  struct mm_struct * mm = get_task_mm (task);

  if (mm != NULL)
  {
    down_read (&mm->mmap_sem);
    if (mm->exe_file != NULL)
      exe_file = get_file (mm->exe_file);
    up_read (&mm->mmap_sem);
    mmput (mm);
  }

  return exe_file;
}

char *
file_path (struct file * file, char * buf, int buflen)
{
  return d_path (&file->f_path, buf, buflen);
}

void
ktime_get_real_ts64 (void * ts)
{
  struct timespec now;

  getnstimeofday (&now);
  ((u64 *) ts)[0] = (u64) now.tv_sec;
  ((u64 *) ts)[1] = (u64) now.tv_nsec;
}

/* ktime_get() returns ktime_t through a hidden pointer under this GCC's ABI,
 * so the agent's no-argument u64 slot cannot call it directly: it would write
 * the result through whatever r0 happens to hold. This shim has the plain
 * scalar ABI the agent expects. */
unsigned long long
frida_ktime_get_mono_fast_ns (void)
{
  return ktime_to_ns (ktime_get ());
}

/* 3.10's get_user_pages() wants mmap_sem held by the caller, which is what
 * the unlocked variant does for it. */
long
get_user_pages_unlocked (unsigned long start, unsigned long nr_pages,
    struct page ** pages, unsigned int gup_flags)
{
  struct mm_struct * mm = current->mm;
  long held;

  down_read (&mm->mmap_sem);
  held = get_user_pages (current, mm, start, nr_pages,
      (gup_flags & FOLL_WRITE) != 0, 0, pages, NULL);
  up_read (&mm->mmap_sem);

  return held;
}

/* 3.10 has no fget_task(), so take the same reference it would. */
struct file *
fget_task (struct task_struct * task, unsigned int fd)
{
  struct file * file = NULL;

  rcu_read_lock ();
  if (task->files != NULL)
    {
      file = fcheck_files (task->files, fd);
      if (file != NULL)
        get_file (file);
    }
  rcu_read_unlock ();

  return file;
}

/* 3.10 has kernel_thread() but does not export it. Its child returns through
 * ret_from_fork into ret_slow_syscall, so once the callee rewrites the pt_regs
 * at the top of its stack it lands in userland, like user_mode_thread(). */
int
user_mode_thread (int (* fn) (void *), void * arg, unsigned long flags)
{
  static int (* kernel_thread) (int (*) (void *), void *, unsigned long);
  static int calls;

  if (kernel_thread == NULL)
    kernel_thread = (void *) kallsyms_lookup_name ("kernel_thread");

  calls++;
  printk (KERN_INFO "frida: call %d fn=%p arg=%p flags=%lx caller=%p\\n",
      calls, fn, arg, flags, __builtin_return_address (0));
  if (((unsigned long) fn & 0xfff) == 0)
    {
      /* A page-aligned function pointer is never legitimate. Spin instead of
       faulting so the log stays readable on the live phone. */
      printk (KERN_INFO "frida: spinning on a page-aligned fn\\n");
      for (;;)
        cpu_relax ();
    }

  return kernel_thread (fn, arg, flags);
}

static void
frida_leave_a_trail (const char * text, int len)
{
  struct file * f = filp_open ("/data/local/tmp/umt.txt",
      O_WRONLY | O_CREAT, 0644);

  if (IS_ERR (f))
    printk (KERN_INFO "frida: trail open failed %ld\\n", PTR_ERR (f));
  else
    {
      loff_t pos = i_size_read (f->f_inode);
      int written = kernel_write (f, text, len, &pos);
      vfs_fsync (f, 1);
      filp_close (f, NULL);
      printk (KERN_INFO "frida: trail wrote %d of %d at %lld\\n", written, len, pos);
    }
}

/* Every kernel-thread fork writes the parent, the child and the child's
 * initial context to disk, so a crash cannot take the evidence with it. */
static void
frida_on_fork (void * data, struct task_struct * parent, struct task_struct * child)
{
  char buf[256];
  int len;

  if ((child->flags & PF_KTHREAD) == 0)
    return;

  len = snprintf (buf, sizeof (buf),
      "fork parent=%s/%d child=%s/%d r4=%08lx r5=%08lx pc=%08lx\\n",
      parent->comm, parent->pid, child->comm, child->pid,
      (unsigned long) task_thread_info (child)->cpu_context.r4,
      (unsigned long) task_thread_info (child)->cpu_context.r5,
      (unsigned long) task_thread_info (child)->cpu_context.pc);
  frida_leave_a_trail (buf, len);
}

static void
frida_watch_forks (void)
{
  char buf[96];
  void * tp = (void *) kallsyms_lookup_name ("__tracepoint_sched_process_fork");
  int len = snprintf (buf, sizeof (buf), "init tracepoint=%08lx\\n", (unsigned long) tp);

  frida_leave_a_trail (buf, len);
  if (tp != NULL)
    tracepoint_probe_register (tp, frida_on_fork, NULL);
}

static const struct frida_layout_entry frida_kmod_layout[] ='''),

    ('  unsigned int section_index, i;\n\n  section = frida_find_section (elf, ".kernel_addrs");',
     '  unsigned int section_index, i;\n  u64 address;\n\n  section = frida_find_section (elf, ".kernel_addrs");'),

    ('      *(unsigned long *) (agent->base + symbol->st_value) = frida_resolve_kernel_address (name + 1);',
     '''      address = frida_resolve_kernel_address (name + 1);
      if (address == 0)
        address = frida_resolve_kernel_address (frida_kernel_symbol_alias (name + 1));
      if (address == 0)
        printk (KERN_WARNING "frida: kernel symbol %s unavailable\\n", name + 1);
      *(unsigned long *) (agent->base + symbol->st_value) = address;'''),

    ('#include <linux/version.h>\n',
     '#include <linux/version.h>\n#include <linux/thread_info.h>\n'),

    ('''  frida_start_agent (&frida_agent);''',
     '''  frida_watch_forks ();

  frida_start_agent (&frida_agent);'''),

    ('''static void __nocfi
frida_wake_agent (void)
{
  frida_agent.wake ();
}''',
     '''static void __nocfi
frida_wake_agent (void)
{
  unsigned long sp, ti, top, p;
  unsigned char * c;

  asm volatile ("mov %0, sp" : "=r" (sp));
  ti = sp & ~(THREAD_SIZE - 1);
  top = ti + THREAD_SIZE;
  for (c = (unsigned char *) (ti + sizeof (struct thread_info)); c < (unsigned char *) (sp - 64); c++)
    *c = 0xa5;

  frida_agent.wake ();

  for (c = (unsigned char *) (ti + sizeof (struct thread_info)); c < (unsigned char *) top; c++)
  {
    if (*c != 0xa5)
      break;
  }
  p = (unsigned long) c;
  printk (KERN_INFO "frida: stack peak %lu of %lu bytes\\n", top - p, (unsigned long) THREAD_SIZE);
}'''),
])

patch('src/barebone/agent/linux/frida-kmod.c', [
    ('''  agent->base = frida_alloc_code (agent->size);
  if (agent->base == NULL)
    return -ENOMEM;
  memset (agent->base, 0, agent->size);''', '''  agent->base = frida_alloc_code (agent->size);
  if (agent->base == NULL)
    return -ENOMEM;
  printk (KERN_INFO "frida: agent at 0x%lx (%lu bytes)\\n", (unsigned long) agent->base, (unsigned long) agent->size);
  memset (agent->base, 0, agent->size);'''),

    ('''      if (address == 0)
        address = frida_resolve_kernel_address (frida_kernel_symbol_alias (name + 1));
      if (address == 0)''', '''      if (address == 0)
        address = frida_resolve_kernel_address (frida_kernel_symbol_alias (name + 1));
      if (address != 0 && frida_kernel_symbol_alias (name + 1) != name + 1)
        printk (KERN_INFO "frida: %s -> %s = 0x%lx\\n", name + 1,
            frida_kernel_symbol_alias (name + 1), (unsigned long) address);
      if (address == 0)'''),
])

# ---------------------------------------------------------------------------
# Agent: native.rs
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/native.rs', [
    # TPIDRPRW holds the per-CPU offset on 3.x, not the task: current lives in
    # thread_info at the base of the kernel stack.
    ('''#[cfg(target_arch = "arm")]
pub fn current_task() -> u64 {
    let task: u32;
    unsafe {
        core::arch::asm!("mrc p15, 0, {}, c13, c0, 3", out(reg) task, options(nomem, nostack));
    }
    task as u64
}''', '''#[cfg(target_arch = "arm")]
pub fn current_task() -> u64 {
    let sp: u32;
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack));
    }
    let thread_info = (sp & !8191u32) as usize;
    let task = unsafe { ((thread_info + 12) as *const u32).read() };
    task as u64
}'''),
])

# ---------------------------------------------------------------------------
# Agent: g_usleep passes a null token to g_wait_sleep
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/glib.rs', [
    # g_usleep calls g_wait_sleep with a null token and only a timeout.
    # The check closure then calls g_wait_is_set(null), which reads
    # [token + 4] and faults - Thread.sleep(>0) died there.
    ("""    kernel::wait(event, timeout, &mut || unsafe { g_wait_is_set(token) != 0 });""",
     """    kernel::wait(event, timeout, &mut || {
        !token.is_null() && unsafe { g_wait_is_set(token) != 0 }
    });"""),
])

# ---------------------------------------------------------------------------
# Agent: the arm fault interceptor also patches through _patch_text
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/kfault.rs', [
    ("""    unsafe { build_resume_stub() };

    unsafe {
        let addr = target as *mut u32;""",
     """    unsafe { build_resume_stub() };

    if unsafe { (_patch_text as *const ()).is_null() } {
        return;
    }

    unsafe {
        let addr = target as *mut u32;"""),
])

# ---------------------------------------------------------------------------
# Agent: do not jump through a missing patch_text slot
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/native.rs', [
    ("""    unsafe {
        for i in 0..len / 4 {
            let insn = (data as *const u32).add(i).read_unaligned();
            _patch_text((address as usize + (i * 4)) as *mut c_void, insn);
        }
    }""",
     """    unsafe {
        if (_patch_text as *const ()).is_null() {
            return false;
        }
        for i in 0..len / 4 {
            let insn = (data as *const u32).add(i).read_unaligned();
            _patch_text((address as usize + (i * 4)) as *mut c_void, insn);
        }
    }"""),
])

# ---------------------------------------------------------------------------
# Agent: split the copy's gum init into exit stages (8-11)
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/lib.rs', [
    ("""pub(crate) unsafe fn init_gum_without_exceptor() {
    unsafe {
        init_gum_with_exceptor(false);
        warm_async_io();
    }
}""",
     """pub(crate) static mut BISECT_STAGE: usize = 0;

fn park_here () -> ! {
    loop { core::hint::spin_loop (); }
}

pub(crate) unsafe fn init_gum_without_exceptor() {
    unsafe {
        bindings::g_set_panic_handler(Some(signed_to_be_called_back(frida_panic_handler, 0)), ptr::null_mut());
        if BISECT_STAGE == 8 { park_here (); }
        bindings::gum_init_embedded();
        if BISECT_STAGE == 9 { park_here (); }
        bindings::glib_enable_io_features();
        if BISECT_STAGE == 10 { park_here (); }
        bindings::g_log_set_default_handler(Some(signed_to_be_called_back(frida_log_handler, 0)), ptr::null_mut());
        gum_script_scheduler_disable_background_thread(gum_script_backend_get_scheduler());
        /* warm_async_io () is left for later: it panics the kernel in the copy. */
        if BISECT_STAGE == 11 { park_here (); }
    }
}"""),
])

# ---------------------------------------------------------------------------
# Agent: record a fault before trying to recover from it
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/user.rs', [
    ("""unsafe extern "C" fn report_fault(signal: usize, about: usize, running: usize) {
    if unsafe { recovered(signal, about, running) } {
        return;
    }

    if unsafe { chained_to_previous(signal, about, running) } {
        return;
    }

    let arena = Arena::at(unsafe { ARENA });

    arena.note(FAULTED);""",
     """unsafe extern "C" fn report_fault(signal: usize, about: usize, running: usize) {
    let arena = Arena::at(unsafe { ARENA });

    arena.note(FAULTED);"""),
    ("""    arena.tell_the_kernel_half();

    syscall(EXIT_GROUP, 1, 0, 0, 0, 0, 0);
}""",
     """    arena.tell_the_kernel_half();

    if unsafe { recovered(signal, about, running) } {
        return;
    }

    if unsafe { chained_to_previous(signal, about, running) } {
        return;
    }

    syscall(EXIT_GROUP, 1, 0, 0, 0, 0, 0);
}"""),
    ("""const ABOUT_ADDRESS: usize = 16;""",
     """const ABOUT_ADDRESS: usize = 12;"""),

    # A fault reporter that runs on the faulting stack cannot report the one fault that
    # matters most: a stack overflow. Give it an alt stack of its own.
    ("""fn install_fault_reporter() {
    for signal in [ILLEGAL, ABORTED, BUS, SEGMENT, ARITHMETIC, TRAPPED, BAD_CALL] {
        let action = Action {
            handler: report_fault as *const () as usize,
            flags: SIGINFO | RESTORER_FLAG,
            restorer: restorer(),
            blocked: 0,
        };""",
     """fn install_fault_reporter() {
    let stack = AltStack {
        sp: unsafe { (&raw mut ALT_STACK).cast::<u64>() as usize },
        flags: 0,
        size: ALT_STACK_SIZE,
    };
    syscall(SIGALTSTACK, 0, &stack as *const AltStack as usize, 0, 0, 0, 0);

    for signal in [ILLEGAL, ABORTED, BUS, SEGMENT, ARITHMETIC, TRAPPED, BAD_CALL] {
        let action = Action {
            handler: report_fault as *const () as usize,
            flags: SIGINFO | RESTORER_FLAG | ONSTACK_FLAG,
            restorer: restorer(),
            blocked: 0,
        };"""),

    ("""static mut PREVIOUS: [Action; 32] = [Action { handler: 0, flags: 0, restorer: 0, blocked: 0 }; 32];""",
     """static mut PREVIOUS: [Action; 32] = [Action { handler: 0, flags: 0, restorer: 0, blocked: 0 }; 32];

#[repr(C)]
struct AltStack {
    sp: usize,
    flags: i32,
    size: usize,
}

const ALT_STACK_SIZE: usize = 16384;
static mut ALT_STACK: [u64; ALT_STACK_SIZE / 8] = [0; ALT_STACK_SIZE / 8];
const ONSTACK_FLAG: usize = 0x0800_0000;
const SIGALTSTACK: usize = 186;"""),

    ("""        unsafe { PREVIOUS[signal] = previous };""",
     """        if previous.handler != report_fault as *const () as usize {
            unsafe { PREVIOUS[signal] = previous };
        }"""),

    ("""fn serve_the_copy() {
    drain_loop_wakeup();""",
     """fn serve_the_copy() {
    install_fault_reporter();
    drain_loop_wakeup();"""),
])

# ---------------------------------------------------------------------------
# Agent: injection.rs tracing for the copy handoff
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/injection.rs', [
    # The exec probe that holds a spawned task was disabled with an early
    # return during debugging; without it spawn gating holds nothing.
    ("""pub fn hold_what_is_spawned() {
    return;
    #[allow(unreachable_code)]
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }""",
     """pub fn hold_what_is_spawned() {
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }"""),
    ("""    unsafe {
        _tracepoint_probe_register(___tracepoint_sched_process_exec,
            EXEC_PROBE as *mut c_void, ptr::null_mut());
    }
}""",
     """    unsafe {
        let registered = _tracepoint_probe_register(___tracepoint_sched_process_exec,
            EXEC_PROBE as *mut c_void, ptr::null_mut());
        super::native::log(if registered == 0 {
            \"frida: exec probe registered\\0\"
        } else {
            \"frida: exec probe register failed\\0\"
        });
    }
}"""),
    ("""    unsafe {
        let registered = _tracepoint_probe_register(___tracepoint_sched_process_exec,
            EXEC_PROBE as *mut c_void, ptr::null_mut());
        super::native::log(if registered == 0 {""",
     """    unsafe {
        let tp = ___tracepoint_sched_process_exec as usize;
        let reg = _tracepoint_probe_register as usize;
        super::native::log(if reg == 0xc0099428 {
            \"frida: reg matches\\0\"
        } else {
            \"frida: reg differs\\0\"
        });
        let key_before = ((tp + 4) as *const u32).read();
        let funcs_before = ((tp + 16) as *const u32).read();
        super::native::log(if key_before != 0 { \"frida: key on\\0\" } else { \"frida: key off\\0\" });
        super::native::log(if funcs_before != 0 { \"frida: funcs set\\0\" } else { \"frida: funcs empty\\0\" });
        let tp_name = *((___tracepoint_sched_process_exec as *const *const u8));
        let registered = _tracepoint_probe_register(tp_name as *mut c_void,
            EXEC_PROBE as *mut c_void, ptr::null_mut());
        let digits = b\"0123456789abcdef\";
        let code = (registered as u32) & 0xff;
        let mut line = [b'f',b'r',b'i',b'd',b'a',b':',b'r',b'e',b't',b' ',b'0',b'x',0,0,0];
        line[12] = digits[(code >> 4) as usize];
        line[13] = digits[(code & 0xf) as usize];
        super::native::log(core::str::from_utf8(&line).unwrap());
        let key_after = ((tp + 4) as *const u32).read();
        let funcs_after = ((tp + 16) as *const u32).read();
        super::native::log(if key_after != 0 { \"frida: key now on\\0\" } else { \"frida: key now off\\0\" });
        super::native::log(if funcs_after != 0 { \"frida: funcs now set\\0\" } else { \"frida: funcs now empty\\0\" });
        super::native::log(if registered == 0 {"""),
    # And one line from the fork probe, to know whether tracepoint
    # callbacks from the agent run at all on this kernel.
    ("""pub unsafe extern "C" fn frida_cb_thread_appeared(_data: *mut c_void, _parent: *mut c_void,
        child: *mut c_void) {
    note_a_thread(child as usize, false);
}""",
     """pub unsafe extern "C" fn frida_cb_thread_appeared(_data: *mut c_void, _parent: *mut c_void,
        child: *mut c_void) {
    static SAID: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, core::sync::atomic::Ordering::AcqRel) {
        super::native::log(\"frida: fork probe fired\\0\");
    }
    note_a_thread(child as usize, false);
}"""),
    # Trace the exec probe so one launch says which branch it takes.
    ("""    if !super::spawn::holds_this_one(task as usize) {
        return;
    }

    native::send_signal(STOP, task as usize);""",
     """    super::native::log(\"frida: exec probe\\0\");
    if !super::spawn::holds_this_one(task as usize) {
        return;
    }
    super::native::log(\"frida: exec held\\0\");

    native::send_signal(STOP, task as usize);"""),

    # Never hold frida's own tasks, or gating deadlocks the server itself.
    ("""    super::native::log(\"frida: exec held\\0\");

    native::send_signal(STOP, task as usize);""",
     """    super::native::log(\"frida: exec held\\0\");

    if let Some (at) = field_offset (\"linux_binprm\", \"filename\") {
        let name = ((program as usize + at) as *const *const u8).read ();
        let mut buf = [0u8; 16];
        let mut i = 0;
        while i < 15 {
            let b = name.add (i).read ();
            if b == 0 {
                break;
            }
            buf[i] = b;
            i += 1;
        }
        buf[i] = 0;
        if let Ok (said) = core::str::from_utf8 (&buf[..i]) {
            super::native::log (said);
        }
    }

    if let Some (at) = field_offset (\"task_struct\", \"comm\") {
        let name = (task as usize + at) as *const u8;
        let wanted = b\"frida\";
        let mut i = 0;
        while i < wanted.len () && name.add (i).read () == wanted[i] {
            i += 1;
        }
        if i == wanted.len () {
            return;
        }
    }
    native::send_signal(STOP, task as usize);"""),

    ("""use alloc::boxed::Box;""",
     """use alloc::boxed::Box;
use alloc::format;"""),
    ("""pub fn report_what_the_copies_hit() {
    for placed in unsafe { placements() }.values() {
        if what_it_says(placed).is_none() {
            continue;
        }
        bump_to(placed.arena + super::arena::PROGRESS, NOTHING_MORE);
    }
}""",
     """pub fn report_what_the_copies_hit() {
    for placed in unsafe { placements() }.values() {
        if what_it_says(placed).is_none() {
            continue;
        }
        let kind = read_word(placed.arena + super::arena::FAULT_KIND);
        let addr = read_word(placed.arena + super::arena::FAULT_ADDRESS);
        let pc = read_word(placed.arena + super::arena::FAULT_PC);
        let lr = read_word(placed.arena + super::arena::FAULT_LR);
        let said = format!(
            "frida: copy at {:x}: kind {:x} addr {:x} pc {:x} lr {:x}\\0",
            placed.arena, kind, addr, pc, lr);
        crate::kernel::log(&said);
        bump_to(placed.arena + super::arena::PROGRESS, NOTHING_MORE);
    }
}"""),
    ("""pub unsafe extern "C" fn frida_cb_user(argument: *mut c_void) -> c_int {
    let entry = argument as *mut Entry;""",
     """pub unsafe extern "C" fn frida_cb_user(argument: *mut c_void) -> c_int {
    crate::kernel::log ("frida: cb user\\0");
    let entry = argument as *mut Entry;"""),
    ("""    hand_userland_to(bootstrap, hand_over_argument(stack, arena), arena);

    0""",
     """    crate::kernel::log ("frida: handoff start\\0");
    hand_userland_to(bootstrap, hand_over_argument(stack, arena), arena);
    crate::kernel::log ("frida: handoff done\\0");

    0"""),
    ("""pub(crate) fn hand_userland_to(pc: usize, stack: usize, first_argument: usize) {
    let Some(places) = describe_registers() else {
        return;
    };""",
     """pub(crate) fn hand_userland_to(pc: usize, stack: usize, first_argument: usize) {
    crate::kernel::log ("frida: places\\0");
    let Some(places) = describe_registers() else {
        crate::kernel::log ("frida: no places\\0");
        return;
    };"""),

    # The copy dies from a fault that its own handler never gets to report, but its
    # task is left a zombie: the registers saved at the top of its kernel stack
    # still say where it died. Read them when the listener sees its pipe close.
    ("""unsafe extern "C" fn carry_what_the_copy_says(argument: *mut c_void, _reason: i32) {
    let listener = unsafe { Box::from_raw(argument as *mut Listener) };

    while native::wait_for_a_word(listener.says) {
        crate::nudge_the_loop(crate::glib::wakeup_token());
    }

    Arena::at(listener.arena).gone();
    crate::nudge_the_loop(crate::glib::wakeup_token());
}""",
     """unsafe extern "C" fn carry_what_the_copy_says(argument: *mut c_void, _reason: i32) {
    let listener = unsafe { Box::from_raw(argument as *mut Listener) };

    crate::kernel::log ("frida: listener started\\0");
    while native::wait_for_a_word(listener.says) {
        crate::nudge_the_loop(crate::glib::wakeup_token());
    }
    crate::kernel::log ("frida: listener saw the end\\0");

    Arena::at(listener.arena).gone();
    report_where_the_copy_died (listener.arena);
    crate::nudge_the_loop(crate::glib::wakeup_token());
}

fn report_where_the_copy_died (arena: usize) {
    let copy = read_word (arena + 560) as usize;
    let mut registers = 0usize;
    let mut stack_at = 0usize;
    if let Some (mut places) = describe_registers () {
        if places.stack_of_task == 0 {
            places.stack_of_task = where_tasks_keep_their_stack ().unwrap_or (0);
        }
        stack_at = places.stack_of_task;
        if copy != 0 && stack_at != 0 {
            registers = registers_of_task (copy, &places);
        }
    }
    let saved = |at: usize| -> usize {
        if registers == 0 { 0 } else { unsafe { ((registers + at) as *const usize).read () } }
    };
    let code = if copy != 0 {
        field_offset ("task_struct", "exit_code")
            .map (|at| unsafe { ((copy + at) as *const i32).read () as usize })
            .unwrap_or (0)
    } else {
        0
    };
    let said = format!(
        "frida: copy died: task {:x} stackat {:x} regs {:x} saved pc {:x} lr {:x} sp {:x} code {:x} arena {:x}\\0",
        copy, stack_at, registers, saved (60), saved (56), saved (52), code, arena);
    crate::kernel::log (&said);
}"""),

    # The kernel half and the copy are two instances of the same image with separate
    # statics; the arena is what they share. Leave the copy's task there for the
    # listener, which needs it to read the registers saved at the copy's death.
    ("""    COPY_TASK.store(native::current_task() as usize, core::sync::atomic::Ordering::Release);""",
     """    COPY_TASK.store(native::current_task() as usize, core::sync::atomic::Ordering::Release);
    Arena::at(arena).leave(560, native::current_task() as u64);"""),

    # The listener only exists once the server calls in again, which is a race. The
    # main loop runs all the time instead: grab the registers the moment the copy's
    # task turns into a zombie, once per arena (flag at 564).
    ("""pub fn report_what_the_copies_hit() {
    for placed in unsafe { placements() }.values() {
        if what_it_says(placed).is_none() {""",
     """pub fn report_what_the_copies_hit() {
    for placed in unsafe { placements() }.values() {
        grab_the_dead_copy_registers (placed);
        if what_it_says(placed).is_none() {"""),

    ("""        crate::kernel::log(&said);
        bump_to(placed.arena + super::arena::PROGRESS, NOTHING_MORE);
    }
}""",
     """        crate::kernel::log(&said);
        bump_to(placed.arena + super::arena::PROGRESS, NOTHING_MORE);
    }
}

fn grab_the_dead_copy_registers (placed: &Placement) {
    let arena = placed.arena;
    let copy = read_word (arena + 560) as usize;
    if copy == 0 || read_word (arena + 564) != 0 {
        return;
    }
    let Some (state_at) = field_offset ("task_struct", "__state") else {
        return;
    };
    let state = unsafe { ((copy + state_at) as *const u32).read () };
    if state & 0x90 == 0 {
        return;
    }
    let mut registers = 0usize;
    let mut stack_at = 0usize;
    if let Some (mut places) = describe_registers () {
        if places.stack_of_task == 0 {
            places.stack_of_task = where_tasks_keep_their_stack ().unwrap_or (0);
        }
        stack_at = places.stack_of_task;
        if stack_at != 0 {
            registers = registers_of_task (copy, &places);
        }
    }
    let saved = |at: usize| -> usize {
        if registers == 0 { 0 } else { unsafe { ((registers + at) as *const usize).read () } }
    };
    let code = field_offset ("task_struct", "exit_code")
        .map (|at| unsafe { ((copy + at) as *const i32).read () as usize })
        .unwrap_or (0);
    let said = format!(
        "frida: copy died: state {:x} task {:x} stackat {:x} regs {:x} saved pc {:x} lr {:x} sp {:x} code {:x} arena {:x}\\0",
        state, copy, stack_at, registers, saved (60), saved (56), saved (52), code, arena);
    crate::kernel::log (&said);
    bump_to (arena + 564, 1);
}"""),

    ("""    let says_fd = arena.says_through();
    let hears_fd = arena.hears_through();
    let copy = COPY_TASK.load(core::sync::atomic::Ordering::Acquire) as *mut c_void;
    placed.says = native::take_the_file_of(copy, says_fd);
    placed.hears = native::take_the_file_of(copy, hears_fd);
    listen_to_the_copy(placed);""",
     """    let says_fd = arena.says_through();
    let hears_fd = arena.hears_through();
    let copy = COPY_TASK.load(core::sync::atomic::Ordering::Acquire) as *mut c_void;
    crate::kernel::log ("frida: taking files\\0");
    placed.says = native::take_the_file_of(copy, says_fd);
    placed.hears = native::take_the_file_of(copy, hears_fd);
    crate::kernel::log ("frida: files taken\\0");
    listen_to_the_copy(placed);
    crate::kernel::log ("frida: listener asked\\0");"""),
])

# ---------------------------------------------------------------------------
# Agent: lib.rs tracing so dmesg shows how far a host frame gets
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/lib.rs', [
    ('''pub(crate) fn on_frame_from_host(frame: &[u8]) {
    let Some(variant) = deserialize_message(frame) else {
        return;
    };''', '''pub(crate) fn on_frame_from_host(frame: &[u8]) {
    crate::kernel::log ("frida: frame from host\\0");
    let Some(variant) = deserialize_message(frame) else {
        crate::kernel::log ("frida: undecodable frame\\0");
        return;
    };
    crate::kernel::log ("frida: frame decoded\\0");'''),

    ('        let destination = destination_of(variant);',
     '        let destination = destination_of(variant);\n        crate::kernel::log ("frida: destination read\\0");'),

    ('''    process_incoming_message(variant);
    unsafe { g_variant_unref(variant) };''', '''    crate::kernel::log ("frida: processing\\0");
    process_incoming_message(variant);
    crate::kernel::log ("frida: processed\\0");
    unsafe { g_variant_unref(variant) };'''),

    ('            FridaCommand::EnumerateProcesses => Some(handle_enumerate_processes(payload_variant)),',
     '''            FridaCommand::EnumerateProcesses => {
                crate::kernel::log ("frida: enumerate processes\\0");
                Some(handle_enumerate_processes(payload_variant))
            }'''),

    ('        let processes = g_variant_builder_end(builder);',
     '        crate::kernel::log ("frida: enumerated\\0");\n        let processes = g_variant_builder_end(builder);'),

    # Where create_script stops: the command is answered asynchronously, so mark the
    # ask, the callback, and the reply.
    ('        let source = g_variant_get_string(payload_variant, core::ptr::null_mut());\n        gum_script_backend_create(',
     '        let source = g_variant_get_string(payload_variant, core::ptr::null_mut());\n        crate::kernel::log ("frida: create script asked\\0");\n        gum_script_backend_create('),

    ('''unsafe extern "C" fn on_script_created(
    source_object: *mut GObject,
    result: *mut GAsyncResult,
    user_data: gpointer,
) {
    unsafe {
        let request_id = *Box::from_raw(user_data as *mut u16);''',
     '''unsafe extern "C" fn on_script_created(
    source_object: *mut GObject,
    result: *mut GAsyncResult,
    user_data: gpointer,
) {
    unsafe {
        crate::kernel::log ("frida: script created cb\\0");
        let request_id = *Box::from_raw(user_data as *mut u16);'''),

    ("""        if let Some(serialized) = serialize_message(message) {
            send_frame(&serialized);
        }""",
     """        if let Some(serialized) = serialize_message(message) {
            crate::kernel::log ("frida: reply out\\0");
            send_frame(&serialized);
        } else {
            crate::kernel::log ("frida: reply unserializable\\0");
        }"""),

    # Name every command the copy takes, so the last line before a death is its cause.
    ("""            core::mem::transmute::<u8, FridaCommand>(cmd_value)
        };

        if cmd == FridaCommand::Reply {""",
     """            core::mem::transmute::<u8, FridaCommand>(cmd_value)
        };

        crate::kernel::log (&format! ("frida: cmd {:x} req {:x} dest {:x}\\0", cmd_value, request_id, destination));

        if cmd == FridaCommand::Reply {"""),
])

patch('src/barebone/agent/src/linux/relay.rs', [
    # The frame for the copy travels through these; mark each leg.
    ("""pub fn forward_frame(arena: u64, frame: &[u8]) -> bool {
    unsafe { waiting() }.entry(arena).or_default().push_back(frame.to_vec());
    send_what_waits(arena);

    true
}""",
     """pub fn forward_frame(arena: u64, frame: &[u8]) -> bool {
    crate::kernel::log ("frida: forward in\\0");
    unsafe { waiting() }.entry(arena).or_default().push_back(frame.to_vec());
    send_what_waits(arena);
    crate::kernel::log ("frida: forward out\\0");

    true
}"""),

    ("""    while let Some(frame) = frames.front_mut() {
        TO_COPY.take_lock(arena, yield_now);""",
     """    while let Some(frame) = frames.front_mut() {
        crate::kernel::log ("frida: send before lock\\0");
        TO_COPY.take_lock(arena, yield_now);
        crate::kernel::log ("frida: send after lock\\0");"""),
])

patch('src/barebone/agent/src/lib.rs', [
    ("""pub(crate) fn nudge_the_loop(token: *const u8) {
    let context = SERVICE_CONTEXT.load(Ordering::Acquire) as *mut GMainContext;
    if !context.is_null() {
        unsafe { g_main_context_wakeup(context) };
    }
    kernel::wake(token);
}""",
     """pub(crate) fn nudge_the_loop(token: *const u8) {
    let context = SERVICE_CONTEXT.load(Ordering::Acquire) as *mut GMainContext;
    crate::kernel::log (&format! ("frida: nudge ctx {:x}\\0", context as usize));
    if !context.is_null() {
        unsafe { g_main_context_wakeup(context) };
    }
    kernel::wake(token);
}"""),

    ("""            dispatch_pending_work(main_context);
        }
    }
}""",
     """            g_main_context_iteration (main_context, 0);
            crate::kernel::wait (crate::glib::wakeup_token (), Some (1_000), &mut || false);
        }
    }
}"""),
])

# What the copy logs only survives in SAID (the last line), so the probe values are also
# parked in spare arena words and read back from the arena page while the run is alive.
# Offsets 1024.. are far past everything the arena layout uses.
patch('src/barebone/agent/src/linux/arena.rs', [
    ("""    pub fn note(&self, step: u32) {""",
     """    pub fn mark(&self, offset: usize, value: u32) {
        self.word(offset).store(value, Ordering::Release);
    }

    pub fn bump(&self, offset: usize) {
        self.word(offset).fetch_add(1, Ordering::AcqRel);
    }

    pub fn note(&self, step: u32) {"""),
])

patch('src/barebone/agent/src/linux/user.rs', [
    ("""static mut ARENA: usize = 0;""",
     """pub fn leave_a_mark(offset: usize, value: u32) {
    Arena::at(unsafe { ARENA }).mark(offset, value);
}

pub fn count_a_visit(offset: usize) {
    Arena::at(unsafe { ARENA }).bump(offset);
}

static mut ARENA: usize = 0;"""),
])

# The kernel half's sleep was called with a u64 delta: on arm32 that takes an
# even register pair, so the kernel read mode = delta and never slept - the
# main loop spun ~20k times a second and the J3 watchdog barked under it.
patch('src/barebone/agent/src/linux/native.rs', [
    ("""    #[cfg(not(target_arch = "x86"))]
    static _schedule_hrtimeout_range: unsafe extern "C" fn(*mut i64, u64, c_int) -> c_int;""",
     """    #[cfg(all(not(target_arch = "x86"), not(target_arch = "arm")))]
    static _schedule_hrtimeout_range: unsafe extern "C" fn(*mut i64, u64, c_int) -> c_int;
    #[cfg(target_arch = "arm")]
    static _schedule_hrtimeout_range: unsafe extern "C" fn(*mut i64, u32, u32) -> c_int;"""),
    ("""                unsafe { _schedule_hrtimeout_range(&mut until, WAKE_SLACK_NS, HRTIMER_MODE_REL) };""",
     """                unsafe { _schedule_hrtimeout_range(&mut until, WAKE_SLACK_NS as _, HRTIMER_MODE_REL as _) };"""),
])

patch('src/barebone/agent/src/linux/mapped.rs', [
    # Bionic does not export _dl_debug_state; its rendezvous is the empty
    # rtld_db_dlactivity that r_debug.r_brk points at (verified on the J3's
    # /system/bin/linker: dynsym 0x10997, r_debug at .data 0x61174 with
    # r_brk = 0x10997). Matching either name keeps glibc working too.
    ("""            if unsafe { core::ffi::CStr::from_ptr(name) } == c"_dl_debug_state" {
                found = address;
            }""",
     """            let named = unsafe { core::ffi::CStr::from_ptr(name) };
            if named == c"_dl_debug_state" || named == c"rtld_db_dlactivity" {
                found = address;
            }"""),
])

patch('src/barebone/agent/src/linux/mapped.rs', [
    # The copy is a kernel thread with a borrowed mm: /proc/self/maps is empty for it.
    # The process it lives in is the one to read, as threads.rs already does.
    ("""pub fn enumerate_ranges(found: &mut dyn FnMut(u64, u64, u32)) {""",
     """fn maps_path() -> CString {
    CString::new(alloc::format!("/proc/{}/maps", crate::kernel::home_process_id())).unwrap()
}

pub fn enumerate_ranges(found: &mut dyn FnMut(u64, u64, u32)) {
    super::user::count_a_visit(1056);"""),

    ("""    let listed = contents_of(c"/proc/self/maps");""",
     """    let listed = contents_of(&maps_path());
    super::user::leave_a_mark(1024, listed.len () as u32);
    let mut told = 0u32;
    crate::kernel::log (&alloc::format! ("frida: ranges from {} bytes\\0", listed.len ()));"""),
    ("""    let listed = contents_of(c"/proc/self/maps");""",
     """    let listed = contents_of(&maps_path());"""),
    ("""    let listed = contents_of(c"/proc/self/maps");""",
     """    let listed = contents_of(&maps_path());
    super::user::leave_a_mark(1032, listed.len () as u32);
    crate::kernel::log (&alloc::format! ("frida: images from {} bytes\\0", listed.len ()));"""),

    ("""        found(mapping.start, mapping.end - mapping.start, mapping.protection);
    }
}""",
     """        found(mapping.start, mapping.end - mapping.start, mapping.protection);
        told += 1;
    }
    super::user::leave_a_mark(1028, told);
}"""),

    ("""    images.retain(|image| image.holds_code);

    images
}""",
     """    images.retain(|image| image.holds_code);
    super::user::leave_a_mark(1036, images.len () as u32);

    images
}"""),

    ("""    for image in mapped_images() {
        announce(&image);
        unsafe { known() }.push(image);
    }
}""",
     """    for image in mapped_images() {
        announce(&image);
        unsafe { known() }.push(image);
    }
    super::user::leave_a_mark(1048, unsafe { known() }.len () as u32);
}"""),

    ("""    let Some(rendezvous) = where_the_loader_says_so() else {
        return;
    };""",
     """    let Some(rendezvous) = where_the_loader_says_so() else {
        super::user::leave_a_mark(1052, 0);
        return;
    };
    super::user::leave_a_mark(1052, 1);"""),

    ("""fn mapped_images() -> Vec<Image> {""",
     """fn mapped_images() -> Vec<Image> {
    super::user::count_a_visit(1060);"""),

    # Each image is read and parsed in full, and big apps carry 150-odd of
    # them with huge ELFs: try the linker (where the rendezvous lives, on
    # bionic and on glibc) before anything else.
    ("""    for image in mapped_images() {
        let mut on_export = |name: *const crate::bindings::gchar, address: u64| {""",
     """    let mut images = mapped_images();
    images.sort_by_key(|image| !(image.path.contains("linker") || image.path.contains("ld-")));
    for image in images {
        let mut on_export = |name: *const crate::bindings::gchar, address: u64| {"""),
])

patch('src/barebone/agent/src/linux/threads.rs', [
    ("""fn running_threads() -> Vec<u32> {
    let where_they_are = CString::new(format!("/proc/{}/task", home_process_id())).unwrap();

    names_in(&where_they_are)
        .iter()
        .filter_map(|name| name.parse().ok())
        .collect()
}""",
     """fn running_threads() -> Vec<u32> {
    super::user::count_a_visit(1064);
    let where_they_are = CString::new(format!("/proc/{}/task", home_process_id())).unwrap();

    let names = names_in(&where_they_are);
    super::user::leave_a_mark(1040, names.len () as u32);
    crate::kernel::log (&format! ("frida: tasks {} home {}\\0", names.len (), home_process_id ()));
    let ids: Vec<u32> = names
        .iter()
        .filter_map(|name| name.parse().ok())
        .collect();
    super::user::leave_a_mark(1044, ids.len () as u32);
    ids
}"""),
])

patch('src/barebone/agent/src/hostlink_chardev.rs', [
    ("""            if let Some(cb) = self.on_rx {
                cb(&frame[..need]);
            }""",
     """            if let Some(cb) = self.on_rx {
                crate::kernel::log ("frida: link frame\\0");
                cb(&frame[..need]);
            }"""),
])

# ---------------------------------------------------------------------------
# Boot probe: reboot if the kernel reaches the end of start_kernel
# ---------------------------------------------------------------------------

if kernel_root is not None:
    # Paint a white ruler into the bootloader's framebuffer and drop a black
    # notch per milestone, so a hung boot still shows which ones ran.
    # lcd_base=0x9eb74000 comes from SBOOT; lowmem maps it at 0xdeb74000.
    patch('init/main.c', [
        ("""asmlinkage void __init start_kernel(void)
{""", """static void frida_probe (unsigned long offset, unsigned short color)
{
	volatile unsigned short * fb = (volatile unsigned short *) 0xdeb74000;
	unsigned long i;

	for (i = 0; i != 0x80000; i++)
		fb[offset + i] = color;
}

asmlinkage void __init start_kernel(void)
{
	frida_probe (0, 0xf81f);"""),
        ("""	/* Do the rest non-__init'ed, we're now alive */
	rest_init();""", """	frida_probe (0, 0x07ff);

	/* Do the rest non-__init'ed, we're now alive */
	rest_init();"""),
        ("""static int __ref kernel_init(void *unused)
{
	kernel_init_freeable();""", """static int __ref kernel_init(void *unused)
{
	frida_probe (0, 0xfd20);
	kernel_init_freeable();"""),
    ], base=kernel_root)

    patch('arch/arm/boot/compressed/misc.c', [
        # notch 0 is the ruler itself
        ("""	int ret;

	output_data		= (unsigned char *)output_start;""", """	int ret;

	{
		volatile unsigned short * fb = (volatile unsigned short *) 0x9eb74000;
		unsigned long i;
		for (i = 0; i != 0x80000; i++)
			fb[i] = 0xffff;
	}

	output_data		= (unsigned char *)output_start;"""),
        # notch 1: past arch_decomp_setup
        ("""	}

	output_data		= (unsigned char *)output_start;""", """	}

	{
		volatile unsigned short * fb = (volatile unsigned short *) 0x9eb74000;
		unsigned long i;
		for (i = 0; i != 0x80000; i++)
			fb[i] = 0xf800;
	}

	output_data		= (unsigned char *)output_start;"""),
        # notch 3: decompression finished
        ("""		putstr(" done, booting the kernel.\\n");
}""", """		putstr(" done, booting the kernel.\\n");
	{
		volatile unsigned short * fb = (volatile unsigned short *) 0x9eb74000;
		unsigned long i;
		for (i = 0; i != 0x80000; i++)
			fb[i] = 0x001f;
	}
}"""),
        # notch 2: an error() was hit
        ("""void error(char *x)
{
	arch_error(x);""", """void error(char *x)
{
	{
		volatile unsigned short * fb = (volatile unsigned short *) 0x9eb74000;
		unsigned long i;
		for (i = 0; i != 0x80000; i++)
			fb[i] = 0x07e0;
	}

	arch_error(x);"""),
    ], base=kernel_root)

    # notch 4: MMU is on here, just before entering start_kernel
    patch('arch/arm/kernel/head-common.S', [
        ("""	b	start_kernel
ENDPROC(__mmap_switched)""", """	movw	r4, #0x4000
	movt	r4, #0xdeb7
	ldr	r5, =0x80000
	movw	r3, #0xffe0
1:	strh	r3, [r4], #2
	subs	r5, r5, #1
	bne	1b
	b	start_kernel
ENDPROC(__mmap_switched)"""),
    ], base=kernel_root)

# ---------------------------------------------------------------------------
# Agent: Makefile arm/32 target
# ---------------------------------------------------------------------------

patch('src/barebone/agent/linux/Makefile', [
    ('else\n$(error Unsupported ARCH', '''else ifeq ($(ARCH)-$(BITS),arm-32)
RUST_TARGET ?= armv7a-unknown-none-pic
SDK_ARCH ?= arm
AGENT_RUSTFLAGS ?=
AGENT_CFLAGS ?= --target=armv7a-none-eabi -mfloat-abi=soft -mfpu=none
else
$(error Unsupported ARCH'''),
])

patch('src/barebone/agent/src/linux/spawn.rs', [
    # The exec tracepoint callback runs in atomic context ("scheduling while
    # atomic" in dmesg): no Vec allocation there. Park the id and let the loop
    # move it into the list.
    ("""pub fn note_a_held_spawn(id: u32, program: *const u8) {
    let said = unsafe { core::ffi::CStr::from_ptr(program.cast()) };
    unsafe { held_spawns() }.push((id, said.to_bytes().to_vec()));
}""",
     """pub fn note_a_held_spawn(id: u32, _program: *const u8) {
    HELD_ID.store(id, Ordering::Release);
}

static HELD_ID: AtomicU32 = AtomicU32::new(0);"""),
    ("""pub fn tell_of_held_spawns(say: &mut dyn FnMut(u32, &[u8])) {
    for (id, program) in core::mem::take(unsafe { held_spawns() }) {
        say(id, &program);
    }
}""",
     """pub fn tell_of_held_spawns(say: &mut dyn FnMut(u32, &[u8])) {
    let id = HELD_ID.swap(0, Ordering::AcqRel);
    if id != 0 {
        crate::kernel::log(\"frida: held id drained\\0\");
        unsafe { held_spawns() }.push((id, b\"spawn\".to_vec()));
    }
    for (id, program) in core::mem::take(unsafe { held_spawns() }) {
        say(id, &program);
    }
}"""),
    # The loop only calls the reporting path when this says yes, and the id
    # parked by the exec callback is not in the list yet.
    ("""pub fn a_spawn_is_held() -> bool {
    !unsafe { held_spawns() }.is_empty()
}""",
     """pub fn a_spawn_is_held() -> bool {
    HELD_ID.load(Ordering::Acquire) != 0 || !unsafe { held_spawns() }.is_empty()
}"""),
])

patch('src/barebone/agent/src/lib.rs', [
    # Is the held spawn ever handed to the hostlink?
    ("""    kernel::tell_of_held_spawns(&mut |id, program| {
        let said = alloc::ffi::CString::new(program).unwrap();
        tell_the_host_of_a_spawn(id, said.as_ptr() as *const u8);
    });""",
     """    kernel::tell_of_held_spawns(&mut |id, program| {
        crate::kernel::log(\"frida: reporting held\\0\");
        let said = alloc::ffi::CString::new(program).unwrap();
        tell_the_host_of_a_spawn(id, said.as_ptr() as *const u8);
    });"""),
])

patch('src/barebone/agent/src/lib.rs', [
    # On Linux the main loop never calls serve_the_kernel_half (that watch is
    # only installed for blob/xnu builds), so a held spawn is never reported.
    ("""        loop {
            #[cfg(not(any(feature = \"blob\", feature = \"xnu-core\")))]
            transport_get_unchecked().process();

            if stop_requested() {
                return;
            }

            g_main_context_iteration (main_context, 0);
            crate::kernel::wait (crate::glib::wakeup_token (), Some (1_000), &mut || false);
        }""",
     """        loop {
            #[cfg(not(any(feature = \"blob\", feature = \"xnu-core\")))]
            transport_get_unchecked().process();

            #[cfg(feature = \"linux-injected\")]
            {
                kernel::drain_pending_spawn();
                kernel::tell_of_held_spawns(&mut |id, program| {
                    let said = alloc::ffi::CString::new(program).unwrap();
                    tell_the_host_of_a_spawn(id, said.as_ptr() as *const u8);
                });
            }

            if stop_requested() {
                return;
            }

            g_main_context_iteration (main_context, 0);
            crate::kernel::wait (crate::glib::wakeup_token (), Some (1_000), &mut || false);
        }"""),
])

# ---------------------------------------------------------------------------
# Module 70: zygote-fork gating (an app is forked, never exec'd) and the
# held-spawn park that linux_binprm's missing filename offset used to skip
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/injection.rs', [
    # The fork probe needs the tracepoint NAME on this 3.10 kernel, like the
    # exec probe, and the early return that disabled it is no longer wanted:
    # a zygote fork is the real app spawn.
    ("""fn watch_the_threads() {
    return;
    #[allow(unreachable_code)]
    if WATCHING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }

    unsafe {
        _tracepoint_probe_register(___tracepoint_sched_process_fork,
            THREAD_APPEARED_PROBE as *mut c_void, ptr::null_mut());
        _tracepoint_probe_register(___tracepoint_sched_process_exit,
            THREAD_LEFT_PROBE as *mut c_void, ptr::null_mut());
    }
}""",
     """fn watch_the_threads() {
    if WATCHING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }

    unsafe {
        let fork_name = *((___tracepoint_sched_process_fork as *const *const u8));
        _tracepoint_probe_register(fork_name as *mut c_void,
            THREAD_APPEARED_PROBE as *mut c_void, ptr::null_mut());
    }
}"""),
    # Register the fork probe as soon as gating turns on, before any attach.
    ("""pub fn hold_what_is_spawned() {
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }""",
     """pub fn hold_what_is_spawned() {
    watch_the_threads();
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }"""),
    # Hold a zygote child before it runs: that is where an app is born.
    ("""    if !SAID.swap(true, core::sync::atomic::Ordering::AcqRel) {
        super::native::log("frida: fork probe fired\\0");
    }
    note_a_thread(child as usize, false);""",
     """    if !SAID.swap(true, core::sync::atomic::Ordering::AcqRel) {
        super::native::log("frida: fork probe fired\\0");
    }
    if unsafe { super::spawn::hold_a_zygote_child(_parent as usize, child as usize) } {
        return;
    }
    note_a_thread(child as usize, false);"""),
    # linux_binprm.filename has no offset on this kernel, and the early
    # return on it meant the held id was never parked: report the hold
    # anyway, the name is only cosmetic.
    ("""    let Some(id) = id_of(task as usize) else {
        return;
    };
    let Some(at) = field_offset("linux_binprm", "filename") else {
        return;
    };
    super::spawn::note_a_held_spawn(id, unsafe {
        ((program as usize + at) as *const *const u8).read()
    });""",
     """    let Some(id) = id_of(task as usize) else {
        return;
    };
    let name = match field_offset("linux_binprm", "filename") {
        Some(at) => unsafe { ((program as usize + at) as *const *const u8).read() },
        None => ptr::null(),
    };
    super::spawn::note_a_held_spawn(id, name);"""),
])

patch('src/barebone/agent/src/linux/spawn.rs', [
    ("""use super::native;
use super::processes::task_with_id;""",
     """use super::layout::field_offset;
use super::native;
use super::processes::task_with_id;"""),
    # Say when the id is parked, and carry which kind of hold it is so the
    # host can tell a zygote child from an exec'd command.
    ("""pub fn note_a_held_spawn(id: u32, _program: *const u8) {
    HELD_ID.store(id, Ordering::Release);
}

static HELD_ID: AtomicU32 = AtomicU32::new(0);""",
     """pub fn note_a_held_spawn(id: u32, _program: *const u8) {
    HELD_ID.store(id, Ordering::Release);
    HELD_KIND.store(1, Ordering::Release);
    native::log("frida: held id parked\\0");
}

static HELD_ID: AtomicU32 = AtomicU32::new(0);
static HELD_KIND: AtomicU32 = AtomicU32::new(0);"""),
    ("""pub fn tell_of_held_spawns(say: &mut dyn FnMut(u32, &[u8])) {
    let id = HELD_ID.swap(0, Ordering::AcqRel);
    if id != 0 {
        crate::kernel::log("frida: held id drained\\0");
        unsafe { held_spawns() }.push((id, b"spawn".to_vec()));
    }""",
     """pub fn tell_of_held_spawns(say: &mut dyn FnMut(u32, &[u8])) {
    let id = HELD_ID.swap(0, Ordering::AcqRel);
    if id != 0 {
        let kind = HELD_KIND.swap(0, Ordering::AcqRel);
        crate::kernel::log("frida: held id drained\\0");
        let name = if kind == 2 { b"zygote".to_vec() } else { b"spawn".to_vec() };
        unsafe { held_spawns() }.push((id, name));
    }"""),
    ("""pub fn a_spawn_is_held() -> bool {
    HELD_ID.load(Ordering::Acquire) != 0 || !unsafe { held_spawns() }.is_empty()
}""",
     """pub fn a_spawn_is_held() -> bool {
    HELD_ID.load(Ordering::Acquire) != 0 || !unsafe { held_spawns() }.is_empty()
}

// Runs in the fork tracepoint, in atomic context: no allocation.
pub unsafe fn hold_a_zygote_child(parent: usize, child: usize) -> bool {
    let Some(comm_at) = field_offset("task_struct", "comm") else {
        return false;
    };
    let comm = (parent + comm_at) as *const u8;
    let wanted = b"zygote";
    let mut i = 0;
    while i < wanted.len() {
        if unsafe { comm.add(i).read() } != wanted[i] {
            return false;
        }
        i += 1;
    }

    let (Some(pid_at), Some(tgid_at)) = (field_offset("task_struct", "pid"),
            field_offset("task_struct", "tgid")) else {
        return false;
    };
    if unsafe { ((child + pid_at) as *const u32).read() }
            != unsafe { ((child + tgid_at) as *const u32).read() } {
        return false;
    }
    native::log("frida: zygote fork\\0");

    if !GATING.load(Ordering::Acquire) {
        return false;
    }
    let Some(id) = super::processes::id_of(child) else {
        return false;
    };

    native::send_signal(STOP, child);
    HELD_ID.store(id, Ordering::Release);
    HELD_KIND.store(2, Ordering::Release);
    native::log("frida: zygote fork held\\0");
    // No glib wakeup from the fork path: the main loop drains within a millisecond.

    true
}

const STOP: c_int = 19;"""),
])

# ---------------------------------------------------------------------------
# Module 71: gating holds zygote children only
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/injection.rs', [
    # Holding every exec wedges the launch commands themselves (they are the
    # first execs after gating turns on), and an app is forked from zygote,
    # never exec'd. The fork probe is the whole gate.
    ("""pub fn hold_what_is_spawned() {
    watch_the_threads();
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }

    unsafe {
        let tp = ___tracepoint_sched_process_exec as usize;
        let reg = _tracepoint_probe_register as usize;
        super::native::log(if reg == 0xc0099428 {
            "frida: reg matches\\0"
        } else {
            "frida: reg differs\\0"
        });
        let key_before = ((tp + 4) as *const u32).read();
        let funcs_before = ((tp + 16) as *const u32).read();
        super::native::log(if key_before != 0 { "frida: key on\\0" } else { "frida: key off\\0" });
        super::native::log(if funcs_before != 0 { "frida: funcs set\\0" } else { "frida: funcs empty\\0" });
        let tp_name = *((___tracepoint_sched_process_exec as *const *const u8));
        let registered = _tracepoint_probe_register(tp_name as *mut c_void,
            EXEC_PROBE as *mut c_void, ptr::null_mut());
        let digits = b"0123456789abcdef";
        let code = (registered as u32) & 0xff;
        let mut line = [b'f',b'r',b'i',b'd',b'a',b':',b'r',b'e',b't',b' ',b'0',b'x',0,0,0];
        line[12] = digits[(code >> 4) as usize];
        line[13] = digits[(code & 0xf) as usize];
        super::native::log(core::str::from_utf8(&line).unwrap());
        let key_after = ((tp + 4) as *const u32).read();
        let funcs_after = ((tp + 16) as *const u32).read();
        super::native::log(if key_after != 0 { "frida: key now on\\0" } else { "frida: key now off\\0" });
        super::native::log(if funcs_after != 0 { "frida: funcs now set\\0" } else { "frida: funcs now empty\\0" });
        super::native::log(if registered == 0 {
            "frida: exec probe registered\\0"
        } else {
            "frida: exec probe register failed\\0"
        });
    }
}
""",
     """pub fn hold_what_is_spawned() {
    watch_the_threads();
    if HOLDING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
}"""),
])

# ---------------------------------------------------------------------------
# Module 72: find zygote by what the kernel really calls it
# ---------------------------------------------------------------------------

patch('src/barebone/agent/src/linux/spawn.rs', [
    # /proc/<zygote>/comm is "main" on this ROM (ps shows the argv[0]
    # "zygote"), so matching the comm against "zygote" never held a child.
    # Zygote is the "main" task whose parent is init.
    ("""pub unsafe fn hold_a_zygote_child(parent: usize, child: usize) -> bool {
    let Some(comm_at) = field_offset("task_struct", "comm") else {
        return false;
    };
    let comm = (parent + comm_at) as *const u8;
    let wanted = b"zygote";
    let mut i = 0;
    while i < wanted.len() {
        if unsafe { comm.add(i).read() } != wanted[i] {
            return false;
        }
        i += 1;
    }

    let (Some(pid_at), Some(tgid_at)) = (field_offset("task_struct", "pid"),
            field_offset("task_struct", "tgid")) else {
        return false;
    };
    if unsafe { ((child + pid_at) as *const u32).read() }
            != unsafe { ((child + tgid_at) as *const u32).read() } {
        return false;
    }
    native::log("frida: zygote fork\\0");

    if !GATING.load(Ordering::Acquire) {
        return false;
    }
    let Some(id) = super::processes::id_of(child) else {
        return false;
    };

    native::send_signal(STOP, child);
    HELD_ID.store(id, Ordering::Release);
    HELD_KIND.store(2, Ordering::Release);
    native::log("frida: zygote fork held\\0");
    // No glib wakeup from the fork path: the main loop drains within a millisecond.

    true
}

const STOP: c_int = 19;""",
     """pub unsafe fn hold_a_zygote_child(parent: usize, child: usize) -> bool {
    let Some(comm_at) = field_offset("task_struct", "comm") else {
        return false;
    };
    // Zygote's main thread is comm "main" on this ROM (its argv[0] is
    // "zygote"), and its parent is init: that pair identifies the app forker.
    if !unsafe { says(parent, comm_at, b"main") } {
        return false;
    }
    let Some(parent_at) = field_offset("task_struct", "real_parent") else {
        return false;
    };
    let grandparent = unsafe { ((parent + parent_at) as *const usize).read() };
    if !unsafe { says(grandparent, comm_at, b"init") } {
        return false;
    }

    let (Some(pid_at), Some(tgid_at)) = (field_offset("task_struct", "pid"),
            field_offset("task_struct", "tgid")) else {
        return false;
    };
    if unsafe { ((child + pid_at) as *const u32).read() }
            != unsafe { ((child + tgid_at) as *const u32).read() } {
        return false;
    }
    native::log("frida: zygote fork\\0");

    if !GATING.load(Ordering::Acquire) {
        return false;
    }
    let Some(id) = super::processes::id_of(child) else {
        return false;
    };

    native::send_signal(STOP, child);
    HELD_ID.store(id, Ordering::Release);
    HELD_KIND.store(2, Ordering::Release);
    native::log("frida: zygote fork held\\0");
    // No glib wakeup from the fork path: the main loop drains within a millisecond.

    true
}

unsafe fn says(task: usize, at: usize, wanted: &[u8]) -> bool {
    let comm = (task + at) as *const u8;
    let mut i = 0;
    while i < wanted.len() {
        if unsafe { comm.add(i).read() } != wanted[i] {
            return false;
        }
        i += 1;
    }
    true
}

const STOP: c_int = 19;"""),
])

# ---------------------------------------------------------------------------
# Module 73: task_struct.comm is not in the layout the kernel half reads
# ---------------------------------------------------------------------------

patch('src/barebone/agent/linux/frida-kmod.c', [
    # field_offset () only knows the fields listed in frida_kmod_layout (this
    # kernel has no BTF). comm was missing, so the zygote test and the
    # frida-server skip both silently read None and did nothing.
    ("""  FRIDA_FIELD (task_struct, tgid),""",
     """  FRIDA_FIELD (task_struct, tgid),
  FRIDA_FIELD (task_struct, comm),"""),
])
