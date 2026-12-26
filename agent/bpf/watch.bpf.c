// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// Runs inside the Linux kernel and reports what programs do. It only observes:
// nothing here can stop or change anything.
//
// The kernel lets only GPL-compatible programs read its memory, hence the licence
// of this one file. Types list just the fields in use; the loader looks up where
// the running kernel keeps them (CO-RE), so one build fits every kernel since 5.8, and the 4.18 of Red Hat 8.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int s32;
typedef long long s64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static inline __attribute__((always_inline))
#define LOOKUP __attribute__((preserve_access_index))

static void *(*map_lookup)(void *map, const void *key) = (void *)1;
static long (*map_update)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*map_delete)(void *map, const void *key) = (void *)3;
static u64 (*get_pid_tgid)(void) = (void *)14;
static u64 (*get_uid_gid)(void) = (void *)15;
static struct task_struct *(*get_task)(void) = (void *)35;
static long (*read_user)(void *dst, u32 size, const void *src) = (void *)112;
static long (*read_kernel)(void *dst, u32 size, const void *src) = (void *)113;
static long (*read_kernel_str)(void *dst, u32 size, const void *src) = (void *)115;
static u64 (*ktime_boot)(void) = (void *)125;
static long (*ring_output)(void *ring, void *data, u64 size, u64 flags) = (void *)130;

#define GET(dst, src) read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))
#define ABOUT(field, what) __builtin_preserve_field_info(field, what)
#define HAS(field) ABOUT(field, 2)

struct qstr { const u8 *name; } LOOKUP;
struct super_block;
struct inode { u16 i_mode; unsigned long i_ino; } LOOKUP;
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; } LOOKUP;
struct vfsmount { struct dentry *mnt_root; } LOOKUP;
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; } LOOKUP;
struct path { struct vfsmount *mnt; struct dentry *dentry; } LOOKUP;
struct file { u32 f_mode; struct path f_path; } LOOKUP;
struct mm_struct { unsigned long arg_start, arg_end; struct file *exe_file; } LOOKUP;
struct fs_struct { struct path pwd; } LOOKUP;
typedef struct { u32 val; } kuid_t;
struct cred { kuid_t uid, euid, suid; } LOOKUP;
struct signal_struct { struct { int counter; } live; int group_exit_code; } LOOKUP;
struct task_struct {
	s32 pid, tgid;
	struct task_struct *real_parent, *group_leader;
	u64 start_boottime;
	struct mm_struct *mm;
	struct fs_struct *fs;
	const struct cred *cred;
	struct signal_struct *signal;
	int exit_code;
	kuid_t loginuid;
} LOOKUP;
/* The name before Linux 5.5, still used by Red Hat 8. */
struct task_struct___old { u64 real_start_time; } LOOKUP;
struct in6_addr { u8 b[16]; };
struct sock_common {
	u32 skc_daddr, skc_rcv_saddr;
	u16 skc_dport, skc_num, skc_family;
	struct in6_addr skc_v6_daddr, skc_v6_rcv_saddr;
} LOOKUP;
struct sock { struct sock_common __sk_common; u16 sk_protocol; } LOOKUP;
struct msghdr { void *msg_name; } LOOKUP;
struct module { char name[56]; } LOOKUP;

#if defined(__TARGET_ARCH_x86)
struct regs { u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di; };
#define ARG1(c) ((void *)(c)->di)
#define ARG2(c) ((void *)(c)->si)
#define ARG3(c) ((void *)(c)->dx)
#define ARG4(c) ((void *)(c)->cx)
#define RESULT(c) ((void *)(c)->ax)
#elif defined(__TARGET_ARCH_arm64)
struct regs { u64 regs[31]; };
#define ARG1(c) ((void *)(c)->regs[0])
#define ARG2(c) ((void *)(c)->regs[1])
#define ARG3(c) ((void *)(c)->regs[2])
#define ARG4(c) ((void *)(c)->regs[3])
#define RESULT(c) ((void *)(c)->regs[0])
#else
#error "unknown processor"
#endif

// Two ways to be called when a kernel function starts. The first is faster and needs
// fewer rights. The second works on older kernels, and there only for root.
#define ON1(name, function) \
	INLINE int name(void *); \
	SEC("fentry/" #function) int name##_new(u64 *c) { return name((void *)c[0]); } \
	SEC("kprobe/" #function) int name##_old(struct regs *c) { return name(ARG1(c)); }
#define ON2(name, function) \
	INLINE int name(void *, void *); \
	SEC("fentry/" #function) int name##_new(u64 *c) { return name((void *)c[0], (void *)c[1]); } \
	SEC("kprobe/" #function) int name##_old(struct regs *c) { return name(ARG1(c), ARG2(c)); }
#define ON4(name, function) \
	INLINE int name(void *, void *, void *, void *); \
	SEC("fentry/" #function) int name##_new(u64 *c) { return name((void *)c[0], (void *)c[1], (void *)c[2], (void *)c[3]); } \
	SEC("kprobe/" #function) int name##_old(struct regs *c) { return name(ARG1(c), ARG2(c), ARG3(c), ARG4(c)); }

#define MAP(name, kind, k, v, n) \
	struct { int (*type)[kind]; int (*max_entries)[n]; k *key; v *value; } name SEC(".maps")
enum { HASH = 1, PERCPU_ARRAY = 6, LRU_HASH = 9, RINGBUF = 27 };

struct { int (*type)[RINGBUF]; int (*max_entries)[4 << 20]; } events SEC(".maps");
// Events that found no room, per kind of trouble.
MAP(lost, PERCPU_ARRAY, u32, u64, 1);

enum kind { FORK = 1, EXEC, EXIT, CONNECT, CONNECT_FAILED, ACCEPT, LISTEN, UDP, FILE_WRITE, FILE_CREATE, FILE_MOVE, FILE_DELETE, FILE_MODE, TRACE, MODULE, ROOT };

struct head {
	u32 kind, pid, ppid, uid;
	u64 time, start;
	// What these mean depends on the kind.
	u32 a, b, c;
	u16 len1, len2;
};

struct net { struct head h; u8 local[16], remote[16]; u16 lport, rport, family, pad; };

#define NAME 256
#define PATHS 8192
#define ARGS 4096
struct big { struct head h; u8 data[PATHS + ARGS + NAME]; u64 owner; u32 at, depth, hit; };
MAP(scratch, PERCPU_ARRAY, u32, struct big, 4);

// Folders and files to report changes of, by inode number. 1: this and what is
// directly inside. 2: everything below as well.
MAP(watched, HASH, u64, u32, 20000);

struct caller { u32 pid, uid; };
MAP(connecting, LRU_HASH, u64, struct caller, 16384);
struct talk { u8 addr[16]; u32 pid; u32 port; };
MAP(talks, LRU_HASH, struct talk, u64, 16384);

INLINE void count_lost(void)
{
	u32 zero = 0;
	u64 *n = map_lookup(&lost, &zero);
	if (n)
		*n += 1;
}

INLINE void put(void *e, u64 size)
{
	if (ring_output(&events, e, size, 0))
		count_lost();
}

INLINE void fill(struct head *h, u32 kind)
{
	__builtin_memset(h, 0, sizeof(*h));
	h->kind = kind;
	h->pid = get_pid_tgid() >> 32;
	h->uid = (u32)get_uid_gid();
	h->time = ktime_boot();
}

// A buffer too large for the stack. Another program on this processor may in rare
// cases take the same one. put_big notices that, and the event counts as lost.
INLINE struct big *get_big(u32 kind)
{
	u64 me = get_pid_tgid();
	u32 slot = (u32)me & 3;
	struct big *b = map_lookup(&scratch, &slot);
	if (!b) {
		count_lost();
		return 0;
	}
	b->owner = me;
	b->at = b->hit = 0;
	fill(&b->h, kind);
	return b;
}

INLINE void put_big(struct big *b)
{
	u32 used = b->at;
	if (b->owner != get_pid_tgid() || used > PATHS + ARGS) {
		count_lost();
		return;
	}
	put(b, sizeof(struct head) + used);
}

// Writes the names of a file and of the folders above it at b->at, innermost first.
// Every name ends in zero. Sets b->hit when one of them is watched.
//
// The counters live in the buffer, not in variables. The kernel checks every path a
// program can take, and would otherwise follow each possible count separately.
INLINE void walk(struct big *b, struct dentry *d, struct vfsmount *vm)
{
	struct mount *m = (void *)vm - (u64)__builtin_preserve_access_index(&((struct mount *)0)->mnt);
	struct dentry *root = 0, *up = 0;

	b->depth = 0;
	GET(root, vm->mnt_root);
	for (int i = 0; i < 40; i++) {
		if (d == root) {
			struct mount *above = 0;
			GET(above, m->mnt_parent);
			if (!above || above == m)
				return;
			GET(d, m->mnt_mountpoint);
			m = above;
			GET(root, m->mnt.mnt_root);
			continue;
		}
		if (!d)
			return;
		GET(up, d->d_parent);
		// No parent and not the root of a mount: a file without a folder, such as memfd.
		if (up == d && b->depth)
			return;
		struct inode *n = 0;
		u64 ino = 0;
		GET(n, d->d_inode);
		if (n)
			GET(ino, n->i_ino);
		u32 *how = map_lookup(&watched, &ino);
		if (how && (b->depth < 2 || *how & 2))
			b->hit = 1;
		const u8 *name = 0;
		GET(name, d->d_name.name);
		u32 at = b->at;
		if (at >= PATHS)
			return;
		long got = read_kernel_str(&b->data[at], NAME, name);
		if (got <= 0)
			return;
		b->at = at + (u32)got;
		b->depth++;
		if (up == d)
			return;
		d = up;
	}
}

INLINE u32 parent_of(struct task_struct *t)
{
	struct task_struct *p = 0;
	u32 pid = 0;
	GET(p, t->real_parent);
	if (p)
		GET(pid, p->tgid);
	return pid;
}
INLINE u64 start_of(struct task_struct *t)
{
	struct task_struct *l = 0;
	u64 s = 0;
	GET(l, t->group_leader);
	if (!l)
		return s;
	struct task_struct___old *o = (void *)l;
	if (HAS(l->start_boottime))
		GET(s, l->start_boottime);
	else if (HAS(o->real_start_time))
		GET(s, o->real_start_time);
	return s;
}

SEC("raw_tp/sched_process_fork") int on_fork(u64 *ctx)
{
	struct task_struct *child = (void *)ctx[1];
	struct head h;
	s32 pid = 0, tgid = 0;
	GET(pid, child->pid);
	GET(tgid, child->tgid);
	if (pid != tgid) // A thread
		return 0;
	fill(&h, FORK);
	h.ppid = parent_of(child);
	h.pid = tgid;
	h.start = start_of(child);
	put(&h, sizeof(h));
	return 0;
}

SEC("raw_tp/sched_process_exec") int on_exec(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	struct mm_struct *mm = 0;
	struct file *f = 0;
	struct dentry *d = 0;
	struct vfsmount *vm = 0;
	struct fs_struct *fs = 0;
	const struct cred *cr = 0;
	unsigned long from = 0, to = 0;
	struct big *b = get_big(EXEC);
	if (!b)
		return 0;
	b->h.ppid = parent_of(t);
	b->h.start = start_of(t);
	b->h.a = (u32)-1;
	if (HAS(t->loginuid))
		GET(b->h.a, t->loginuid.val);
	GET(cr, t->cred);
	if (cr)
		GET(b->h.b, cr->euid.val);
	GET(mm, t->mm);
	if (mm)
		GET(f, mm->exe_file);
	if (f) {
		GET(d, f->f_path.dentry);
		GET(vm, f->f_path.mnt);
		walk(b, d, vm);
	}
	b->h.len1 = b->at;
	GET(fs, t->fs);
	if (fs) {
		GET(d, fs->pwd.dentry);
		GET(vm, fs->pwd.mnt);
		walk(b, d, vm);
	}
	b->h.len2 = b->at - b->h.len1;
	if (mm) {
		GET(from, mm->arg_start);
		GET(to, mm->arg_end);
	}
	u64 n = to - from;
	b->h.c = n;
	if (n > ARGS - 1)
		n = ARGS - 1;
	n &= ARGS - 1;
	u32 at = b->at;
	if (at < PATHS && n && !read_user(&b->data[at], n, (void *)from))
		b->at = at + n;
	put_big(b);
	return 0;
}

SEC("raw_tp/sched_process_exit") int on_exit(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	struct signal_struct *s = 0;
	struct head h;
	int live = 0, code = 0;
	GET(s, t->signal);
	if (!s)
		return 0;
	GET(live, s->live.counter);
	if (live) // Other threads go on
		return 0;
	fill(&h, EXIT);
	GET(code, s->group_exit_code);
	if (!code)
		GET(code, t->exit_code);
	h.a = code;
	put(&h, sizeof(h));
	return 0;
}

INLINE int read_sock(struct net *e, struct sock *sk)
{
	GET(e->family, sk->__sk_common.skc_family);
	GET(e->lport, sk->__sk_common.skc_num);
	GET(e->rport, sk->__sk_common.skc_dport);
	e->rport = __builtin_bswap16(e->rport);
	if (e->family == 2) {
		GET(*(u32 *)e->local, sk->__sk_common.skc_rcv_saddr);
		GET(*(u32 *)e->remote, sk->__sk_common.skc_daddr);
	} else if (e->family == 10) {
		GET(e->local, sk->__sk_common.skc_v6_rcv_saddr);
		GET(e->remote, sk->__sk_common.skc_v6_daddr);
	} else {
		return 0;
	}
	return 1;
}

enum { ESTABLISHED = 1, SYN_SENT = 2, LISTENING = 10, TCP = 6 };

SEC("raw_tp/inet_sock_set_state") int on_state(u64 *ctx)
{
	struct sock *sk = (void *)ctx[0];
	int old = (int)ctx[1], now = (int)ctx[2];
	u64 key = (u64)sk;
	u64 protocol = 0;
	struct net e = {};

	if (now != SYN_SENT && old != SYN_SENT && now != LISTENING)
		return 0;
	// Until Linux 5.6 this was only some bits of a larger number.
	read_kernel(&protocol, ABOUT(sk->sk_protocol, 1), (void *)sk + ABOUT(sk->sk_protocol, 0));
	protocol = protocol << ABOUT(sk->sk_protocol, 4) >> ABOUT(sk->sk_protocol, 5);
	if ((u8)protocol != TCP)
		return 0;
	if (now == SYN_SENT) {
		// The only moment that still belongs to the program that connects.
		struct caller c = { get_pid_tgid() >> 32, (u32)get_uid_gid() };
		map_update(&connecting, &key, &c, 0);
		return 0;
	}
	if (now == LISTENING) {
		fill(&e.h, LISTEN);
	} else {
		struct caller *c = map_lookup(&connecting, &key);
		if (!c)
			return 0;
		fill(&e.h, now == ESTABLISHED ? CONNECT : CONNECT_FAILED);
		e.h.pid = c->pid;
		e.h.uid = c->uid;
		map_delete(&connecting, &key);
	}
	if (read_sock(&e, sk))
		put(&e, sizeof(e));
	return 0;
}

INLINE int accepted(struct sock *sk)
{
	struct net e = {};
	if (!sk)
		return 0;
	fill(&e.h, ACCEPT);
	if (read_sock(&e, sk))
		put(&e, sizeof(e));
	return 0;
}

// The result comes after the arguments. There were four until Linux 6.10, now two.
SEC("fexit/inet_csk_accept") int on_accept_four(u64 *c) { return accepted((void *)c[4]); }
SEC("fexit/inet_csk_accept") int on_accept_two(u64 *c) { return accepted((void *)c[2]); }
SEC("kretprobe/inet_csk_accept") int on_accept_old(struct regs *c) { return accepted(RESULT(c)); }

// Without a connection, each packet names its receiver. The same program talking to
// the same address counts once in ten minutes.
INLINE int udp(void *socket, void *message)
{
	struct sock *sk = socket;
	struct msghdr *msg = message;
	struct net e = {};
	void *name = 0;
	u16 family = 0;
	if (!read_sock(&e, sk))
		return 0;
	GET(name, msg->msg_name);
	if (name) {
		read_kernel(&family, 2, name);
		read_kernel(&e.rport, 2, name + 2);
		e.rport = __builtin_bswap16(e.rport);
		__builtin_memset(e.remote, 0, 16);
		if (family == 2)
			read_kernel(e.remote, 4, name + 4);
		else if (family == 10)
			read_kernel(e.remote, 16, name + 8);
		else
			return 0;
		e.family = family;
	}
	if (!e.rport)
		return 0;
	u32 *r = (u32 *)e.remote;
	if (e.family == 2 && e.remote[0] == 127)
		return 0;
	// This machine itself, or IPv4 inside IPv6, which passes the other function too.
	if (e.family == 10 && !r[0] && !r[1] && (r[2] == __builtin_bswap32(0xffff) || (!r[2] && r[3] == __builtin_bswap32(1))))
		return 0;
	fill(&e.h, UDP);
	struct talk t = {};
	__builtin_memcpy(t.addr, e.remote, 16);
	t.pid = e.h.pid;
	t.port = e.rport;
	u64 *last = map_lookup(&talks, &t);
	if (last && e.h.time - *last < 600000000000ULL)
		return 0;
	map_update(&talks, &t, &e.h.time, 0);
	put(&e, sizeof(e));
	return 0;
}
ON2(on_udp4, udp_sendmsg)
int on_udp4(void *sk, void *msg) { return udp(sk, msg); }
ON2(on_udp6, udpv6_sendmsg)
int on_udp6(void *sk, void *msg) { return udp(sk, msg); }

ON1(on_open, security_file_open)
int on_open(void *file)
{
	struct file *f = file;
	struct dentry *d = 0;
	struct vfsmount *vm = 0;
	struct inode *n = 0;
	u32 mode = 0;
	u16 type = 0;
	GET(mode, f->f_mode);
	if (!(mode & 2)) // Not for writing
		return 0;
	GET(d, f->f_path.dentry);
	GET(vm, f->f_path.mnt);
	if (!d || !vm)
		return 0;
	GET(n, d->d_inode);
	if (n)
		GET(type, n->i_mode);
	if ((type & 0170000) != 0100000) // Not a regular file
		return 0;
	struct big *b = get_big(mode & 0x100000 ? FILE_CREATE : FILE_WRITE);
	if (!b)
		return 0;
	walk(b, d, vm);
	b->h.len1 = b->at;
	if (b->hit)
		put_big(b);
	return 0;
}

ON4(on_rename, security_path_rename)
int on_rename(void *old_dir, void *old, void *new_dir, void *new_name)
{
	const struct path *from = old_dir, *to = new_dir;
	struct dentry *new = new_name;
	struct vfsmount *vm = 0, *vm2 = 0;
	struct inode *n = 0;
	u32 hit_old;
	struct big *b = get_big(FILE_MOVE);
	if (!b)
		return 0;
	GET(vm, from->mnt);
	GET(vm2, to->mnt);
	if (!vm || !vm2)
		return 0;
	walk(b, old, vm);
	b->h.len1 = b->at;
	hit_old = b->hit;
	b->hit = 0;
	walk(b, new, vm2);
	b->h.len2 = b->at - b->h.len1;
	b->h.a = hit_old | b->hit << 1;
	GET(n, new->d_inode);
	b->h.b = n != 0; // Takes the place of another file
	if (b->h.a)
		put_big(b);
	return 0;
}

ON2(on_unlink, security_path_unlink)
int on_unlink(void *folder, void *name)
{
	const struct path *dir = folder;
	struct vfsmount *vm = 0;
	struct big *b = get_big(FILE_DELETE);
	if (!b)
		return 0;
	GET(vm, dir->mnt);
	if (!vm)
		return 0;
	walk(b, name, vm);
	b->h.len1 = b->at;
	if (b->hit)
		put_big(b);
	return 0;
}

ON2(on_chmod, security_path_chmod)
int on_chmod(void *path, void *rights)
{
	const struct path *p = path;
	u32 mode = (u32)(u64)rights & 07777;
	struct dentry *d = 0;
	struct vfsmount *vm = 0;
	struct inode *n = 0;
	u16 before = 0;
	GET(d, p->dentry);
	GET(vm, p->mnt);
	if (!d || !vm)
		return 0;
	GET(n, d->d_inode);
	if (n)
		GET(before, n->i_mode);
	if ((before & 07777) == mode)
		return 0;
	struct big *b = get_big(FILE_MODE);
	if (!b)
		return 0;
	walk(b, d, vm);
	b->h.len1 = b->at;
	b->h.a = mode;
	b->h.b = before;
	// Rights of the owner for everyone who starts it matter anywhere on the disk.
	if (b->hit || ((before & 0170000) == 0100000 && mode & 06000))
		put_big(b);
	return 0;
}

ON2(on_trace, security_ptrace_access_check)
int on_trace(void *task, void *how)
{
	struct task_struct *other = task;
	struct head h;
	s32 target = 0;
	if (!((u64)how & 2)) // Only looking at it, as ps does
		return 0;
	fill(&h, TRACE);
	GET(target, other->tgid);
	if (target == h.pid)
		return 0;
	h.a = target;
	put(&h, sizeof(h));
	return 0;
}

SEC("raw_tp/module_load") int on_module(u64 *ctx)
{
	struct module *m = (void *)ctx[0];
	struct { struct head h; char name[56]; } e = {};
	fill(&e.h, MODULE);
	GET(e.name, m->name);
	put(&e, sizeof(e));
	return 0;
}

// Root rights for a program that had no way back to them: the usual end of an
// attack on the kernel. Starting a setuid program such as sudo keeps the real user,
// and what sudo does next starts with root as the saved user, so neither counts.
ON1(on_creds, commit_creds)
int on_creds(void *creds)
{
	const struct cred *new = creds, *old = 0;
	struct task_struct *t = get_task();
	kuid_t uid = {}, euid = {}, suid = {}, now = {};
	struct head h;
	GET(old, t->cred);
	if (!old)
		return 0;
	GET(uid, old->uid);
	GET(euid, old->euid);
	GET(suid, old->suid);
	GET(now, new->uid);
	if (!uid.val || !euid.val || !suid.val || now.val)
		return 0;
	fill(&h, ROOT);
	h.a = uid.val;
	put(&h, sizeof(h));
	return 0;
}

char licence[] SEC("license") = "Dual MIT/GPL";
