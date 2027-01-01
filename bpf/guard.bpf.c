// SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only
//
// The policy, in the kernel. "make bpf" compiles it into internal/guard, where the
// loader embeds it: commit both together.
#include "kernel.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define MG_AF_INET 2
#define MG_AF_INET6 10
#define MG_SOCK_STREAM 1
#define MG_IPPROTO_TCP 6
#define MG_EPERM 1
#define MG_S_IFMT 0170000
#define MG_S_IFSOCK 0140000
#define MG_SOCKFS_MAGIC 0x534F434B
#define MG_MAY_WRITE 2
#define MG_MAY_READ 4

// An address in its only form here: 16 bytes in the order of the network, and IPv4
// as ::ffff:a.b.c.d.
struct address {
    __u8 bytes[16];
};

// A user, a program, an address and a port. Each user and program that may reach an
// address has an entry with port 0, which says whether that means any port.
struct grant {
    __u64 ino;
    __u32 dev;
    __u32 uid;
    struct address ip;
    __u32 port; // host byte order
    __u32 zero;
};

// The value of a grant.
#define MG_GRANTED 1    // with port 0: at any port
#define MG_SOME_PORTS 2 // only with port 0: the ports have entries of their own

struct policy {
    __u32 observe; // not zero: report what would be refused, and let it through
};

// Why something is refused.
enum reason {
    NO_GRANT = 1,
    WRONG_PORT,
    NOT_TCP,
    USERS_DIFFER, // real and effective
    NOT_KNOWN,    // a read of the kernel's memory failed
};

// Refusals with the same key are one line in the log, with a count.
struct refusal_key {
    __u64 ino;
    __u32 dev;
    __u32 uid, euid;
    struct address ip; // zero if not known
    __u32 port;        // host byte order
    __u32 reason;
    __u32 zero;
};

struct refusal {
    __u64 count;
    __u64 since; // tells an entry from an older one that was pushed out
    __u32 pid;   // of the first
    __u32 unused;
    char name[64]; // of the file of the program, without its directory
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct address);
    __type(value, __u8);
} protected SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768); // 16384 grants, and their entries with port 0
    __type(key, struct grant);
    __type(value, __u8);
} allowed SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct policy);
} settings SEC(".maps");

static __always_inline struct policy *get_policy(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&settings, &zero);
}

// The refusals of late. When it is full, the oldest entry goes.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct refusal_key);
    __type(value, struct refusal);
} refusals SEC(".maps");

// How many there were in all, whatever happens to the single entries.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} refused SEC(".maps");

// Wakes the loader for each new entry of refusals, with its key.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} refusal_events SEC(".maps");

struct endpoint {
    struct address ip;
    __u16 port; // host byte order
};

// Who acts: the program and both users. NOT_KNOWN if one of them cannot be read.
static __always_inline int identify(struct refusal_key *who, struct file **program)
{
    struct task_struct *task = bpf_get_current_task_btf();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    who->uid = who->euid = (__u32)-1;
    if (!cred || BPF_CORE_READ_INTO(&who->uid, cred, uid.val) ||
        BPF_CORE_READ_INTO(&who->euid, cred, euid.val))
        return NOT_KNOWN;
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm)
        return NOT_KNOWN;
    struct file *exe = BPF_CORE_READ(mm, exe_file);
    if (!exe)
        return NOT_KNOWN;
    *program = exe;
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    if (!inode)
        return NOT_KNOWN;
    unsigned long ino = 0;
    if (BPF_CORE_READ_INTO(&ino, inode, i_ino) ||
        BPF_CORE_READ_INTO(&who->dev, inode, i_sb, s_dev) || !ino)
        return NOT_KNOWN;
    who->ino = ino;
    return 0;
}

// Refuses, or lets through if the policy only observes. All the rest of it is for
// the log: whatever fails there does not change the answer.
static __noinline int refuse(struct endpoint *e, __u32 reason)
{
    struct refusal_key key = {};
    struct file *exe = NULL;
    struct policy *p = get_policy();
    int answer = p && p->observe ? 0 : -MG_EPERM;

    identify(&key, &exe);
    key.reason = reason;
    if (e) {
        key.ip = e->ip;
        key.port = e->port;
    }
    struct refusal *known = bpf_map_lookup_elem(&refusals, &key);
    if (known) {
        __sync_fetch_and_add(&known->count, 1);
    } else {
        struct refusal first = {};
        first.count = 1;
        first.since = bpf_ktime_get_ns();
        first.pid = bpf_get_current_pid_tgid() >> 32;
        const unsigned char *name = exe ? BPF_CORE_READ(exe, f_path.dentry, d_name.name) : NULL;
        if (name)
            bpf_probe_read_kernel_str(first.name, sizeof(first.name), name);
        if (!bpf_map_update_elem(&refusals, &key, &first, BPF_NOEXIST)) {
            bpf_ringbuf_output(&refusal_events, &key, sizeof(key), 0);
        } else {
            // another CPU was faster
            known = bpf_map_lookup_elem(&refusals, &key);
            if (known)
                __sync_fetch_and_add(&known->count, 1);
        }
    }
    // last, so that the loader never counts more of them one by one than in all
    __u32 zero = 0;
    __u64 *total = bpf_map_lookup_elem(&refused, &zero);
    if (total)
        __sync_fetch_and_add(total, 1);
    return answer;
}

// Zero if the user and program that act now have a grant for this, or else the reason.
static __always_inline int authorized(struct endpoint *e)
{
    struct refusal_key who = {};
    struct file *exe = NULL;
    int reason = identify(&who, &exe);
    if (reason)
        return reason;
    if (who.uid != who.euid)
        return USERS_DIFFER;
    struct grant key = {.ino = who.ino, .dev = who.dev, .uid = who.uid, .ip = e->ip};
    __u8 *ports = bpf_map_lookup_elem(&allowed, &key);
    if (!ports)
        return NO_GRANT;
    if (*ports == MG_GRANTED)
        return 0;
    key.port = e->port;
    // with port 0 it would find the same entry again
    return key.port && bpf_map_lookup_elem(&allowed, &key) ? 0 : WRONG_PORT;
}

// Fixed userspace sockaddr ABI; avoid depending on optional BTF types.
struct addr4 {
    __u16 family, port;
    __u32 ip;
};

struct addr6 {
    __u16 family, port;
    __u32 flow;
    __u8 ip[16];
};

static __always_inline struct address from_ip4(__u32 ip)
{
    struct address a = {};
    a.bytes[10] = a.bytes[11] = 0xff;
    __builtin_memcpy(a.bytes + 12, &ip, 4);
    return a;
}

// Reads the address that a program gave. Returns 1 if it is one of IPv4 or IPv6, 0
// if not, and -1 if the kernel cannot read it, which the caller refuses. In a
// message an address without a family counts as IPv4, as it does for the kernel; for
// connect it means to disconnect.
static __always_inline int read_addr(void *address, int len, int message, struct endpoint *e)
{
    __u16 family = 0;
    if (!address || len < 2)
        return 0;
    if (bpf_probe_read_kernel(&family, sizeof(family), address))
        return -1;
    if ((family == MG_AF_INET || (message && !family)) && len >= 16) {
        struct addr4 a = {};
        if (bpf_probe_read_kernel(&a, sizeof(a), address))
            return -1;
        e->ip = from_ip4(a.ip);
        e->port = bpf_ntohs(a.port);
        return 1;
    }
    if (family == MG_AF_INET6 && len >= 24) {
        struct addr6 a = {};
        if (bpf_probe_read_kernel(&a, sizeof(a), address))
            return -1;
        __builtin_memcpy(&e->ip, a.ip, sizeof(e->ip));
        e->port = bpf_ntohs(a.port);
        return 1;
    }
    return 0;
}

// Read the actual socket peer rather than the address supplied by the
// application. An unconnected TCP socket has no protected remote peer.
// Return 1 for a peer of IPv4 or IPv6, 0 otherwise, -1 if a read fails.
static __always_inline int read_peer(struct socket *sock, struct endpoint *e)
{
    struct sock *sk = NULL;
    if (BPF_CORE_READ_INTO(&sk, sock, sk))
        return -1;
    if (!sk)
        return 0;
    __u16 family = 0, port = 0;
    if (BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family))
        return -1;
    if (family != MG_AF_INET && family != MG_AF_INET6)
        return 0;
    if (BPF_CORE_READ_INTO(&port, sk, __sk_common.skc_dport))
        return -1;
    e->port = bpf_ntohs(port);
    if (family == MG_AF_INET) {
        __u32 ip = 0;
        if (BPF_CORE_READ_INTO(&ip, sk, __sk_common.skc_daddr))
            return -1;
        e->ip = from_ip4(ip);
        return 1;
    }
    struct in6_addr a = {};
    if (BPF_CORE_READ_INTO(&a, sk, __sk_common.skc_v6_daddr))
        return -1;
    __builtin_memcpy(&e->ip, &a, sizeof(e->ip));
    return 1;
}

static __always_inline int check_endpoint(struct socket *sock, struct endpoint *e)
{
    // first, as nearly all traffic ends here
    if (!bpf_map_lookup_elem(&protected, &e->ip))
        return 0;

    // Only TCP stream connections are allowed to this IP. Other address-based
    // connect/send attempts to the IP are refused. This is not a packet firewall.
    if (BPF_CORE_READ(sock, type) != MG_SOCK_STREAM)
        return refuse(e, NOT_TCP);
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk || BPF_CORE_READ(sk, sk_protocol) != MG_IPPROTO_TCP)
        return refuse(e, NOT_TCP);
    // Deliberately use the CURRENT task, not the socket creator's UID.
    int reason = authorized(e);
    return reason ? refuse(e, reason) : 0;
}

static __always_inline int check_destination(struct socket *sock, void *address, int len, int message)
{
    struct endpoint e = {};
    int parsed = read_addr(address, len, message, &e);
    if (parsed < 0)
        return refuse(NULL, NOT_KNOWN);
    return parsed ? check_endpoint(sock, &e) : 0;
}

static __always_inline int check_peer(struct socket *sock)
{
    struct endpoint e = {};
    int parsed = read_peer(sock, &e);
    if (parsed < 0)
        return refuse(NULL, NOT_KNOWN);
    return parsed ? check_endpoint(sock, &e) : 0;
}

// Only real sockfs socket files have a struct socket in private_data.
// Never interpret regular files, filesystem Unix socket pathnames, tun/tap,
// etc. as struct socket. This also keeps unrelated file I/O on a short path.
static __always_inline int check_socket_file(struct file *file)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || (BPF_CORE_READ(inode, i_mode) & MG_S_IFMT) != MG_S_IFSOCK)
        return 0;
    if (BPF_CORE_READ(inode, i_sb, s_magic) != MG_SOCKFS_MAGIC)
        return 0;
    struct socket *sock = BPF_CORE_READ(file, private_data);
    if (!sock)
        return 0; // e.g. O_PATH on a socket inode has no usable socket.
    return check_peer(sock);
}

SEC("lsm/socket_connect")
int BPF_PROG(mg_connect, struct socket *sock, struct sockaddr *address,
             int addrlen, int ret)
{
    if (ret)
        return ret;
    return check_destination(sock, address, addrlen, 0);
}

// Check both a supplied address (including TCP Fast Open) and the actual
// connected peer. A caller cannot avoid reauthorization by passing an
// unrelated msg_name on a connected TCP socket.
SEC("lsm/socket_sendmsg")
int BPF_PROG(mg_sendmsg, struct socket *sock, struct msghdr *msg,
             int size, int ret)
{
    if (ret)
        return ret;
    int decision = check_peer(sock);
    if (decision)
        return decision;
    void *name = NULL;
    int len = 0;
    if (BPF_CORE_READ_INTO(&name, msg, msg_name) ||
        BPF_CORE_READ_INTO(&len, msg, msg_namelen))
        return refuse(NULL, NOT_KNOWN);
    return check_destination(sock, name, len, 1);
}

// For connected sockets the source address is the actual kernel peer;
// msg_name on receive is an output buffer, not an authorized address.
SEC("lsm/socket_recvmsg")
int BPF_PROG(mg_recvmsg, struct socket *sock, struct msghdr *msg,
             int size, int flags, int ret)
{
    if (ret)
        return ret;
    return check_peer(sock);
}

// Refuse installation of an already-connected protected socket into an
// unauthorized receiver through paths using security_file_receive (e.g.
// SCM_RIGHTS). An unconnected socket is checked again when it connects.
SEC("lsm/file_receive")
int BPF_PROG(mg_file_receive, struct file *file, int ret)
{
    if (ret)
        return ret;
    return check_socket_file(file);
}

// Reinforce ordinary fd I/O and VFS paths such as splice/sendfile where
// security_file_permission is invoked. Socket hooks still cover direct
// send/recv syscalls that may not go through VFS read/write.
SEC("lsm/file_permission")
int BPF_PROG(mg_file_permission, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    if (!(mask & (MG_MAY_READ | MG_MAY_WRITE)))
        return 0;
    return check_socket_file(file);
}

// These optional hooks have no socket destination. They are NOT loaded or
// attached in compatible mode. In audit mode they preserve prior decisions;
// strict deliberately refuses all new SQPOLL and explicit credential overrides.
#define MG_URING_AUDIT 1
#define MG_URING_STRICT 2
#define MG_URING_SQPOLL 0
#define MG_URING_OVERRIDE 1
#define MG_URING_DROPPED 2

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} uring_mode SEC(".maps");

// Counters remain useful even if the bounded telemetry ring is full.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u64);
} uring_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} uring_events SEC(".maps");

struct uring_event {
    __u64 pid_tgid;
    __u32 uid, euid;
    __u32 requested_uid, requested_euid;
    __u32 kind, denied;
    char comm[16];
};

static __always_inline void count_uring(__u32 key)
{
    __u64 *count = bpf_map_lookup_elem(&uring_stats, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline int check_uring(__u32 kind, const struct cred *requested, int ret)
{
    // Do not change or count an earlier LSM denial as our own.
    if (ret)
        return ret;
    __u32 zero = 0;
    __u32 *mode = bpf_map_lookup_elem(&uring_mode, &zero);
    // The loader sets and freezes this before attaching; fail closed if
    // unexpectedly missing or invalid.
    if (!mode || (*mode != MG_URING_AUDIT && *mode != MG_URING_STRICT))
        return -MG_EPERM;
    int deny = *mode == MG_URING_STRICT;
    count_uring(kind);

    // Events are diagnostic only. Failure to emit never changes the policy.
    struct uring_event e = {};
    e.pid_tgid = bpf_get_current_pid_tgid();
    e.kind = kind;
    e.denied = deny;
    e.uid = e.euid = e.requested_uid = e.requested_euid = (__u32)-1;
    struct task_struct *task = bpf_get_current_task_btf();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    if (cred) {
        __u32 v = 0;
        if (!BPF_CORE_READ_INTO(&v, cred, uid.val))
            e.uid = v;
        if (!BPF_CORE_READ_INTO(&v, cred, euid.val))
            e.euid = v;
    }
    if (requested) {
        __u32 v = 0;
        if (!BPF_CORE_READ_INTO(&v, requested, uid.val))
            e.requested_uid = v;
        if (!BPF_CORE_READ_INTO(&v, requested, euid.val))
            e.requested_euid = v;
    }
    bpf_get_current_comm(e.comm, sizeof(e.comm));
    if (bpf_ringbuf_output(&uring_events, &e, sizeof(e), 0))
        count_uring(MG_URING_DROPPED);

    return deny ? -MG_EPERM : 0;
}

SEC("lsm/uring_sqpoll")
int BPF_PROG(mg_uring_sqpoll, int ret)
{
    return check_uring(MG_URING_SQPOLL, NULL, ret);
}

SEC("lsm/uring_override_creds")
int BPF_PROG(mg_uring_override, const struct cred *new, int ret)
{
    return check_uring(MG_URING_OVERRIDE, new, ret);
}

char LICENSE[] SEC("license") = "GPL";
