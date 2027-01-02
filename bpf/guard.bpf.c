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
#define MG_SOCK_DGRAM 2
#define MG_IPPROTO_TCP 6
#define MG_IPPROTO_UDP 17
#define MG_EPERM 1
#define MG_S_IFMT 0170000
#define MG_S_IFSOCK 0140000
#define MG_SOCKFS_MAGIC 0x534F434B
#define MG_MAY_WRITE 2
#define MG_MAY_READ 4
#define MG_FMODE_WRITE 2
#define MG_O_TRUNC 01000

// An address in its only form here: 16 bytes in the order of the network, and IPv4
// as ::ffff:a.b.c.d.
struct address {
    __u8 bytes[16];
};

// Tells a file from every other one. In policy_key and refusal_key it is without this
// struct, and with the fields in the same order.
struct file_id {
    __u64 ino;
    __u32 dev;
    __u32 gen; // changes when the file system uses the inode again
};

// What a policy is for: a program, a user, a protocol, an address and a port.
struct policy_key {
    __u64 ino; // zero, with the next two, for any program
    __u32 dev;
    __u32 gen; // changes when the file system uses the inode again
    struct address ip;
    __u32 uid;  // MG_ANY_USER for any
    __u32 port; // host byte order
    __u32 protocol;
    __u32 zero;
};

// No user has this number: the kernel uses it for "none".
#define MG_ANY_USER ((__u32)-1)

// The value of a policy. Programs, users and addresses with a policy always have an
// entry with port 0, which is for any port or says that the ports have their own.
#define MG_ALLOW 1
#define MG_DENY 2
#define MG_ALLOW_SOME 3 // ports
#define MG_DENY_SOME 4  // ports

struct settings {
    __u32 observe; // not zero: report what would be refused, and let it through
    __u32 zero;
    __u8 sum[32]; // of the configuration, for "policy show"
};

// Why something is refused.
enum reason {
    NO_POLICY = 1,
    WRONG_PORT,
    WRONG_PROTOCOL,
    USERS_DIFFER, // real and effective
    NOT_KNOWN,    // a read of the kernel's memory failed
    DENIED,       // by a policy
    WRITE,        // to the file of a program that has policies
};

// Refusals with the same key are one line in the log, with a count.
struct refusal_key {
    __u64 ino;
    __u32 dev;
    __u32 uid;
    __u32 euid;
    struct address ip; // zero if not known; for WRITE the file_id of what was written
    __u32 port;        // host byte order
    __u32 reason;
    __u32 gen; // of the inode
    __u32 protocol; // zero if not known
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
    __uint(max_entries, 32768); // 16384, and their entries with port 0
    __type(key, struct policy_key);
    __type(value, __u8);
} policies SEC(".maps");

// The programs of the policies, which nobody may write. The path is for "policy show":
// nothing here reads it.
struct program {
    char path[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); // the loader says how many there are
    __type(key, struct file_id);
    __type(value, struct program);
} programs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct settings);
} settings SEC(".maps");

static __always_inline struct settings *get_settings(void)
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
    __u32 protocol; // zero until check_endpoint
};

// What file an inode is. Not zero if the kernel cannot read it.
static __always_inline int read_file_id(struct inode *inode, struct file_id *id)
{
    unsigned long ino = 0;
    if (!inode || BPF_CORE_READ_INTO(&ino, inode, i_ino) ||
        BPF_CORE_READ_INTO(&id->dev, inode, i_sb, s_dev) ||
        BPF_CORE_READ_INTO(&id->gen, inode, i_generation) || !ino)
        return -1;
    id->ino = ino;
    return 0;
}

// Who acts: the program and both users. NOT_KNOWN if one of them cannot be read.
static __always_inline int identify(struct refusal_key *who, struct file **program)
{
    struct task_struct *task = bpf_get_current_task_btf();
    const struct cred *cred = BPF_CORE_READ(task, cred);
    who->uid = (__u32)-1;
    who->euid = (__u32)-1;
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
    struct file_id id = {};
    if (read_file_id(BPF_CORE_READ(exe, f_inode), &id))
        return NOT_KNOWN;
    who->ino = id.ino;
    who->dev = id.dev;
    who->gen = id.gen;
    return 0;
}

// Refuses, or lets through if the policy only observes. All the rest of it is for
// the log: whatever fails there does not change the answer.
static __noinline int refuse(const struct endpoint *e, __u32 reason)
{
    struct refusal_key key = {};
    struct file *exe = NULL;
    const struct settings *p = get_settings();
    int answer = p && p->observe ? 0 : -MG_EPERM;

    identify(&key, &exe);
    key.reason = reason;
    if (e) {
        key.ip = e->ip;
        key.port = e->port;
        key.protocol = e->protocol;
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

// The action of the policy for exactly this program and user, or zero. MG_OTHER_PORT
// stands for one that allows other ports.
#define MG_OTHER_PORT 3
static __always_inline int action(struct policy_key *key, __u32 port)
{
    key->port = 0;
    const __u8 *value = bpf_map_lookup_elem(&policies, key);
    if (!value)
        return 0;
    if (*value == MG_ALLOW || *value == MG_DENY)
        return *value;
    int other = *value == MG_ALLOW_SOME ? MG_OTHER_PORT : 0;
    if (!port)
        return other; // it would find the same entry again
    key->port = port;
    value = bpf_map_lookup_elem(&policies, key);
    return value ? *value : other;
}

// Zero if the user and program that act now may go on, or else the reason. All
// policies that fit count, and one that denies is the end.
static __noinline int authorized(const struct endpoint *e)
{
    struct refusal_key who = {};
    struct file *exe = NULL;
    if (!e)
        return NOT_KNOWN;
    int reason = identify(&who, &exe);
    if (reason)
        return reason;

    struct policy_key key = {.ip = e->ip, .protocol = e->protocol};
    __u32 users[3] = {MG_ANY_USER, who.uid, who.euid};
    int one = who.uid == who.euid;
    int allowed = 0;
    int other_port = 0;
    for (int i = 0; i < 6; i++) {
        int user = i >> 1;
        if (user == 2 && one)
            break;
        key.uid = users[user];
        key.ino = i & 1 ? who.ino : 0;
        key.dev = i & 1 ? who.dev : 0;
        key.gen = i & 1 ? who.gen : 0;
        int found = action(&key, e->port);
        if (found == MG_DENY)
            return DENIED;
        // with two users, neither may use what is allowed to one of them
        if (user && !one)
            continue;
        if (found == MG_ALLOW)
            allowed = 1;
        else if (found == MG_OTHER_PORT)
            other_port = 1;
    }
    if (allowed)
        return 0;
    if (!one)
        return USERS_DIFFER;
    return other_port ? WRONG_PORT : NO_POLICY;
}

// Fixed userspace sockaddr ABI; avoid depending on optional BTF types.
struct addr4 {
    __u16 family;
    __u16 port;
    __u32 ip;
};

struct addr6 {
    __u16 family;
    __u16 port;
    __u32 flow;
    __u8 ip[16];
};

static __always_inline struct address from_ip4(__u32 ip)
{
    struct address a = {};
    a.bytes[10] = 0xff;
    a.bytes[11] = 0xff;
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
// application. An unconnected socket has no protected remote peer.
// Return 1 for a peer of IPv4 or IPv6, 0 otherwise, -1 if a read fails.
static __always_inline int read_peer(struct socket *sock, struct endpoint *e)
{
    const struct sock *sk = NULL;
    if (BPF_CORE_READ_INTO(&sk, sock, sk))
        return -1;
    if (!sk)
        return 0;
    __u16 family = 0;
    __u16 port = 0;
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

    // Policies are for the streams of TCP and the datagrams of UDP. Whatever else a
    // socket sends to this address is refused, raw packets of these two as well.
    const struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return refuse(e, WRONG_PROTOCOL);
    e->protocol = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
    int type = BPF_CORE_READ(sock, type);
    if (!(type == MG_SOCK_STREAM && e->protocol == MG_IPPROTO_TCP) &&
        !(type == MG_SOCK_DGRAM && e->protocol == MG_IPPROTO_UDP))
        return refuse(e, WRONG_PROTOCOL);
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

// Refuses a write to a program that has policies: its checksum has to stay true. What
// the kernel cannot read is let through, the other way round than for connections, as
// nearly every file is none of ours; the next start computes the checksum again.
static __always_inline int check_write(struct inode *inode)
{
    struct file_id id = {};
    if (read_file_id(inode, &id) || !bpf_map_lookup_elem(&programs, &id))
        return 0;
    struct endpoint e = {};
    __builtin_memcpy(&e.ip, &id, sizeof(e.ip));
    return refuse(&e, WRITE);
}

// Every file that is opened comes here, so the two flags are first. One can empty a
// file with O_TRUNC without opening it for writing.
SEC("lsm/file_open")
int BPF_PROG(mg_file_open, struct file *file, int ret)
{
    if (ret)
        return ret;
    if (!(BPF_CORE_READ(file, f_mode) & MG_FMODE_WRITE) &&
        !(BPF_CORE_READ(file, f_flags) & MG_O_TRUNC))
        return 0;
    return check_write(BPF_CORE_READ(file, f_inode));
}

SEC("lsm/path_truncate")
int BPF_PROG(mg_path_truncate, const struct path *path, int ret)
{
    if (ret)
        return ret;
    return check_write(BPF_CORE_READ(path, dentry, d_inode));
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
    __u32 uid;
    __u32 euid;
    __u32 requested_uid;
    __u32 requested_euid;
    __u32 kind;
    __u32 denied;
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
    const __u32 *mode = bpf_map_lookup_elem(&uring_mode, &zero);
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
    e.uid = (__u32)-1;
    e.euid = (__u32)-1;
    e.requested_uid = (__u32)-1;
    e.requested_euid = (__u32)-1;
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
