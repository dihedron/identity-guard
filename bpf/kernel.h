// SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only
//
// The types of the kernel that the policy uses, and of each only the fields that
// it reads. The offsets here mean nothing: preserve_access_index lets the loader
// put in those of the kernel that runs (CO-RE). So the object is the same wherever
// it is compiled, and fits x86-64 and arm64.
#pragma once

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u64 __be64;
typedef __u32 __wsum;

// Numbers of the interface of eBPF, which never change.
enum {
    BPF_MAP_TYPE_HASH = 1,
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_LRU_HASH = 9,
    BPF_MAP_TYPE_RINGBUF = 27,
};

enum {
    BPF_ANY = 0,
    BPF_NOEXIST = 1,
};

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

typedef struct {
    __u32 val;
} kuid_t;

struct qstr {
    const unsigned char *name;
};

struct super_block {
    __u32 s_dev;
    unsigned long s_magic;
};

struct inode {
    __u16 i_mode;
    struct super_block *i_sb;
    unsigned long i_ino;
    __u32 i_generation;
};

struct dentry {
    struct qstr d_name;
    struct inode *d_inode;
};

struct path {
    struct dentry *dentry;
};

struct file {
    struct inode *f_inode;
    struct path f_path;
    void *private_data;
    unsigned int f_flags;
    __u32 f_mode;
};

struct mm_struct {
    struct file *exe_file;
};

struct cred {
    kuid_t uid;
    kuid_t euid;
};

struct task_struct {
    struct mm_struct *mm;
    const struct cred *cred;
};

struct in6_addr {
    __u8 bytes[16];
} __attribute__((aligned(4)));

struct sock_common {
    __be32 skc_daddr;
    __be16 skc_dport;
    unsigned short skc_family;
    struct in6_addr skc_v6_daddr;
};

struct sock {
    struct sock_common __sk_common;
    __u16 sk_protocol; // a bit field before Linux 5.6, as in Enterprise Linux 8
};

struct socket {
    short type;
    struct sock *sk;
};

struct msghdr {
    void *msg_name;
    int msg_namelen;
};

// What programs.bpf.c gets of each program of the kernel.
struct seq_file;

struct bpf_iter_meta {
    struct seq_file *seq;
};

struct bpf_prog_aux {
    __u32 id;
};

struct bpf_prog {
    struct bpf_prog_aux *aux;
};

struct bpf_iter__bpf_prog {
    struct bpf_iter_meta *meta;
    struct bpf_prog *prog;
};

#pragma clang attribute pop

struct sockaddr;
