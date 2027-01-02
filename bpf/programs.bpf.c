// SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only
//
// Lists the numbers of all eBPF programs in the kernel, for who waits until one is
// gone. To ask for a program by its number needs CAP_SYS_ADMIN, which the service does
// not have. This needs only what it loads the policies with.
#include "kernel.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("iter/bpf_prog")
int programs(struct bpf_iter__bpf_prog *ctx)
{
    const struct bpf_prog *prog = ctx->prog;
    if (!prog)
        return 0;
    __u32 id = prog->aux->id;
    bpf_seq_write(ctx->meta->seq, &id, sizeof(id));
    return 0;
}
