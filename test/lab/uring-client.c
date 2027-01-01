// Disposable-VM test client. Uses loopback only; not part of the production daemon.
#include <arpa/inet.h>
#include <errno.h>
#include <liburing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int complete(struct io_uring *ring)
{
    struct io_uring_cqe *cqe;
    struct __kernel_timespec ts = { .tv_sec = 3 };
    int ret = io_uring_submit(ring);
    if (ret < 0)
        return ret;
    ret = io_uring_wait_cqe_timeout(ring, &cqe, &ts);
    if (ret < 0)
        return ret;
    ret = cqe->res;
    io_uring_cqe_seen(ring, cqe);
    return ret;
}

static struct io_uring_sqe *sqe(struct io_uring *ring)
{
    struct io_uring_sqe *s = io_uring_get_sqe(ring);
    if (!s) {
        fprintf(stderr, "no SQE\n");
        exit(4);
    }
    return s;
}

static int nop(const char *mode)
{
    struct io_uring ring;
    int ret = io_uring_queue_init(8, &ring,
        !strcmp(mode, "sqpoll") ? IORING_SETUP_SQPOLL : 0);
    if (ret < 0)
        return ret;
    int personality = 0;
    if (!strcmp(mode, "personality")) {
        personality = io_uring_register_personality(&ring);
        if (personality < 0) {
            ret = personality;
            goto out;
        }
    }
    struct io_uring_sqe *s = sqe(&ring);
    io_uring_prep_nop(s);
    s->personality = personality;
    ret = complete(&ring);
out:
    io_uring_queue_exit(&ring);
    return ret;
}

static int echo_io(struct io_uring *ring, int fd, unsigned flags)
{
    char byte = 0, send = 'x';
    struct io_uring_sqe *s = sqe(ring);
    io_uring_prep_recv(s, fd, &byte, 1, 0);
    s->flags = flags;
    int recv = complete(ring);
    s = sqe(ring);
    io_uring_prep_send(s, fd, &send, 1, MSG_NOSIGNAL);
    s->flags = flags;
    int sent = complete(ring);
    // For inherited protected descriptors, require both directions to deny.
    if (recv == -EPERM || sent == -EPERM)
        return recv == -EPERM && sent == -EPERM ? -EPERM : -EIO;
    if (recv != 1 || byte != 'g' || sent != 1)
        return -EIO;
    s = sqe(ring);
    io_uring_prep_recv(s, fd, &byte, 1, 0);
    s->flags = flags;
    recv = complete(ring);
    return recv == 1 && byte == 'x' ? 0 : -EIO;
}

// The addresses of the lab, and no others. Returns the length of the address.
static int parse_local(const char *ip, struct sockaddr_storage *addr)
{
    struct sockaddr_in *v4 = (struct sockaddr_in *)addr;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)addr;
    memset(addr, 0, sizeof(*addr));
    if (!strcmp(ip, "127.0.0.1") || !strcmp(ip, "127.0.0.2")) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(18080);
        return inet_pton(AF_INET, ip, &v4->sin_addr) == 1 ? (int)sizeof(*v4) : -EINVAL;
    }
    if (!strcmp(ip, "::1") || !strcmp(ip, "fd00:6967::2")) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(18080);
        return inet_pton(AF_INET6, ip, &v6->sin6_addr) == 1 ? (int)sizeof(*v6) : -EINVAL;
    }
    return -EINVAL;
}

// With datagrams, the socket is one of UDP, which also says hello for its first answer.
static int network(const char *ip, int async_fixed, int inherited_fd, int datagrams)
{
    struct sockaddr_storage addr;
    int fd = inherited_fd, len = 0;
    if (fd < 0) {
        len = parse_local(ip, &addr);
        if (len < 0)
            return len;
        fd = socket(addr.ss_family, (datagrams ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC,
                    datagrams ? IPPROTO_UDP : IPPROTO_TCP);
        if (fd < 0)
            return -errno;
    }
    struct io_uring ring;
    int ret = io_uring_queue_init(8, &ring, 0);
    if (ret < 0) {
        // Ring setup failure is not proof of socket policy denial.
        close(fd);
        fprintf(stderr, "normal ring setup: %s\n", strerror(-ret));
        return -EIO;
    }
    int sqefd = fd;
    unsigned flags = 0;
    if (async_fixed) {
        ret = io_uring_register_files(&ring, &fd, 1);
        if (ret < 0)
            goto out;
        sqefd = 0;
        flags = IOSQE_FIXED_FILE | IOSQE_ASYNC;
    }
    if (inherited_fd < 0) {
        struct io_uring_sqe *s = sqe(&ring);
        io_uring_prep_connect(s, sqefd, (struct sockaddr *)&addr, len);
        s->flags = flags;
        ret = complete(&ring);
        if (ret < 0)
            goto out;
        if (datagrams) {
            s = sqe(&ring);
            io_uring_prep_send(s, sqefd, "hello", 5, 0);
            s->flags = flags;
            ret = complete(&ring);
            if (ret < 0)
                goto out;
        }
    }
    ret = echo_io(&ring, sqefd, flags);
out:
    io_uring_queue_exit(&ring);
    close(fd);
    return ret;
}

static int handoff(const char *ip, const char *path)
{
    struct sockaddr_storage addr;
    int ret, len = parse_local(ip, &addr);
    if (len < 0)
        return len;
    int fd = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0)
        return -errno;
    if (connect(fd, (struct sockaddr *)&addr, len)) {
        ret = -errno;
        close(fd);
        return ret;
    }
    char n[32];
    snprintf(n, sizeof(n), "%d", fd);
    execl(path, path, "inherited", n, (char *)NULL);
    ret = -errno;
    close(fd);
    return ret;
}

int main(int argc, char **argv)
{
    int ret;
    if (argc == 2 && (!strcmp(argv[1], "normal") || !strcmp(argv[1], "personality") || !strcmp(argv[1], "sqpoll"))) {
        ret = nop(argv[1]);
    } else if (argc == 3 && (!strcmp(argv[1], "network") || !strcmp(argv[1], "async-fixed") || !strcmp(argv[1], "datagrams"))) {
        ret = network(argv[2], strcmp(argv[1], "network"), -1, !strcmp(argv[1], "datagrams"));
    } else if (argc == 3 && !strcmp(argv[1], "inherited")) {
        char *end;
        long fd = strtol(argv[2], &end, 10);
        if (*end || fd < 3 || fd > 2147483647)
            return 2;
        ret = network(NULL, 0, (int)fd, 0);
    } else if (argc == 4 && !strcmp(argv[1], "handoff")) {
        ret = handoff(argv[2], argv[3]);
    } else {
        fprintf(stderr, "usage: %s normal|personality|sqpoll|network IP|async-fixed IP|datagrams IP|handoff IP EXE\n", argv[0]);
        return 2;
    }
    if (ret < 0) {
        fprintf(stderr, "%s: %s\n", argv[1], strerror(-ret));
        return ret == -EPERM ? 3 : 4;
    }
    puts("OK");
    return 0;
}
