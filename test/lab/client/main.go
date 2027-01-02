//go:build linux

// Test helper for a disposable VM. Only uses the supplied literal address.
// Exit 3 specifically means that a new connection or a datagram was denied with EPERM.
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	address := flag.String("address", "127.0.0.2:18080", "literal address:port")
	proto := flag.String("proto", "tcp", "tcp, udp (a connected socket) or datagram (UDP without one)")
	fastOpen := flag.Bool("fast-open", false, "attempt TCP Fast Open using sendto")
	checkIO := flag.Bool("io", false, "test socket I/O against the echo listener")
	handoff := flag.String("handoff", "", "exec this test client with a connected socket")
	via := flag.String("via", "inherit", "inherit or rights")
	child := flag.String("child", "", "internal test mode, consume fd 3")
	expectDeny := flag.Bool("expect-deny", false, "require the child to be denied")
	childUID := flag.Int("child-uid", -1, "optional child UID")
	childGID := flag.Int("child-gid", -1, "optional child GID")
	measure := flag.Bool("measure", false, "print the nanoseconds that a connection, or a question over UDP, takes to a listener of its own")
	hammer := flag.String("hammer", "", "ask without a pause until SIGTERM, and fail unless each answer is this: allowed or denied")
	watch := flag.String("watch", "", "ask each PROTO,ADDRESS of the arguments ten times a second, and count: allowed or denied")
	flag.Parse()
	if *watch != "" {
		if err := watchAll(flag.Args(), *watch == "denied"); err != nil {
			fail(err, 2)
		}
		return
	}
	if *measure {
		if err := measureConnections(*proto + "4"); err != nil {
			fail(err, 5)
		}
		return
	}
	if *child != "" {
		if err := consume(*child, *expectDeny); err != nil {
			fail(err, 5)
		}
		fmt.Println("CHECKED")
		return
	}
	ep, err := netip.ParseAddrPort(*address)
	if err != nil || ep.Port() == 0 {
		fail(fmt.Errorf("invalid endpoint"), 2)
	}
	if *hammer != "" {
		if err := askOn(ep, *proto, *hammer == "denied"); err != nil {
			fail(err, 5)
		}
		return
	}
	f, err := dial(ep, *proto, *fastOpen)
	if err == nil && *proto != "tcp" && *handoff == "" && !*checkIO {
		err = answer(f)
	}
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			fail(err, 3)
		}
		fail(err, 4)
	}
	defer func() { _ = f.Close() }()
	if *handoff != "" {
		if err := delegate(f, *handoff, *via, *expectDeny, *childUID, *childGID); err != nil {
			fail(err, 5)
		}
		fmt.Println("HANDOFF CHECKED")
		return
	}
	if *checkIO {
		if err := exerciseIO(int(f.Fd()), false); err != nil {
			fail(err, 5)
		}
	}
	fmt.Println("CONNECTED")
}

func fail(err error, code int) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(code)
}

// answer waits for what the echo listener says to "hello" over UDP.
func answer(f *os.File) error {
	if err := ready(int(f.Fd()), unix.POLLIN); err != nil {
		return err
	}
	b := make([]byte, 2)
	if n, _, err := unix.Recvfrom(int(f.Fd()), b, 0); err != nil || n != 1 || b[0] != 'g' {
		return fmt.Errorf("no answer: n=%d err=%w", n, err)
	}
	return nil
}

// sockaddr is the family and the address for the system calls.
func sockaddr(ep netip.AddrPort) (int, unix.Sockaddr, error) {
	if ep.Addr().Is4() {
		return unix.AF_INET, &unix.SockaddrInet4{Port: int(ep.Port()), Addr: ep.Addr().As4()}, nil
	}
	to := &unix.SockaddrInet6{Port: int(ep.Port()), Addr: ep.Addr().As16()}
	if zone := ep.Addr().Zone(); zone != "" {
		link, err := net.InterfaceByName(zone)
		if err != nil {
			return 0, nil, err
		}
		to.ZoneId = uint32(link.Index) //nolint:gosec // the kernel has 32 bits
	}
	return unix.AF_INET6, to, nil
}

// connected waits until a connection that has begun is there.
func connected(fd int) error {
	if err := ready(fd, unix.POLLOUT); err != nil {
		return err
	}
	e, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		return err
	}
	if e != 0 {
		return unix.Errno(e)
	}
	return nil
}

// dial connects. Over UDP it also says hello, without a connection if proto is datagram.
func dial(ep netip.AddrPort, proto string, fastOpen bool) (_ *os.File, retErr error) {
	family, sa, err := sockaddr(ep)
	if err != nil {
		return nil, err
	}
	kind, number := unix.SOCK_STREAM, unix.IPPROTO_TCP
	if proto != "tcp" {
		kind, number = unix.SOCK_DGRAM, unix.IPPROTO_UDP
	}
	fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, number)
	if err != nil {
		return nil, err
	}
	defer func() {
		if retErr != nil {
			_ = unix.Close(fd)
		}
	}()
	if family == unix.AF_INET6 && ep.Addr().Is4In6() {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0); err != nil {
			return nil, err
		}
	}
	if proto == "datagram" {
		if err := unix.Sendto(fd, []byte("hello"), 0, sa); err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), "protected-datagram"), nil
	}
	if fastOpen {
		err = unix.Sendto(fd, []byte("test"), unix.MSG_FASTOPEN, sa)
	} else {
		err = unix.Connect(fd, sa)
	}
	if errors.Is(err, unix.EINPROGRESS) {
		err = connected(fd)
	}
	if err != nil {
		return nil, err
	}
	peer, err := unix.Getpeername(fd)
	if err != nil {
		return nil, err
	}
	var actual netip.AddrPort
	switch p := peer.(type) {
	case *unix.SockaddrInet4:
		actual = netip.AddrPortFrom(netip.AddrFrom4(p.Addr), uint16(p.Port))
	case *unix.SockaddrInet6:
		actual = netip.AddrPortFrom(netip.AddrFrom16(p.Addr), uint16(p.Port))
	}
	if actual != netip.AddrPortFrom(ep.Addr().WithZone(""), ep.Port()) {
		return nil, fmt.Errorf("peer %s differs from requested %s", actual, ep)
	}
	if proto == "udp" {
		if _, err := unix.Write(fd, []byte("hello")); err != nil {
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), "protected-"+proto), nil
}

// askOn connects again and again. It prints how often when it is told to stop, and
// fails at the first answer that is another one.
func askOn(ep netip.AddrPort, proto string, denied bool) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, unix.SIGTERM)
	for n := 1; ; n++ {
		f, err := dial(ep, proto, false)
		if err == nil {
			if proto != "tcp" {
				err = answer(f)
			}
			_ = f.Close()
		}
		if denied != errors.Is(err, unix.EPERM) || !denied && err != nil {
			return fmt.Errorf("%s: answer %d was another one: %w", time.Now().Format(time.StampMicro), n, cmp.Or(err, errors.New("connected")))
		}
		select {
		case <-stop:
			fmt.Println(n)
			return nil
		default:
		}
		if !denied {
			time.Sleep(200 * time.Microsecond) // or it runs out of ports
		}
	}
}

// watchAll asks all targets side by side until the process is killed. For each it prints
// a line a minute: the time, the target, and how often it connected, was refused and
// failed otherwise. An answer that the policies do not explain is a line of its own, at
// once, which begins with WRONG: for who is denied, everything but a refusal is wrong,
// and for who is allowed only a refusal.
func watchAll(targets []string, denied bool) error {
	if len(targets) == 0 {
		return errors.New("no targets")
	}
	lines := make(chan string)
	for _, target := range targets {
		proto, address, _ := strings.Cut(target, ",")
		ep, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		go func() {
			for {
				lines <- watchMinute(ep, proto, target, denied, lines)
			}
		}()
	}
	for line := range lines {
		fmt.Println(line)
		_ = os.Stdout.Sync() // the machine may be restarted hard
	}
	return nil
}

// watchMinute asks one target for a minute and returns its line.
func watchMinute(ep netip.AddrPort, proto, target string, denied bool, lines chan<- string) string {
	var connected, refused, failed int
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		f, err := dial(ep, proto, false)
		if err == nil {
			if proto != "tcp" && !denied {
				err = answer(f)
			}
			_ = f.Close()
		}
		switch {
		case err == nil:
			connected++
		case errors.Is(err, unix.EPERM):
			refused++
		default:
			failed++
		}
		if denied != errors.Is(err, unix.EPERM) { // also a failure of who is denied: it got past the policies
			lines <- fmt.Sprintf("WRONG %d %s %v", time.Now().Unix(), target, cmp.Or(err, errors.New("connected")))
		}
	}
	return fmt.Sprintf("%d %s %d %d %d", time.Now().Unix(), target, connected, refused, failed)
}

// measureConnections prints the median of many rounds, each of which connects,
// sends a byte, gets it back and closes. Network is tcp4 or udp4.
func measureConnections(network string) error {
	to, err := listen(network)
	if err != nil {
		return err
	}
	b := []byte("m")
	took := make([]time.Duration, 5000)
	for i := range took {
		start := time.Now()
		c, err := net.Dial(network, to)
		if err != nil {
			return err
		}
		if _, err := c.Write(b); err != nil {
			return err
		}
		if _, err := c.Read(b); err != nil {
			return err
		}
		_ = c.Close()
		took[i] = time.Since(start)
	}
	slices.Sort(took)
	fmt.Println(took[len(took)/2].Nanoseconds())
	return nil
}

// listen sends back one byte of each connection, or each datagram, until the process
// ends. It returns its address.
func listen(network string) (string, error) {
	if network == "udp4" {
		l, err := net.ListenPacket(network, "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		go func() {
			b := make([]byte, 1)
			for {
				_, from, err := l.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = l.WriteTo(b, from)
			}
		}()
		return l.LocalAddr().String(), nil
	}
	l, err := net.Listen(network, "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		b := make([]byte, 1)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if _, err := c.Read(b); err == nil {
				_, _ = c.Write(b)
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String(), nil
}

func ready(fd int, events int16) error {
	poll := []unix.PollFd{{Fd: int32(fd), Events: events}}
	n, err := unix.Poll(poll, 3000)
	for errors.Is(err, unix.EINTR) { // a signal of the runtime of Go
		n, err = unix.Poll(poll, 3000)
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("socket readiness timeout")
	}
	return nil
}

func delegate(f *os.File, path, via string, deny bool, uid, gid int) error {
	if via != "inherit" && via != "rights" {
		return fmt.Errorf("unknown handoff mode %q", via)
	}
	args := []string{"-child", via}
	if deny {
		args = append(args, "-expect-deny")
	}
	cmd := exec.Command(path, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if uid != -1 || gid != -1 {
		if uid < 0 || gid < 0 || uint64(uid) >= 1<<32 || uint64(gid) >= 1<<32 {
			return fmt.Errorf("both child UID and GID must be supplied")
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	}
	if via == "inherit" {
		cmd.ExtraFiles = []*os.File{f}
		return cmd.Run()
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(pair[0]), "rights-sender")
	child := os.NewFile(uintptr(pair[1]), "rights-receiver")
	defer func() { _ = parent.Close() }()
	defer func() { _ = child.Close() }()
	cmd.ExtraFiles = []*os.File{child}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = child.Close()
	n, err := unix.SendmsgN(int(parent.Fd()), []byte("f"), unix.UnixRights(int(f.Fd())), nil, 0)
	if err != nil || n != 1 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("send descriptor: n=%d err=%v", n, err)
	}
	return cmd.Wait()
}

func consume(via string, deny bool) error {
	const fd = 3
	if via == "inherit" {
		return exerciseIO(fd, deny)
	}
	if via != "rights" {
		return fmt.Errorf("invalid child mode")
	}
	if err := ready(fd, unix.POLLIN); err != nil {
		return err
	}
	data, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := unix.Recvmsg(fd, data, oob, unix.MSG_CMSG_CLOEXEC)
	if deny && errors.Is(err, unix.EPERM) {
		return nil
	}
	if err != nil || n != 1 || data[0] != 'f' {
		return fmt.Errorf("receive descriptor message: n=%d err=%v", n, err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return err
	}
	var fds []int
	for _, msg := range msgs {
		rights, err := unix.ParseUnixRights(&msg)
		if err != nil {
			return err
		}
		fds = append(fds, rights...)
	}
	defer func() {
		for _, raw := range fds {
			_ = unix.Close(raw)
		}
	}()
	if deny {
		// SCM_RIGHTS may deliver the payload but truncate rights on denial.
		if len(fds) != 0 || flags&unix.MSG_CTRUNC == 0 {
			return fmt.Errorf("unapproved receiver got %d fds, flags=%d", len(fds), flags)
		}
		return nil
	}
	if len(fds) != 1 || flags&unix.MSG_CTRUNC != 0 {
		return fmt.Errorf("approved receiver got %d fds, flags=%d", len(fds), flags)
	}
	return exerciseIO(fds[0], false)
}

// trial is a socket on which every call is allowed, or every one is refused.
type trial struct {
	fd   int
	deny bool
}

// check says whether a call that should move one byte ended as it has to.
func (t trial) check(name string, n int64, err error) error {
	if t.deny {
		if !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("%s: expected EPERM, got n=%d err=%v", name, n, err)
		}
		return nil
	}
	if err != nil || n != 1 {
		return fmt.Errorf("%s: expected one byte, got n=%d err=%v", name, n, err)
	}
	return nil
}

// echo reads from fd the byte that was sent before. If all is refused, none was.
func (t trial) echo(name string, fd int, want byte) error {
	if t.deny {
		return nil
	}
	b := make([]byte, 1)
	n, err := unix.Read(fd, b)
	if err := t.check(name+" echo", int64(n), err); err != nil {
		return err
	}
	if b[0] != want {
		return fmt.Errorf("wrong %s echo", name)
	}
	return nil
}

func exerciseIO(fd int, deny bool) error {
	// The echo listener sends a greeting so read and recvmsg are tested even
	// when unauthorized writes cannot cause a response.
	if err := ready(fd, unix.POLLIN); err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return err
	}
	wait := unix.Timeval{Sec: 3}
	for _, opt := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, opt, &wait); err != nil {
			return err
		}
	}

	t := trial{fd: fd, deny: deny}
	b := make([]byte, 1)
	n, err := unix.Read(fd, b)
	if err := t.check("read", int64(n), err); err != nil {
		return err
	}
	if !deny && b[0] != 'g' {
		return fmt.Errorf("missing greeting")
	}
	n, err = unix.Write(fd, []byte("w"))
	if err := t.check("write", int64(n), err); err != nil {
		return err
	}
	n, _, _, _, err = unix.Recvmsg(fd, b, nil, 0)
	if err := t.check("recvmsg", int64(n), err); err != nil {
		return err
	}
	if !deny && b[0] != 'w' {
		return fmt.Errorf("wrong write echo")
	}
	n, err = unix.SendmsgN(fd, []byte("m"), nil, nil, 0)
	if err := t.check("sendmsg", int64(n), err); err != nil {
		return err
	}
	if err := t.echo("sendmsg", fd, 'm'); err != nil {
		return err
	}
	if err := t.sendfile(); err != nil {
		return err
	}
	if err := t.splice(); err != nil {
		return err
	}
	fmt.Printf("IO checked: uid=%s denied=%t\n", strconv.Itoa(os.Getuid()), deny)
	return nil
}

// sendfile and splice reach the socket over the VFS.
func (t trial) sendfile() error {
	// Defense-in-depth: exercise VFS file_permission via sendfile and splice.
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	offset := int64(0)
	n, err := unix.Sendfile(t.fd, int(src.Fd()), &offset, 1)
	if err := t.check("sendfile", int64(n), err); err != nil {
		return err
	}
	return t.echo("sendfile", t.fd, 0x7f)
}

func (t trial) splice() error {
	pipe := make([]int, 2)
	if err := unix.Pipe2(pipe, unix.O_CLOEXEC); err != nil {
		return err
	}
	defer func() { _, _ = unix.Close(pipe[0]), unix.Close(pipe[1]) }()
	if _, err := unix.Write(pipe[1], []byte("s")); err != nil {
		return err
	}
	k, err := unix.Splice(pipe[0], nil, t.fd, nil, 1, 0)
	if err := t.check("splice to socket", k, err); err != nil {
		return err
	}
	// The positive case has an echo; denial still has the unread greeting.
	if err := ready(t.fd, unix.POLLIN); err != nil {
		return err
	}
	k, err = unix.Splice(t.fd, nil, pipe[1], nil, 1, unix.SPLICE_F_NONBLOCK)
	// the kernel of Enterprise Linux 8 has no splice for UDP, and says so to who is allowed
	if kind, _ := unix.GetsockoptInt(t.fd, unix.SOL_SOCKET, unix.SO_TYPE); !t.deny && kind == unix.SOCK_DGRAM && errors.Is(err, unix.EINVAL) {
		fmt.Printf("without splice from UDP: uid=%d\n", os.Getuid())
		return nil
	}
	if err := t.check("splice from socket", k, err); err != nil {
		return err
	}
	return t.echo("splice", pipe[0], 's')
}
