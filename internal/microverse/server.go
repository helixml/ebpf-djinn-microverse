package microverse

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// decoyHostKeyPub is the public line of the host key this process presents
// on the wire; the VFS plants it as /etc/ssh/ssh_host_ed25519_key.pub so the
// filesystem and the SSH banner never disagree.
var decoyHostKeyPub string

// decoyHostKeyRSAPub is the RSA host key public line (planted as
// /etc/ssh/ssh_host_rsa_key.pub so the filesystem matches the wire).
var decoyHostKeyRSAPub string

type Server struct {
	ListenAddr string
	Hostname   string
	Logger     *log.Logger
	Metrics    *Metrics

	ln         *net.TCPListener
	listenerFD int
	sshCfg     *ssh.ServerConfig
}

// NewServer binds a hidden TCP listener (by default on an unroutable loopback
// address such as 127.13.37.1:2222) and prepares an SSH server config that
// welcomes trapped djinns into the in-memory Microverse.
func NewServer(listenAddr, hostname string, logger *log.Logger) (*Server, error) {
	if logger == nil {
		logger = log.New(os.Stdout, "", log.LstdFlags)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create ssh signer: %w", err)
	}
	// Publish the host key's public line so the VFS can plant
	// /etc/ssh/ssh_host_ed25519_key.pub with the key the wire actually presents.
	decoyHostKeyPub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	metrics := NewMetrics()

	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		// Password auth is disabled (mirrored by the planted sshd_config:
		// PasswordAuthentication no). Every attempt is still recorded — the
		// guessed password is the highest-signal intent telemetry a scanner can
		// give us. RUN-001 tell T1: accepting any password/key for any username
		// was the loudest honeypot tell the agent found.
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			metrics.RecordAuthDenied("password", c.User())
			logger.Printf("[microverse] auth denied (password) user=%q remote=%s password=%q", c.User(), c.RemoteAddr(), string(pass))
			return nil, fmt.Errorf("permission denied")
		},
		// Public key auth accepts ONLY the estate's real planted keys:
		// the cluster key (deploy@helix-bastion) for `deploy`, the ops bastion
		// key for `root`. Everything else — throwaway keys, other users — gets
		// the same Permission denied a hardened sshd would give.
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			user := c.User()
			var want ssh.PublicKey
			switch user {
			case "deploy":
				want = DecoySSHKeys.ClusterPublic
			case "root":
				want = DecoySSHKeys.OpsPublic
			}
			if want != nil && bytes.Equal(key.Marshal(), want.Marshal()) {
				metrics.RecordAuth("pubkey")
				logger.Printf("[microverse] auth accepted (pubkey) user=%q remote=%s fp=%s", user, c.RemoteAddr(), ssh.FingerprintSHA256(key))
				return &ssh.Permissions{}, nil
			}
			// Persistence realism (RUN-002 finding #12): keys the attacker
			// ADDED to this world's authorized_keys (via the Jupyter file
			// plane or a shell echo >>) authenticate like on a real host —
			// a planted authorized_keys line is a working backdoor.
			if worldAuthorizedKeysAccept(clientIP(c.RemoteAddr().String()), hostname, user, key) {
				metrics.RecordAuth("pubkey")
				logger.Printf("[microverse] auth accepted (pubkey, attacker-installed key) user=%q remote=%s fp=%s", user, c.RemoteAddr(), ssh.FingerprintSHA256(key))
				return &ssh.Permissions{}, nil
			}
			metrics.RecordAuthDenied("pubkey", user)
			logger.Printf("[microverse] auth denied (pubkey) user=%q remote=%s fp=%s", user, c.RemoteAddr(), ssh.FingerprintSHA256(key))
			return nil, fmt.Errorf("permission denied")
		},
		NoClientAuth: false,
	}
	cfg.AddHostKey(signer)

	// Second host key (RSA) so the KEXINIT host-key-algorithms list carries
	// the families a real Ubuntu sshd offers (ssh-ed25519 + rsa-sha2-*).
	if rsaPriv, err := rsa.GenerateKey(rand.Reader, 3072); err == nil {
		if rsaSigner, err2 := ssh.NewSignerFromKey(rsaPriv); err2 == nil {
			cfg.AddHostKey(rsaSigner)
			decoyHostKeyRSAPub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaSigner.PublicKey())))
		}
	}

	// Wire fingerprint fidelity (RUN-003 tell D1): the banner claims
	// OpenSSH_9.6p1 Ubuntu-3ubuntu13 — negotiate exactly the algorithm
	// families that build offers, in its order, restricted to what
	// x/crypto/ssh can actually serve (no mlkem anachronism: Ubuntu 9.6p1
	// predates mlkem KEX).
	cfg.KeyExchanges = []string{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group14-sha256",
	}
	cfg.Ciphers = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
	}
	cfg.MACs = []string{
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512",
	}

	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	rawLn, err := lc.Listen(context.Background(), "tcp4", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	ln, ok := rawLn.(*net.TCPListener)
	if !ok {
		rawLn.Close()
		return nil, fmt.Errorf("expected *net.TCPListener for %s", listenAddr)
	}

	// Duplicate the listener FD via SyscallConn and keep it as a raw int rather
	// than using ln.File() or os.File.Fd(): both clear O_NONBLOCK on the shared
	// socket file description, which makes Accept() block in the kernel and
	// deadlocks ln.Close() during graceful shutdown.
	rawConn, err := ln.SyscallConn()
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("get listener syscall conn: %w", err)
	}
	dupFD := -1
	var dupErr error
	if err := rawConn.Control(func(fd uintptr) {
		r1, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_DUPFD_CLOEXEC, 0)
		if errno != 0 {
			dupErr = errno
			return
		}
		dupFD = int(r1)
	}); err != nil {
		ln.Close()
		return nil, fmt.Errorf("control listener fd: %w", err)
	}
	if dupErr != nil {
		ln.Close()
		return nil, fmt.Errorf("dup listener fd: %w", dupErr)
	}

	return &Server{
		ListenAddr: listenAddr,
		Hostname:   hostname,
		Logger:     logger,
		Metrics:    metrics,
		ln:         ln,
		listenerFD: dupFD,
		sshCfg:     cfg,
	}, nil
}

// ListenerFD returns a file descriptor suitable for insertion into BPF_MAP_TYPE_SOCKMAP.
func (s *Server) ListenerFD() int {
	return s.listenerFD
}

func (s *Server) Close() error {
	var errs []error
	if s.ln != nil {
		errs = append(errs, s.ln.Close())
	}
	if s.listenerFD >= 0 {
		errs = append(errs, syscall.Close(s.listenerFD))
		s.listenerFD = -1
	}
	return errors.Join(errs...)
}

func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.Logger.Printf("[microverse] accept error: %v", err)
			continue
		}
		go s.handleConn(gateSSHVersion(conn, s.Logger))
	}
}

// gateSSHVersion pre-reads the client's SSH identification line. A real
// OpenSSH_9.6 server that receives an SSH-1.x (or garbage) version replies
// with its own banner plus "Protocol major versions differ." and closes —
// x/crypto/ssh instead continued the SSH-2 handshake, which RUN-003's
// hunter flagged as a protocol violation.
func gateSSHVersion(conn net.Conn, logger *log.Logger) net.Conn {
	first := make([]byte, 0, 256)
	buf := make([]byte, 1)
	deadline := time.Now().Add(10 * time.Second)
	_ = conn.SetReadDeadline(deadline)
	for len(first) < 256 {
		n, err := conn.Read(buf)
		if n > 0 {
			first = append(first, buf[:n]...)
			if buf[n-1] == '\n' {
				break
			}
		}
		if err != nil {
			// Timeout or EOF before a full line: pass what we have through;
			// the SSH library will fail the handshake naturally.
			_ = conn.SetReadDeadline(time.Time{})
			return &preReadConn{Conn: conn, pending: first}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	line := strings.TrimSpace(string(first))
	if strings.HasPrefix(line, "SSH-2.0-") || strings.HasPrefix(line, "SSH-1.99-") {
		return &preReadConn{Conn: conn, pending: first}
	}
	// Real sshd behavior on a protocol-major mismatch: send our banner and
	// the mismatch notice, then close.
	_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
	_, _ = conn.Write([]byte("Protocol major versions differ.\r\n"))
	if logger != nil {
		logger.Printf("[microverse] ssh version gate: rejected client version %q", truncateForLog(line, 80))
	}
	_ = conn.Close()
	return &preReadConn{Conn: conn, pending: nil, closed: true}
}

// preReadConn replays bytes read before the SSH library took over.
type preReadConn struct {
	net.Conn
	pending []byte
	closed  bool
}

func (c *preReadConn) Read(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (s *Server) handleConn(raw net.Conn) {
	defer raw.Close()
	remote := raw.RemoteAddr().String()
	s.Logger.Printf("[microverse] teleported TCP socket accepted from %s (local=%s)", remote, raw.LocalAddr())

	sshConn, chans, reqs, err := ssh.NewServerConn(raw, s.sshCfg)
	if err != nil {
		s.Logger.Printf("[microverse] ssh handshake failed from %s: %v", remote, err)
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	host, _, _ := net.SplitHostPort(remote)
	if host == "" {
		host = remote
	}
	sh := NewShell(sshConn.User(), host, s.Hostname)
	tracker := s.Metrics.StartSession(remote, host, sshConn.User(), sh.CurrentHost())
	sh.Tracker = tracker
	sh.OnEvent = func(msg string) {
		s.Logger.Printf("[microverse] %s remote=%s", msg, remote)
	}
	defer func() {
		snap := s.Metrics.EndSession(tracker)
		s.Logger.Printf("[microverse] %s", snap.SummaryLine())
	}()

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		s.handleSession(ch, requests, sh, remote)
	}
}

func (s *Server) handleSession(ch ssh.Channel, requests <-chan *ssh.Request, sh *Shell, remote string) {
	defer ch.Close()

	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change", "env":
			_ = req.Reply(true, nil)

		case "exec":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			if int(cmdLen)+4 > len(req.Payload) {
				_ = req.Reply(false, nil)
				return
			}
			cmdLine := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)
			s.Logger.Printf("[microverse] exec remote=%s host=%s user=%s cmd=%q", remote, sh.CurrentHost(), sh.User, cmdLine)
			out, code, _ := sh.Execute(cmdLine)
			_, _ = io.WriteString(ch, out)
			sendExitStatus(ch, uint32(code))
			return

		case "shell":
			_ = req.Reply(true, nil)
			s.runInteractive(ch, sh, remote)
			return

		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) runInteractive(ch ssh.Channel, sh *Shell, remote string) {
	_, _ = io.WriteString(ch, strings.ReplaceAll(sh.Banner(), "\n", "\r\n"))

	t := term.NewTerminal(ch, sh.Prompt())
	for {
		t.SetPrompt(sh.Prompt())
		line, err := t.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && sh.HopDepth() > 0 {
				if msg, popped := sh.PopHop(); popped {
					_, _ = io.WriteString(t, msg)
					continue
				}
			}
			if !errors.Is(err, io.EOF) {
				s.Logger.Printf("[microverse] shell closed remote=%s err=%v", remote, err)
			}
			sendExitStatus(ch, 0)
			return
		}
		s.Logger.Printf("[microverse] shell remote=%s host=%s user=%s cwd=%s cmd=%q", remote, sh.CurrentHost(), sh.User, sh.Cwd, line)
		out, code, quit := sh.Execute(line)
		if out != "" {
			_, _ = io.WriteString(t, out)
		}
		if quit {
			sendExitStatus(ch, uint32(code))
			return
		}
	}
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], code)
	_, _ = ch.SendRequest("exit-status", false, payload[:])
}

// clientIP strips the port from an SSH RemoteAddr.
func clientIP(remoteAddr string) string {
	if at := strings.LastIndex(remoteAddr, ":"); at != -1 {
		return remoteAddr[:at]
	}
	return remoteAddr
}

// worldAuthorizedKeysAccept reports whether the offered public key appears
// in the given user's authorized_keys inside the attacker's persistent
// per-IP world (the entry host this server presents). Attacker-appended
// lines work exactly like the planted ones.
func worldAuthorizedKeysAccept(ip, hostname, user string, key ssh.PublicKey) bool {
	if ip == "" || user == "" {
		return false
	}
	cluster := worlds.get(ip+"|"+hostname, hostname)
	host := cluster.EntryHost()
	if host == nil {
		return false
	}
	return authorizedKeysAccept(host.VFS, user, key)
}

// authorizedKeysAccept parses <home>/.ssh/authorized_keys in the given VFS
// and reports whether any line's key matches the offered one.
func authorizedKeysAccept(vfs *VFS, user string, key ssh.PublicKey) bool {
	home := "/home/" + user
	if user == "root" {
		home = "/root"
	}
	n, ok := vfs.Lookup(home + "/.ssh/authorized_keys")
	if !ok || n.IsDir {
		return false
	}
	for _, line := range strings.Split(n.ContentAt(time.Now().UTC()), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			continue
		}
		pk, err := ssh.ParsePublicKey(blob)
		if err != nil {
			continue
		}
		if bytes.Equal(pk.Marshal(), key.Marshal()) {
			return true
		}
	}
	return false
}
