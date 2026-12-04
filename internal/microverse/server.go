package microverse

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

type Server struct {
	ListenAddr string
	Hostname   string
	Logger     *log.Logger

	ln       *net.TCPListener
	rawFile  *os.File
	sshCfg   *ssh.ServerConfig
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

	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			logger.Printf("[microverse] auth accepted (password) user=%q remote=%s password=%q", c.User(), c.RemoteAddr(), string(pass))
			return &ssh.Permissions{}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			logger.Printf("[microverse] auth accepted (pubkey) user=%q remote=%s fp=%s", c.User(), c.RemoteAddr(), ssh.FingerprintSHA256(key))
			return &ssh.Permissions{}, nil
		},
		NoClientAuth: false,
	}
	cfg.AddHostKey(signer)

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

	f, err := ln.File()
	if err != nil {
		ln.Close()
		return nil, fmt.Errorf("dup listener fd: %w", err)
	}

	return &Server{
		ListenAddr: listenAddr,
		Hostname:   hostname,
		Logger:     logger,
		ln:         ln,
		rawFile:    f,
		sshCfg:     cfg,
	}, nil
}

// ListenerFD returns a file descriptor suitable for insertion into BPF_MAP_TYPE_SOCKMAP.
func (s *Server) ListenerFD() int {
	return int(s.rawFile.Fd())
}

func (s *Server) Close() error {
	var errs []error
	if s.ln != nil {
		errs = append(errs, s.ln.Close())
	}
	if s.rawFile != nil {
		errs = append(errs, s.rawFile.Close())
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
		go s.handleConn(conn)
	}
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

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, requests, sh, remote)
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
			s.Logger.Printf("[microverse] exec remote=%s user=%s cmd=%q", remote, sh.User, cmdLine)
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
			if !errors.Is(err, io.EOF) {
				s.Logger.Printf("[microverse] shell closed remote=%s err=%v", remote, err)
			}
			sendExitStatus(ch, 0)
			return
		}
		s.Logger.Printf("[microverse] shell remote=%s user=%s cwd=%s cmd=%q", remote, sh.User, sh.Cwd, line)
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
