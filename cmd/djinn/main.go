package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/helixml/ebpf-djinn-microverse/internal/bpfctl"
	"github.com/helixml/ebpf-djinn-microverse/internal/microverse"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "run":
		runCmd(os.Args[2:])
	case "trap":
		trapCmd(os.Args[2:])
	case "untrap":
		untrapCmd(os.Args[2:])
	case "list":
		listCmd(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `djinn — Capturing the Djinn: eBPF Microverse

Usage:
  djinn run    [--bpf /path/djinn.bpf.o] [--listen 127.13.37.1:2222] [--ssh-port 22] [--tripwire-port 2375] [--hostname prod-gpu-01] [--trap ip1,ip2]
  djinn trap   <ipv4> [--pin-dir /sys/fs/bpf/djinn]
  djinn untrap <ipv4> [--pin-dir /sys/fs/bpf/djinn]
  djinn list   [--pin-dir /sys/fs/bpf/djinn]
`)
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	bpfObj := fs.String("bpf", "/usr/local/lib/djinn/djinn.bpf.o", "path to compiled djinn.bpf.o")
	listenAddr := fs.String("listen", "127.13.37.1:2222", "hidden loopback address for Microverse SSH listener")
	sshPort := fs.Uint("ssh-port", 22, "TCP port to intercept for trapped IPs")
	tripwirePort := fs.Uint("tripwire-port", 2375, "canary TCP port that automatically traps probing IPs (0 to disable)")
	hostname := fs.String("hostname", "prod-gpu-01", "fake hostname inside the Microverse")
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs directory to pin control maps")
	seedTraps := fs.String("trap", "", "comma-separated IPv4 addresses to trap immediately at startup")
	_ = fs.Parse(args)

	logger := log.New(os.Stdout, "", log.LstdFlags)

	srv, err := microverse.NewServer(*listenAddr, *hostname, logger)
	if err != nil {
		logger.Fatalf("start microverse listener: %v", err)
	}
	defer srv.Close()

	cfg := bpfctl.Config{
		SSHPort:      uint16(*sshPort),
		TripwirePort: uint16(*tripwirePort),
	}

	portal, err := bpfctl.LoadAndAttach(*bpfObj, srv.ListenerFD(), cfg, *pinDir)
	if err != nil {
		logger.Fatalf("load/attach eBPF portal: %v", err)
	}
	defer portal.Close()

	if *seedTraps != "" {
		for _, raw := range strings.Split(*seedTraps, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				logger.Fatalf("invalid --trap ip %q: %v", raw, err)
			}
			if err := portal.TrapIP(ip); err != nil {
				logger.Fatalf("trap ip %s: %v", ip, err)
			}
			logger.Printf("[djinn] pre-trapped IP %s (manual)", ip)
		}
	}

	logger.Printf("[djinn] eBPF sk_lookup portal armed: ssh_port=%d tripwire_port=%d hidden_microverse=%s fake_host=%s",
		cfg.SSHPort, cfg.TripwirePort, *listenAddr, *hostname)

	go func() {
		if err := srv.Serve(); err != nil {
			logger.Printf("[microverse] server stopped: %v", err)
		}
	}()

	go func() {
		for {
			ev, err := portal.ReadEvent()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				logger.Printf("[kernel] ringbuf read error: %v", err)
				return
			}
			logger.Printf("[kernel] %-15s src=%s:%d dst_port=%d reason=%s hits=%d",
				ev.KindString(), ev.SrcAddr(), ev.SrcPort, ev.DstPort, bpfctl.ReasonString(ev.Reason), ev.Hits)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Printf("[djinn] received %s, detaching sk_lookup portal and shutting down", sig)
}

func trapCmd(args []string) {
	fs := flag.NewFlagSet("trap", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: djinn trap <ipv4>")
		os.Exit(2)
	}
	ip, err := netip.ParseAddr(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid IPv4 %q: %v\n", fs.Arg(0), err)
		os.Exit(1)
	}
	if err := bpfctl.TrapPinnedIP(*pinDir, ip); err != nil {
		fmt.Fprintf(os.Stderr, "trap failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("trapped %s -> next TCP/22 connection teleports into the Microverse\n", ip)
}

func untrapCmd(args []string) {
	fs := flag.NewFlagSet("untrap", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: djinn untrap <ipv4>")
		os.Exit(2)
	}
	ip, err := netip.ParseAddr(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid IPv4 %q: %v\n", fs.Arg(0), err)
		os.Exit(1)
	}
	if err := bpfctl.UntrapPinnedIP(*pinDir, ip); err != nil {
		fmt.Fprintf(os.Stderr, "untrap failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("untrapped %s -> TCP/22 returns to real sshd\n", ip)
}

func listCmd(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	pinDir := fs.String("pin-dir", bpfctl.DefaultPinDir, "bpffs pin dir")
	_ = fs.Parse(args)
	recs, err := bpfctl.ListPinnedIPs(*pinDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "list failed: %v\n", err)
		os.Exit(1)
	}
	if len(recs) == 0 {
		fmt.Println("(no trapped IPs)")
		return
	}
	for _, r := range recs {
		fmt.Printf("%-16s reason=%-8s hits=%d\n", r.IP, bpfctl.ReasonString(r.Entry.Reason), r.Entry.Hits)
	}
}
