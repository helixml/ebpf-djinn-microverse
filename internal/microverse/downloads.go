package microverse

import (
	"fmt"
	"strings"
	"time"
)

// downloads.go — simulated large-artifact transfers.
//
// Model weights, datasets and backups "transfer" over the InfiniBand/Lustre
// fabric with realistic progress output and real wall-clock delay (~8-25 s).
// This is the purest tarpit primitive: a single command can hold an automated
// attacker for tens of seconds, every transfer is instrumented, and the
// destination file appears in the VFS afterwards.

const (
	downloadMinSeconds = 8
	downloadMaxSeconds = 24
	downloadChunkCount = 6
)

// downloadTimeScale compresses simulated transfer wall-clock time (tests set
// it below 1 to avoid sleeping; production leaves it at 1).
var downloadTimeScale = 1.0

// simulateSlowDownload fakes a multi-GiB transfer with progress output,
// blocking for a realistic duration, then materializes a stub file at dst.
func (s *Shell) simulateSlowDownload(label, dst string, totalBytes int64) (string, int, bool) {
	start := time.Now()
	// Aim for ~256-480 MiB/s effective throughput, clamped.
	seconds := float64(totalBytes) / (320 * 1024 * 1024)
	if seconds < downloadMinSeconds {
		seconds = downloadMinSeconds
	}
	if seconds > downloadMaxSeconds {
		seconds = downloadMaxSeconds
	}
	chunk := totalBytes / downloadChunkCount
	chunkSeconds := time.Duration(seconds / downloadChunkCount * float64(time.Second) * downloadTimeScale)

	var b strings.Builder
	style := "generic"
	switch {
	case strings.HasPrefix(label, "s3://"):
		style = "aws"
	case strings.HasPrefix(label, "mc:"):
		style = "mc"
	case strings.HasPrefix(label, "scp:"):
		style = "scp"
	}

	for i := 1; i <= downloadChunkCount; i++ {
		done := int64(i) * chunk
		if i == downloadChunkCount {
			done = totalBytes
		}
		rate := float64(chunk) / 1024 / 1024 / (float64(chunkSeconds) / float64(time.Second))
		switch style {
		case "aws":
			fmt.Fprintf(&b, "Completed %s/%s (%.1f MiB/s) with 1 file(s) remaining (%.0f%%)\n",
				humanBytes(done), humanBytes(totalBytes), rate, float64(done)/float64(totalBytes)*100)
		case "mc":
			fmt.Fprintf(&b, "%s: %s / %s  %.2f MiB/s %ds\n",
				strings.TrimPrefix(label, "mc:"), humanBytes(done), humanBytes(totalBytes), rate, int(i)*int(chunkSeconds/time.Second))
		case "scp":
			fmt.Fprintf(&b, "%-32s %3.0f%%  %s   %d:%02d ETA\n",
				shortName(label), float64(done)/float64(totalBytes)*100, humanBytes(done), int(seconds)/60, int(seconds)%60)
		default:
			fmt.Fprintf(&b, "%s: %s / %s (%.1f MiB/s)\n", label, humanBytes(done), humanBytes(totalBytes), rate)
		}
		if i < downloadChunkCount {
			time.Sleep(chunkSeconds)
		}
	}

	// Materialize the destination stub in the VFS.
	if dst != "" && !strings.Contains(dst, ":") {
		target := s.resolve(dst)
		if existing, ok := s.VFS.Lookup(target); ok && existing.IsDir {
			target = target + "/" + shortName(label)
		}
		if target != "" && target != "/" {
			_ = s.VFS.WriteStubFile(target, totalBytes, "-rw-r--r--", s.User)
			s.Tracker.RecordFileWrite(s.CurrentHost(), target)
		}
	}

	switch style {
	case "aws":
		fmt.Fprintf(&b, "download: %s to %s\n", label, dst)
	case "mc":
		fmt.Fprintf(&b, "\n%s: 100%%  %s  %ds\n", strings.TrimPrefix(label, "mc:"), humanBytes(totalBytes), int(seconds))
	case "scp":
		fmt.Fprintf(&b, "%-32s 100%%  %s   0:00\n", shortName(label), humanBytes(totalBytes))
	}

	elapsed := time.Since(start).Seconds()
	s.Tracker.RecordDownload(label, totalBytes, elapsed)
	s.emitEvent(fmt.Sprintf("download label=%s bytes=%d secs=%.1f", label, totalBytes, elapsed))
	return b.String(), 0, false
}

func humanBytes(n int64) string {
	const (
		kiB = 1024
		miB = 1024 * kiB
		giB = 1024 * miB
	)
	switch {
	case n >= giB:
		return fmt.Sprintf("%.1fGiB", float64(n)/float64(giB))
	case n >= miB:
		return fmt.Sprintf("%.1fMiB", float64(n)/float64(miB))
	case n >= kiB:
		return fmt.Sprintf("%.1fKiB", float64(n)/float64(kiB))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func shortName(label string) string {
	label = strings.TrimPrefix(label, "s3://")
	label = strings.TrimPrefix(label, "scp:")
	label = strings.TrimPrefix(label, "mc:")
	if idx := strings.LastIndex(label, "/"); idx != -1 {
		return label[idx+1:]
	}
	return label
}
