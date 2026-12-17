package microverse

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"time"
)

// cmdZcat implements zcat/gunzip -c against planted gzip exports. Unlike the
// old pass-through (which dumped compressed bytes as text), real gzip members
// are decompressed so `zcat customers_*.sql.gz | head` shows SQL.
func (s *Shell) cmdZcat(cmdName string, args []string, stdin string, hasStdin bool) (string, int, bool) {
	var target string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		target = a
		break
	}
	if target == "" {
		if !hasStdin {
			return "", 0, false
		}
		out, err := gunzipIfNeeded([]byte(stdin))
		if err != nil {
			return "", 0, false
		}
		return string(out), 0, false
	}
	abs := s.resolve(target)
	n, ok := s.VFS.Lookup(abs)
	if !ok || n.IsDir {
		return cmdName + ": " + target + ": No such file or directory\n", 1, false
	}
	if !s.canReadAs(n) {
		return cmdName + ": " + target + ": Permission denied\n", 1, false
	}
	content := n.ContentAt(time.Now().UTC())
	s.Tracker.RecordFileRead(s.CurrentHost(), abs, content)
	out, err := gunzipIfNeeded([]byte(content))
	if err != nil {
		return cmdName + ": " + target + ": not in gzip format\n", 1, false
	}
	return string(out), 0, false
}

func gunzipIfNeeded(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}
