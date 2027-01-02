package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Log rotation (mcp7).
//
// Log inventory before mcp7:
//   - run/mcp-audit.log  written by mihomo-mcp, opened O_APPEND per
//     line. No rotation; auth-failure spray could grow it forever
//     (now also rate-limited, see authlimit.go).
//   - run/mcp.log        mihomo-mcp stdout/stderr, shell >> redirection:
//     the daemon holds an O_APPEND fd for its whole lifetime.
//   - run/tailscaled.log tailscaled + monitor stdout/stderr (held
//     O_APPEND fds) plus shell appends that open per line.
//   - run/<bin>.log      core log; mihomo.service already rotates it to
//     <bin>.old.log on core start and deletes logs older than a
//     day. Left alone.
//   - run/runs.log       module log; truncated on core start.
//     Left alone.
//
// Rotation keeps logRotateKeep generations (<file>.1, <file>.2)
// past logRotateMaxBytes. Two mechanisms, matched to the writer:
//
//   - rename rotation for the audit log: mihomo-mcp opens it per line
//     under auditMu, so renaming between writes is exact and no
//     line is lost or duplicated.
//   - copytruncate for daemon logs: renaming would leave the
//     daemon writing to the renamed inode while shell appends
//     create a fresh file, splitting the log. Copying to .1 and
//     truncating in place preserves the inode and mode; O_APPEND
//     writers seek to the (new) end on every write, so they keep
//     logging to the same path. The only loss window is bytes
//     written between the copy and the truncate, which are either
//     duplicated into .1 or dropped — acceptable for service logs,
//     not used for the audit log.
//
// mihomo-mcp runs a one-minute rotation loop for the daemon logs (and
// the audit log, in case it grew while MCP was down); mihomo.mcp and
// mihomo.tailscale also rotate at start, and the Tailscale monitor
// rotates on each poll, so rotation still happens when MCP itself
// is disabled.
const (
	logRotateMaxBytes = 1 << 20 // 1 MiB
	logRotateKeep     = 2
	logRotateInterval = time.Minute
)

// shiftLogGenerations moves <path>.1 -> <path>.2 (dropping the old
// .2). The caller then creates the new .1.
func shiftLogGenerations(path string) {
	_ = os.Remove(path + ".2")
	_ = os.Rename(path+".1", path+".2")
}

// rotateLogRename rotates path by rename if it reached the size
// cap. Returns true when a rotation happened.
func rotateLogRename(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() < logRotateMaxBytes {
		return false
	}
	shiftLogGenerations(path)
	if err := os.Rename(path, path+".1"); err != nil {
		return false
	}
	return true
}

// rotateLogCopyTruncate rotates path by copy+truncate if it
// reached the size cap, preserving inode and permissions for
// writers holding an O_APPEND fd. Returns true on rotation.
func rotateLogCopyTruncate(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() < logRotateMaxBytes {
		return false
	}
	src, err := os.Open(path)
	if err != nil {
		return false
	}
	defer src.Close()
	shiftLogGenerations(path)
	tmp := path + ".1.tmp"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fi.Mode().Perm())
	if err != nil {
		return false
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		_ = os.Remove(tmp)
		return false
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	_ = os.Chmod(tmp, fi.Mode().Perm())
	if err := os.Rename(tmp, path+".1"); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	// Truncate in place: same inode, same mode, O_APPEND writers
	// continue at offset 0 on their next write.
	if err := os.Truncate(path, 0); err != nil {
		return false
	}
	return true
}

// rotateServiceLogs rotates the daemon/audit logs mihomo-mcp is
// responsible for. Safe to call repeatedly.
func (s *Server) rotateServiceLogs() {
	rotateLogCopyTruncate(filepath.Join(s.paths.runDir(), "mcp.log"))
	rotateLogCopyTruncate(filepath.Join(s.paths.runDir(), "tailscaled.log"))
	s.auditMu.Lock()
	rotateLogRename(s.paths.auditPath())
	s.auditMu.Unlock()
}

// logRotationLoop rotates once immediately, then every minute,
// until ctx is done. Started from main only (not in tests).
func (s *Server) logRotationLoop(ctx context.Context) {
	s.rotateServiceLogs()
	ticker := time.NewTicker(logRotateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.rotateServiceLogs()
		}
	}
}
