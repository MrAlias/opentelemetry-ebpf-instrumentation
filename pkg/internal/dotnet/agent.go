// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

//go:embed embedded/agent.dll
var agentAssembly []byte

const (
	ipcCommandSetProfiler      uint8 = 0x03
	ipcCommandAttachProfiler   uint8 = 0x01
	ipcCommandApplyStartupHook uint8 = 0x07

	agentDirectoryPrefix = "obi-dotnet-"
	assemblyFile         = "OpenTelemetry.Obi.Agent.dll"
	profilerFile         = "profiler.so"
	settingsFile         = "settings"

	hresultProfilerAlreadyActive ipcServerError = 0x8013136a
)

// The runtime needs an identifier, but the profiler accepts any.
var profilerClassID = [16]byte([]byte("obi-dotnet-agent"))

// LoadAgent runs OBI's agent in a .NET 8 or newer process, through the diagnostic socket of the
// runtime. The agent then listens at an abstract Unix socket. An agent that is there already moves
// to the new endpoint.
func LoadAgent(ctx context.Context, pid app.PID, startTime uint64, endpoint string, token []byte) error {
	process, err := procs.OpenProcessHandle(pid, startTime)
	if err != nil {
		return err
	}
	defer process.Close()
	tempDir, err := tempDirOf(pid)
	if err != nil {
		return err
	}
	target, err := resolveDiagnosticTarget(ctx, process, tempDir)
	if err != nil {
		return fmt.Errorf("OBI needs the diagnostic socket of .NET 8 or newer: %w", err)
	}
	defer target.directory.Close()

	name, err := loadedAgent(pid)
	if err != nil {
		return err
	}
	isLoaded := name != ""
	if !isLoaded {
		name = agentDirectoryPrefix + rand.Text()
	}
	files, err := installAgent(pid, target.directory, name, endpoint, token)
	if err != nil {
		return fmt.Errorf("copying the .NET agent to %s of the process: %w", tempDir, err)
	}
	defer files.Close()

	directory := filepath.Join(tempDir, name)
	if !isLoaded {
		if err := attachProfiler(ctx, target.socketPath, filepath.Join(directory, profilerFile)); err != nil {
			_ = os.RemoveAll(fmt.Sprintf("/proc/self/fd/%d/%s", target.directory.Fd(), name))
			return err
		}
	}
	if err := applyStartupHook(ctx, target.socketPath, filepath.Join(directory, assemblyFile)); err != nil {
		return err
	}
	// The agent removes its settings when it starts.
	if err := files.Remove(settingsFile); err == nil {
		return errors.New("the application has disabled startup hooks, for example because it was trimmed, so OBI cannot load its agent")
	}
	return nil
}

func tempDirOf(pid app.PID) (string, error) {
	process, err := procfs.NewProc(int(pid))
	if err != nil {
		return "", err
	}
	environment, err := process.Environ()
	if err != nil {
		return "", fmt.Errorf("reading the environment of the process: %w", err)
	}
	for _, variable := range environment {
		if value, found := strings.CutPrefix(variable, "TMPDIR="); found && value != "" {
			return value, nil
		}
	}
	return "/tmp", nil
}

// loadedAgent returns the name of the directory from which the process loaded an agent, for example
// for an OBI that ran before. The runtime cannot unload it, or load another version.
func loadedAgent(pid app.PID) (string, error) {
	maps, err := procs.FindLibMaps(pid)
	if err != nil {
		return "", err
	}
	for _, mapping := range maps {
		directory, file := filepath.Split(strings.TrimSuffix(mapping.Pathname, " (deleted)"))
		if name := filepath.Base(directory); file == profilerFile && strings.HasPrefix(name, agentDirectoryPrefix) {
			return name, nil
		}
	}
	return "", nil
}

// installAgent writes the files of the agent to a directory that belongs to the user of the process.
func installAgent(pid app.PID, parent *os.File, name, endpoint string, token []byte) (*os.Root, error) {
	process, err := procfs.NewProc(int(pid))
	if err != nil {
		return nil, err
	}
	status, err := process.NewStatus()
	if err != nil {
		return nil, err
	}
	const effective = 1
	uid, gid := int(status.UIDs[effective]), int(status.GIDs[effective])

	// A root does not follow links that the application could place there.
	root, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", parent.Fd()))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	directory, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	settings := fmt.Appendf(nil, "%s\n%x\n", endpoint, token)
	for _, file := range []struct {
		name    string
		content []byte
	}{{assemblyFile, agentAssembly}, {profilerFile, agentProfiler}, {settingsFile, settings}} {
		if err := writeOnce(directory, file.name, file.content, uid, gid); err != nil {
			directory.Close()
			return nil, err
		}
	}
	if err := directory.Lchown(".", uid, gid); err != nil {
		directory.Close()
		return nil, err
	}
	return directory, nil
}

func writeOnce(directory *os.Root, name string, content []byte, uid, gid int) error {
	if name == settingsFile {
		_ = directory.Remove(name)
	}
	file, err := directory.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	return errors.Join(err, file.Chown(uid, gid), file.Close())
}

func attachProfiler(ctx context.Context, socketPath, library string) error {
	timeout := uint32(math.MaxInt32)
	if deadline, ok := ctx.Deadline(); ok {
		timeout = uint32(max(time.Until(deadline).Milliseconds(), 0))
	}
	var payload []byte
	payload = binary.LittleEndian.AppendUint32(payload, timeout)
	payload = append(payload, profilerClassID[:]...)
	payload = appendIPCString(payload, library)
	const clientDataSize = 0
	payload = binary.LittleEndian.AppendUint32(payload, clientDataSize)
	err := runIPCCommand(ctx, socketPath, ipcCommandSetProfiler, ipcCommandAttachProfiler, payload)
	var failure ipcServerError
	if errors.As(err, &failure) && failure == hresultProfilerAlreadyActive {
		return errors.New("another .NET profiler is active, such as an APM agent, and the runtime supports only one")
	}
	if err != nil {
		return fmt.Errorf("attaching to the .NET runtime: %w", err)
	}
	return nil
}

func applyStartupHook(ctx context.Context, socketPath, assembly string) error {
	err := runIPCCommand(ctx, socketPath, ipcCommandSetProcess, ipcCommandApplyStartupHook, appendIPCString(nil, assembly))
	if err != nil {
		return fmt.Errorf("starting the agent in the .NET runtime: %w", err)
	}
	return nil
}

func appendIPCString(payload []byte, text string) []byte {
	encoded := append(utf16.Encode([]rune(text)), 0)
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(encoded)))
	for _, unit := range encoded {
		payload = binary.LittleEndian.AppendUint16(payload, unit)
	}
	return payload
}

// runIPCCommand sends a command whose only result is a status.
func runIPCCommand(ctx context.Context, socketPath string, commandSet, commandID uint8, payload []byte) error {
	response, err := requestIPC(ctx, socketPath, commandSet, commandID, payload)
	if err != nil {
		return err
	}
	if len(response) < binary.Size(uint32(0)) {
		return errors.New("diagnostic IPC response has no status")
	}
	const failed = 1 << 31
	if status := binary.LittleEndian.Uint32(response); status&failed != 0 {
		return ipcServerError(status)
	}
	return nil
}
