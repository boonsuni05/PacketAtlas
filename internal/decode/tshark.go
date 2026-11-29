// Package decode isolates the offline TShark process and its field format.
package decode

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"packetatlas/internal/atlas"
)

var fields = strings.Fields("frame.number frame.time_epoch ip.src ip.dst udp.srcport udp.dstport dns.id dns.flags.response dns.qry.name dns.qry.type dns.qry.class tcp.srcport tcp.dstport tcp.stream tcp.flags tcp.seq_raw tcp.ack_raw")

func Binary() (string, error) {
	if path, err := exec.LookPath("tshark"); err == nil {
		return path, nil
	}
	if dir := os.Getenv("ProgramFiles"); dir != "" {
		path := filepath.Join(dir, "Wireshark", "tshark.exe")
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("TShark is missing: install Wireshark's tshark executable and add it to PATH")
}
func Read(ctx context.Context, binary, path string, observe func(atlas.Packet)) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a saved capture file", path)
	}
	capture, err := os.Open(path)
	if err != nil {
		return err
	}
	defer capture.Close()
	args := []string{"-n", "-r", "-", "-Y", "ip && (tcp || (udp && dns && dns.count.queries == 1 && dns.flags.opcode == 0))", "-T", "fields", "-E", "occurrence=f"}
	for _, field := range fields {
		args = append(args, "-e", field)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	// Stream bytes through a pipe so TShark needs no access to the capture directory.
	cmd.Stdin = bufio.NewReader(capture)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("start TShark: %w", err)
	}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		var p atlas.Packet
		p, err = parse(scanner.Text())
		if err != nil {
			break
		}
		observe(p)
	}
	if err == nil {
		err = scanner.Err()
	}
	if err != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return fmt.Errorf("%s: decode fields: %w", path, err)
	}
	if waitErr != nil {
		return fmt.Errorf("TShark could not decode %s: %v %s", path, waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}
func parse(line string) (p atlas.Packet, err error) {
	v := strings.Split(line, "\t")
	if len(v) != len(fields) {
		return p, fmt.Errorf("expected %d fields, got %d", len(fields), len(v))
	}
	p.Number, err = strconv.Atoi(v[0])
	if err != nil {
		return
	}
	instant, err := time.ParseDuration(v[1] + "s")
	if err != nil {
		return p, err
	}
	p.NS = int64(instant)
	if v[4] != "" && v[6] != "" {
		p.DNS = true
		p.From = v[2] + ":" + v[4]
		p.To = v[3] + ":" + v[5]
		p.Reply, err = strconv.ParseBool(v[7])
		p.ID = v[6]
		p.Question = v[8]
		p.QType = v[9]
		p.Class = v[10]
		return
	}
	p.From = v[2] + ":" + v[11]
	p.To = v[3] + ":" + v[12]
	p.Stream = v[13]
	for i, dst := range []*uint32{&p.Flags, &p.Seq, &p.Ack} {
		n, e := strconv.ParseUint(v[14+i], 0, 32)
		if e != nil {
			return p, e
		}
		*dst = uint32(n)
	}
	return
}
