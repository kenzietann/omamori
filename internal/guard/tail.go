package guard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

const maxLine = 64 << 10

// Lines reads every line of a stream and hands it on. A line that is too long is dropped.
func Lines(ctx context.Context, from io.Reader, out chan<- string) error {
	reader := bufio.NewReaderSize(from, maxLine)
	tooLong := false
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			tooLong = true
			continue
		}
		if len(line) > 0 && !tooLong {
			select {
			case out <- string(line):
			case <-ctx.Done():
				return nil
			}
		}
		tooLong = false
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Follow hands on the lines that are added to a file from now on. It goes on with the new file when the log is
// rotated, and from the start when it is emptied.
func Follow(ctx context.Context, path string, pause time.Duration, out chan<- string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { file.Close() }()
	offset, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}

	var rest []byte // a line that is not finished yet
	dropping := false
	buffer := make([]byte, 64<<10)
	drain := func() error {
		for {
			count, err := file.Read(buffer)
			offset += int64(count)
			chunk := buffer[:count]
			for len(chunk) > 0 {
				end := bytes.IndexByte(chunk, '\n')
				if end < 0 {
					if rest = append(rest, chunk...); len(rest) > maxLine {
						rest, dropping = rest[:0], true
					}
					break
				}
				line := string(append(rest, chunk[:end]...))
				rest, chunk = rest[:0], chunk[end+1:]
				if dropping {
					dropping = false
					continue
				}
				select {
				case out <- line:
				case <-ctx.Done():
					return nil
				}
			}
			if count == 0 || err != nil {
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				return nil
			}
		}
	}

	ticker := time.NewTicker(pause)
	defer ticker.Stop()
	for {
		if err := drain(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		now, err := os.Stat(path)
		if err != nil {
			continue // between the two steps of a rotation
		}
		old, err := file.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(now, old) {
			next, err := os.Open(path)
			if err != nil {
				continue
			}
			if err := drain(); err != nil { // what came after the last look at the old file
				next.Close()
				return err
			}
			file.Close()
			file, offset, rest, dropping = next, 0, rest[:0], false
		} else if now.Size() < offset {
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				return err
			}
			offset, rest, dropping = 0, rest[:0], false
		}
	}
}
