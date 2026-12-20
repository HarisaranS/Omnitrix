package collector

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// Secret reads a configured environment value or a deployment-mounted secret file.
func Secret(name string) (string, error) {
	value, path := os.Getenv(name), os.Getenv(name+"_FILE")
	if path == "" {
		return value, nil
	}
	if value != "" {
		return "", fmt.Errorf("configure either %s or %s_FILE", name, name)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot open %s_FILE", name)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("invalid %s_FILE", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(data) > 8192 {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}
