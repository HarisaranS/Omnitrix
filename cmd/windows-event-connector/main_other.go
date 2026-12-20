//go:build !windows

package main

import "log"

func main() { log.Fatal("the Windows Event Log connector requires Windows") }
