package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const version = "0.1.0"

type oneShotResponse struct {
	OK     bool `json:"ok"`
	Result any  `json:"result,omitempty"`
	Error  any  `json:"error,omitempty"`
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version)
			return
		case "manifest":
			writeOneShot(os.Stdout, oneShotResponse{OK: true, Result: manifest()})
			return
		}
	}

	if err := runSession(os.Stdin, os.Stdout); err != nil {
		os.Exit(1)
	}
}

func manifest() map[string]any {
	return map[string]any{
		"id":               "fleet.transfer",
		"name":             "Fleet Transfer",
		"version":          version,
		"protocol":         protocolName,
		"actions":          []string{"prepare_source", "prepare_target"},
		"approval_actions": []string{"prepare_source", "prepare_target"},
	}
}

func writeOneShot(w io.Writer, response oneShotResponse) {
	_ = json.NewEncoder(w).Encode(response)
}
