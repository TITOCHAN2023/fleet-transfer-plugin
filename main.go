package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const version = "0.2.1"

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
		"schema_version":   1,
		"id":               "fleet.transfer",
		"name":             "Fleet Transfer",
		"version":          version,
		"protocol":         protocolName,
		"runtime":          "peer",
		"actions":          []string{"prepare_source", "prepare_target"},
		"approval_actions": []string{"prepare_source", "prepare_target"},
		"action_specs": map[string]any{
			"prepare_source": map[string]string{"runtime": "peer", "role": "source"},
			"prepare_target": map[string]string{"runtime": "peer", "role": "target"},
		},
		"peer_protocols": []any{map[string]any{
			"id":        "fleet.transfer.v2",
			"abi":       protocolName,
			"transport": "direct_ordered",
			"approval":  "both_once",
			"roles": map[string]string{
				"source": "prepare_source",
				"target": "prepare_target",
			},
		}},
	}
}

func writeOneShot(w io.Writer, response oneShotResponse) {
	_ = json.NewEncoder(w).Encode(response)
}
