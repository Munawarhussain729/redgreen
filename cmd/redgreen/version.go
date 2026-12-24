package main

import (
	"context"
	"fmt"
)

// version is the CLI's release version; the MCP server reports it in
// its serverInfo.
const version = "0.5.0"

func runVersion(context.Context, []string) int {
	fmt.Println("redgreen " + version)
	return 0
}
