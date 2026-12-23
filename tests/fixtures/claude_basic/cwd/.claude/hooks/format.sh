#!/bin/sh
# Safe hook: bounded output from a jq pipeline.
jq -r '.tool_input.file_path // empty' | head -c 2000
