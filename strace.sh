#!/bin/bash

# Usage function to display help
usage() {
    echo "Usage: $0 -p <pid> [-t <seconds>] [-o <output_file>]"
    echo "  -p <pid>        : Process ID to trace"
    echo "  -t <seconds>    : Duration to run strace (default: 10 seconds)"
    echo "  -o <output_file>: Output file for strace results (default: strace_output.txt)"
    exit 1
}

# Default values
DURATION=10
OUTPUT_FILE="strace_output.txt"

# Parse command-line flags
while getopts "p:t:o:" opt; do
    case $opt in
        p) PID=$OPTARG ;;
        t) DURATION=$OPTARG ;;
        o) OUTPUT_FILE=$OPTARG ;;
        *) usage ;;
    esac
done

# Check if PID is provided
if [ -z "$PID" ]; then
    echo "Error: PID is required"
    usage
fi

# Validate PID
if ! ps -p "$PID" > /dev/null 2>&1; then
    echo "Error: Process with PID $PID does not exist"
    exit 1
fi

# Validate duration
if ! [[ "$DURATION" =~ ^[0-9]+$ ]] || [ "$DURATION" -le 0 ]; then
    echo "Error: Duration must be a positive integer"
    exit 1
fi

# Run strace with timeout
echo "Tracing process $PID for $DURATION seconds, output to $OUTPUT_FILE..."
timeout "$DURATION" strace -p "$PID" -c -o "$OUTPUT_FILE" 2>/dev/null

# Check if strace ran successfully
if [ $? -eq 0 ]; then
    echo "Strace completed. Results saved to $OUTPUT_FILE"
else
    echo "Error: Failed to run strace on PID $PID"
    exit 1
fi