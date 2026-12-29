#!/bin/bash

set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# The binary is run on the host, not in a container, so it is built for the
# host platform.
cd "${DIR}" && go build -o "$1"
