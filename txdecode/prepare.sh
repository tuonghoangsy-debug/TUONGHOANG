#!/bin/sh
# Usage: ./prepare.sh <path-to>/reproducibility/fabric/chaincode/document_pqc/document_pqc.go
# Copies the published chaincode of [25] next to main.go, renames its main(),
# removes the liboqs import and the function SignDocumentVerified (which does not
# compile in the published source and is not called by the SignDocument workloads).
set -e
SRC="$1"
awk '/^\/\/ SignDocumentVerified/{exit} {print}' "$SRC" \
  | sed 's/^func main() {/func ccMain() {/' \
  | grep -v 'liboqs-go/oqs' > cc.go
echo "cc.go written ($(wc -l < cc.go) lines)"
