#!/bin/bash
set -e

echo "Starting ScamSense deployment..."

# Compile Java backend
mkdir -p backend/out
javac -d backend/out backend/*.java

echo "Compilation successful!"
echo "Starting ScamSense server..."

# Launch application
exec java -cp backend/out ScamSenseServer
