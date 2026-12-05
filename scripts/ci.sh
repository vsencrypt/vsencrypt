#!/bin/bash -e

echo "ci: pwd=$(pwd)"
echo "ci: RUNNER_OS=$RUNNER_OS"
echo "ci: PATH=$PATH"

if [[ $RUNNER_OS == 'X-Windows' ]]; then
  df
  which MSBuild.exe
  # /c/Program Files/Microsoft Visual Studio/18/Enterprise/MSBuild/Current/Bin/MSBuild.exe
  which cl.exe || true

  MSBuild.exe -target:Build -property:Configuration=Debug   -property:Platform=Win32
  MSBuild.exe -target:Build -property:Configuration=Release -property:Platform=Win32
  MSBuild.exe -target:Build -property:Configuration=Debug   -property:Platform=x64
  MSBuild.exe -target:Build -property:Configuration=Release -property:Platform=x64
  find .
  uname -s

  exe=$(find . -name "vsencrypt.exe" | head -n 1)
  if [ -z "$exe" ]; then
    echo "Error: vsencrypt.exe not found"
    exit 1
  fi
  printf 'ci smoke test' > ci_smoke.txt
  "$exe" -e -i ci_smoke.txt -o ci_smoke.vse -p secret123 -f || exit 1
  "$exe" -d -i ci_smoke.vse -o ci_smoke.out -p secret123 -f || exit 1
  cmp ci_smoke.txt ci_smoke.out || exit 1
  rm -f ci_smoke.txt ci_smoke.vse ci_smoke.out
else
  # Linux or mac
  make
  make test
  out=vsencrypt.$(uname -s)
  mv vsencrypt $out
  find .
fi
