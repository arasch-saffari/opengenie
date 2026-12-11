# Shared runner setup. Source this file from a headless entry point.

input_file() {
  local path="$1"
  if [[ ! -f $path || ! -r $path ]]; then
    echo "Not a readable input file: $path" >&2
    return 2
  fi
  printf '%s/%s\n' "$(cd "$(dirname "$path")" && pwd)" "$(basename "$path")"
}

configure_ghidra() {
  local prefix formula
  project_name="$1"
  if [[ ! $project_name =~ ^[[:alnum:]_][[:alnum:]_.-]*$ ]]; then
    echo "Invalid Ghidra project name: $project_name" >&2
    exit 2
  fi
  ghidra_headless="${GHIDRA_HEADLESS:-$(command -v analyzeHeadless || true)}"
  ghidra_headless="${ghidra_headless:-/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless}"
  if [[ ! -x $ghidra_headless ]]; then
    echo "Set GHIDRA_HEADLESS to a Ghidra analyzeHeadless executable." >&2
    exit 2
  fi
  if [[ -z ${JAVA_HOME:-} ]] && command -v brew >/dev/null 2>&1; then
    for formula in openjdk@25 openjdk; do
      prefix="$(brew --prefix "$formula" 2>/dev/null || true)"
      if [[ -x "$prefix/libexec/openjdk.jdk/Contents/Home/bin/java" ]]; then
        export JAVA_HOME="$prefix/libexec/openjdk.jdk/Contents/Home"
        break
      fi
    done
  fi
  if [[ -n ${JAVA_HOME:-} ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
  if ! command -v java >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    echo "A Ghidra-compatible Java runtime (JAVA_HOME) and Python 3 are required." >&2
    exit 2
  fi
}

prepare_ghidra_run() {
  local workflow="$1" output_parent project_root
  if [[ -n ${OPENGENIE_OUTPUT_DIR:-} ]]; then
    output_parent="$(dirname "$OPENGENIE_OUTPUT_DIR")"
    mkdir -p -- "$output_parent"
    if ! mkdir -- "$OPENGENIE_OUTPUT_DIR"; then
      echo "Choose a new OPENGENIE_OUTPUT_DIR so earlier reports remain intact." >&2
      exit 2
    fi
    output_dir="$(cd "$OPENGENIE_OUTPUT_DIR" && pwd)"
  else
    output_parent="$report_root"
    mkdir -p -- "$output_parent"
    output_dir="$(mktemp -d "$output_parent/$workflow.XXXXXXXX")"
    output_dir="$(cd "$output_dir" && pwd)"
  fi

  project_root="${OPENGENIE_PROJECT_ROOT:-$script_dir/../analysis/local}"
  mkdir -p -- "$project_root"
  project_dir="$(mktemp -d "$project_root/$workflow.XXXXXXXX")"
  project_dir="$(cd "$project_dir" && pwd)"
  cp -R -- "$script_dir/ghidra" "$project_dir/ghidra"
  export OPENGENIE_OUTPUT_DIR="$output_dir/.incomplete"
  mkdir -- "$OPENGENIE_OUTPUT_DIR"
}

run_headless() {
  local logs="$output_dir/ghidra"
  local headless_status=0 bad_status=0
  headless_command=("$ghidra_headless" "$project_dir" "$project_name"
    -scriptPath "$project_dir/ghidra" "$@" -log "$logs.log" -scriptlog "$logs-scripts.log")
  if [[ ${OPENGENIE_VERBOSE:-0} == 1 ]]; then
    "${headless_command[@]}" 2>&1 | tee "$logs-console.log" || headless_status=$?
  else
    "${headless_command[@]}" >"$logs-console.log" 2>&1 || headless_status=$?
  fi
  if [[ $headless_status != 0 ]]; then
    printf 'Headless analysis failed (exit %s). Full log: %s\n' "$headless_status" "$logs-console.log" >&2
    exit 1
  fi
  LC_ALL=C grep -Enm 1 '^ERROR[[:space:]]|REPORT SCRIPT ERROR|[Aa]nalysis timed out|UnsupportedClassVersionError' \
    "$logs-console.log" >&2 || bad_status=$?
  if [[ $bad_status != 1 ]]; then
    echo "Ghidra reported an error or the log could not be checked. Full log: $logs-console.log" >&2
    exit 1
  fi
}

publish_ghidra_run() {
  local workflow="$1" artifact
  if ! python3 "$script_dir/finish_ghidra_run.py" publish "$OPENGENIE_OUTPUT_DIR" \
      "$script_dir" "$workflow" "${headless_command[@]}"; then
    echo "Full log: $output_dir/ghidra-console.log" >&2
    exit 1
  fi
  for artifact in "$OPENGENIE_OUTPUT_DIR"/*; do
    if [[ ${artifact##*/} != run_manifest.json ]]; then
      mv -- "$artifact" "$output_dir/"
    fi
  done
  mv -- "$OPENGENIE_OUTPUT_DIR/run_manifest.json" "$output_dir/"
  rmdir -- "$OPENGENIE_OUTPUT_DIR"
}

run_ghidra_workflow() {
  local workflow="$1" name="$2" previous_run
  local report_root="$script_dir/../analysis/generated"
  shift 2
  configure_ghidra "$name"
  if [[ -z ${OPENGENIE_OUTPUT_DIR:-} && ${OPENGENIE_FRESH:-0} != 1 ]]; then
    previous_run="$(python3 "$script_dir/finish_ghidra_run.py" find "$report_root" \
      "$script_dir" "$workflow" "$ghidra_headless" "$@")"
    if [[ -n $previous_run ]]; then
      if [[ ${OPENGENIE_VERBOSE:-0} == 1 ]]; then
        cat "$previous_run/ghidra-console.log"
      fi
      python3 "$script_dir/finish_ghidra_run.py" summary "$previous_run" Reused
      return
    fi
  fi
  prepare_ghidra_run "$workflow"
  run_headless "$@"
  publish_ghidra_run "$workflow"
  python3 "$script_dir/finish_ghidra_run.py" summary "$output_dir" Completed
}
