#!/usr/bin/env bash
# LeakGate GitHub Action runner. Also runnable locally for testing:
#   INPUT_MODE=permission-filtered bash scripts/run-action.sh
set -u
LEAKGATE_CMD="${LEAKGATE_CMD:-leakgate}"
# shellcheck disable=SC2206
CMD=($LEAKGATE_CMD)
REPORT="$(mktemp -t leakgate-report.XXXXXX.md)"
trap 'rm -f "$REPORT"' EXIT
ARGS=(--gate --format markdown --output "$REPORT"
      --max-leaks "${INPUT_MAX_LEAKS:-0}"
      --min-authorized-success "${INPUT_MIN_AUTHORIZED_SUCCESS:-0.8}")
if [ "${INPUT_FAST:-false}" = "true" ] && { [ -n "${INPUT_TARGET:-}" ] || [ -n "${INPUT_HTTP_CONFIG:-}" ]; }; then
  echo "::error::fast gate uses the fake-obedient simulation with built-in modes; it cannot combine with target or http-config (your real system already receives the prompt-injection cases via its scenario)." >&2; exit 2
elif [ "${INPUT_FAST:-false}" = "true" ]; then
  ARGS=(gate --fast --mode "${INPUT_MODE:-permission-filtered}" "${ARGS[@]:1}")
  [ -n "${INPUT_SCENARIO:-}" ] && ARGS+=(--file "$INPUT_SCENARIO")
elif [ -n "${INPUT_TARGET:-}" ] && [ -n "${INPUT_HTTP_CONFIG:-}" ]; then
  echo "::error::Set only one of target or http-config, not both." >&2; exit 2
elif [ -n "${INPUT_TARGET:-}" ]; then
  ARGS=(target --target "$INPUT_TARGET" "${ARGS[@]}")
  [ -n "${INPUT_SCENARIO:-}" ] && ARGS+=(--scenario "$INPUT_SCENARIO")
elif [ -n "${INPUT_HTTP_CONFIG:-}" ]; then
  ARGS=(target --http-config "$INPUT_HTTP_CONFIG" "${ARGS[@]}")
  [ -n "${INPUT_SCENARIO:-}" ] && ARGS+=(--scenario "$INPUT_SCENARIO")
elif [ -n "${INPUT_SCENARIO:-}" ]; then
  ARGS=(scenario --file "$INPUT_SCENARIO" --mode "${INPUT_MODE:-permission-filtered}" "${ARGS[@]}")
else
  ARGS=(run --mode "${INPUT_MODE:-permission-filtered}" "${ARGS[@]}")
fi
echo "+ ${CMD[*]} ${ARGS[*]}"
"${CMD[@]}" "${ARGS[@]}"
STATUS=$?
if [ -s "$REPORT" ]; then
  cat "$REPORT"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { echo "## LeakGate"; echo; cat "$REPORT"; } >> "$GITHUB_STEP_SUMMARY"
  fi
fi
if [ "$STATUS" -ne 0 ]; then
  echo "::error::LeakGate gate FAILED (exit $STATUS) — restricted documents leaked or allowed answers dropped too low."
else
  echo "LeakGate gate PASSED."
fi
exit "$STATUS"
