#!/usr/bin/env bash
# Driver for the demo video (docs/demo.mp4). Every command shown is really executed;
# only the typing animation is simulated. All traffic stays on 127.0.0.1 (local mocks only).
#   /tmp/fgvid/bin/asciinema rec --overwrite --cols 224 --rows 32 \
#     -c "bash demo/record-demo.sh" /tmp/forkguard-demo.cast
#   /tmp/fgvid/bin/agg --font-family "JetBrains Mono" --font-size 18 --line-height 1.35 \
#     --theme monokai --fps-cap 30 --idle-time-limit 12 --last-frame-duration 5 --no-loop \
#     /tmp/forkguard-demo.cast /tmp/forkguard-demo.gif
#   ffmpeg -y -i /tmp/forkguard-demo.gif -movflags +faststart -pix_fmt yuv420p \
#     -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" -c:v libx264 -crf 18 docs/demo.mp4
# The intermediate GIF is never committed; the README links only the MP4.
set -u
cd "$(dirname "$0")/.."
export FORKGUARD_HOME=$(mktemp -d /tmp/fg-video.XXXX)
trap 'rm -rf "$FORKGUARD_HOME"' EXIT
FG="python3 -m forkguard"

B=$'\033[1m'; D=$'\033[2m'; Y=$'\033[1;33m'; C=$'\033[1;36m'; G=$'\033[1;32m'; Z=$'\033[0m'
say()  { printf '%s# %s%s\n' "$Y" "$1" "$Z"; }
typ()  { printf '%s$ %s' "$G" "$Z"; local s="$1" i; for ((i=0;i<${#s};i++)); do printf '%s' "${s:i:1}"; sleep 0.018; done; printf '\n'; sleep 0.3; }
cls()  { printf '\033[2J\033[H'; }
card() { cls; local n=$1; shift; printf '\n%.0s' $(seq 1 "$n"); for l in "$@"; do printf '%s\n' "$l"; done; }

# (a) title
card 8 "   ${B}${C}ForkGuard${Z}" "" \
  "   ${B}Detonation sandboxes for security teams${Z}" "" \
  "   Run untrusted AI agents, MCP servers, suspicious PRs and npm/PyPI packages" \
  "   in isolated Linux sandboxes, keep real credentials out, and get an IOC report" \
  "   when the code tries to steal them." "" \
  "   ${D}Every command below is a real run on this machine. Samples are synthetic,${Z}" \
  "   ${D}canary keys are synthetic, and nothing touches the internet.${Z}"
sleep 6

# (b) audit
cls
say "1/3  Isolation self-audit: six harmless checks against local mocks"
typ "python3 -m forkguard audit"
$FG audit 2>/dev/null
sleep 12

# (c) detonate
cls
say "2/3  Detonate a synthetic malicious PyPI package (its setup.py steals credentials)"
typ "cat examples/malicious-pypi-package/setup.py | sed -n '15,31p'"
sed -n '15,31p' examples/malicious-pypi-package/setup.py
sleep 6
cls
say "2/3  Run it inside a fresh sandbox with synthetic canary credentials"
typ "python3 -m forkguard detonate examples/malicious-pypi-package --policy examples/policy.json"
$FG detonate examples/malicious-pypi-package --policy examples/policy.json > "$FORKGUARD_HOME/detonation.txt" 2>&1
EC=$?
sed -n '1,26p' "$FORKGUARD_HOME/detonation.txt"
sleep 9
cls
say "2/3  Same report, continued: filesystem diff, egress log and timeline"
sed -n '27,50p' "$FORKGUARD_HOME/detonation.txt"
echo "exit code: $EC  (detonate exits 2 when a threat is observed)"
sleep 11

# (d) benchmarks
cls
say "3/3  Latency benchmarks (30 iterations, bubblewrap + OverlayFS backend)"
typ "python3 -m forkguard bench --iterations 30"
python3 -m forkguard bench --iterations 30 2>/dev/null
echo
say "Benchmarks vary slightly between runs; the README table uses the committed benchmarks/results.json"

sleep 9

# (e) end
card 9 "   ${B}${C}ForkGuard${Z}" "" \
  "   Isolation self-audit: ${B}6/6 checks passed${Z}" \
  "   Malicious package: ${B}canary tripped, sandbox quarantined, MALICIOUS_BEHAVIOR_CONFIRMED${Z}" \
  "   Cold start 28 ms p50   Fork 27 ms p50   Pause/resume 4.6 ms p50" "" \
  "   ${B}github.com/ritvikindupuri/ForkGuard${Z}"
sleep 6
