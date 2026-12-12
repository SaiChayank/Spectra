#!/bin/sh
# E3 single scoring run: Suricata 7.0.8 + ET Open (rules of 2026-11-07, same as every earlier baseline)
# over each held-out capture, then bench_e3.py once. Held-out hashes are verified by bench_e3.py against E3-A2.
set -u
B=$HOME/Projects/Spectra_bench_data; R=$B/stratosphere; S=$B/suricata/out_e3
REPO=$(cd "$(dirname "$0")/../../../.." && pwd); EV=$REPO/docs/evidence/2026-12-12/bench
for d in "$R"/*/; do
  folder=$(basename "$d")
  for f in "$d"*.pcap; do
    stem=$(basename "$f" .pcap); o="$S/$folder/$stem"
    if [ ! -s "$o/eve.json" ]; then
      mkdir -p "$o"
      docker run --rm -v "$f":/in.pcap:ro -v $B/suricata/rules:/var/lib/suricata:ro -v "$o":/out jasonish/suricata:7.0.8 \
        suricata -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/suricata.rules -r /in.pcap -l /out -k none >/dev/null 2>&1
      echo "suricata $folder/$stem exit=$? alerts=$(grep -c '"event_type":"alert"' "$o/eve.json" 2>/dev/null)"
    fi
  done
done
echo "SURICATA DONE $(date -u +%FT%TZ)"
T=$(mktemp -d "${TMPDIR:-/tmp}/e3data.XXXX")
cd "$REPO/backend" && SPECTRA_DATA_DIR=$T .venv/bin/python scripts/bench_e3.py --suricata-out "$S" --out "$EV/e3.json" > "$EV/e3.stdout.txt" 2>&1
echo "BENCH exit=$? $(date -u +%FT%TZ)"
