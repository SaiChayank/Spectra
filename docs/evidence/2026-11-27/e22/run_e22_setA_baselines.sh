#!/bin/sh
# Zeek 7.0.5 + Suricata 7.0.8 (ET Open rules of 2026-11-07, same as every earlier baseline) over every set_A capture.
set -u
B=$HOME/Projects/Spectra_bench_data
for day in Wednesday-28-02-2018 Thursday-01-03-2018; do
  P=$B/cic2018_infil/$day; Z=$B/zeek/e22-setA/$day; S=$B/suricata/out_e22A/$day
  mkdir -p $Z $S
  for f in $P/pcap__*; do
    n=$(basename "$f")
    if [ ! -s "$Z/$n"/conn.log ]; then
      mkdir -p "$Z/$n"
      docker run --rm --user $(id -u):$(id -g) -v $P:/pcaps:ro -v "$Z/$n":/out -w /out zeek/zeek:7.0.5 zeek -C -r "/pcaps/$n" >"$Z/$n"/stdout.txt 2>&1
      echo "zeek $day $n exit=$? conn=$(grep -vc '^#' "$Z/$n"/conn.log 2>/dev/null)"
    fi
    if [ ! -s "$S/$n"/eve.json ]; then
      mkdir -p "$S/$n"
      docker run --rm -v "$f":/in.pcap:ro -v $B/suricata/rules:/var/lib/suricata:ro -v "$S/$n":/out jasonish/suricata:7.0.8 \
        suricata -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/suricata.rules -r /in.pcap -l /out -k none >/dev/null 2>&1
      echo "suricata $day $n exit=$? alerts=$(grep -c '"event_type":"alert"' "$S/$n"/eve.json 2>/dev/null)"
    fi
  done
done
echo DONE
