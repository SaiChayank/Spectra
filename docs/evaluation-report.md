# Spectra — Model evaluation and validation report

**Date:** 2026-11-06 · **Commit:** `a0ef02a` (branch `phase10/gate-10`) · **Status:** engineering evidence, **not a sign-off**; sections 2-8 synthetic data only, sections 9-12 real public captures (read their caveats).

This is the document `docs/datasets.md` and `docs/34_ship_plan.md` call `evaluation-report.md`, and the "model evaluation and validation report" of the project rules (the numbered `docs/10_…` template was removed in `09638ce`). It follows the honesty rules in `docs/evaluation.md` §2.

## 1. Read this first

* **Everything below is SYNTHETIC.** Benign traffic comes from `spectra.demo` (the 7-profile library and the demo baseline); attack traffic from four families written for this report (`scripts/eval_synthetic.py`). Nothing was captured from a network. The families were written by the people who wrote the detector, so the recall figures say how the detector behaves on *these* generators, **not** how well it detects real attacks.
* **Partly run (see §9): one public capture, CTU-13 scenario 1, scored for flag rate only and found uninformative.** **NOT RUN: the real-capture *baseline*** the plan calls for ("two baselines: synthetic + real capture, mirroring acceptance §6"). That capture is not on this machine. **NOT RUN: any labelled evaluation** (no per-flow ground truth was fetched; CICIDS2017/2018 and others untouched). No claim is made about detection on real traffic anywhere in this report.
* "Two baselines" here are two **synthetic** training sets (A: the single-profile demo baseline; B: the 7-profile benign-diversity library). They are a stability comparison, not the requested real/synthetic pair.
* Intervals are 95 % percentile bootstraps over flows (1000 resamples; AUC 300). Flows from one generator are not independent draws from a real population, so the intervals are optimistic.

## 2. Setup (reproducible)

`cd backend && python scripts/eval_synthetic.py --out ../docs/evidence/2026-11-06/eval-synthetic.json --n-attack 120 --n-benign 400 --evasion-sample 60` (seed `20261106`; two runs on the same commit produced identical metrics). Python 3.14.8. The JSON carries the SHA-256 and size of every generated capture and the full numbers; the transcript is `eval-synthetic.stdout.txt`.

Detector: `SpectraDetector` (IsolationForest, 300 trees, contamination 0.02, `random_state=42`) on the 39-feature schema v1, fitted on benign flows only. Training sets: **A** `make_baseline_pcap(300 flows, seed 7)` → 302 flows; **B** `make_benign_diversity_pcap(420, seed 21)` → 420 flows. Held-out benign: `test_benign_diverse` (400 flows, seed 1000, 7 profiles) and `test_benign_demo` (402 flows, demo generator, seed 99). Operating points for "recall at FPR" come from a separate validation benign set (400 flows, seed 501), never from the test sets. Ranking metrics use the raw isolation-forest score: the production 0–100 score is a percentile against the training set, clipped at 100, so it ties (found while building this — AUC computed on it was identical for every family).

## 3. False flags on held-out benign traffic

| Baseline | `test_benign_demo` | `test_benign_diverse` |
|---|---|---|
| A — demo baseline | 1.5% [0.5%, 2.7%] | **58.2% [53.5%, 63.0%]** |
| B — benign-diversity | 0.2% [0.0%, 0.8%] | 2.2% [1.0%, 3.8%] |

Baseline A flags more than half of benign traffic that does not look like its single training profile — the "baseline-matching" limitation (`docs/limitations.md` §2), measured. Baseline B's low rate is **in-distribution by construction** (train and test come from the same seven generators with different seeds), so it is a best case, not a forecast.

## 4. Detection of the synthetic attack families

Recall at the production threshold; ROC-AUC vs the diverse benign set; recall at the validation-set FPR points.

| Family | What it is | n | A recall | A AUC | A recall @1 % FPR | B recall | B AUC | B recall @1 % / 0.1 % FPR |
|---|---|---|---|---|---|---|---|---|
| `beacon_plain` | no-TLS tiny periodic records, RST end (period 1-30 s, jitter 0-30 %) | 123 | 100.0% [100.0%, 100.0%] | 0.858 [0.823, 0.890] | 0.0% | 100.0% [100.0%, 100.0%] | 1.000 [1.000, 1.000] | 100.0% / 100.0% |
| `beacon_tls` | normal-looking TLS session carrying tiny slow records (hard) | 120 | 100.0% [100.0%, 100.0%] | 0.672 [0.630, 0.710] | 0.0% | 100.0% [100.0%, 100.0%] | 0.997 [0.993, 1.000] | 96.7% / 94.2% |
| `exfil_bulk` | TLS session moving 60-140 large records (hard) | 120 | 100.0% [100.0%, 100.0%] | 0.857 [0.827, 0.888] | 0.0% | 100.0% [100.0%, 100.0%] | 1.000 [1.000, 1.000] | 100.0% / 100.0% |
| `scan` | single-SYN probes answered by RST (easy) | 120 | 100.0% [100.0%, 100.0%] | 0.958 [0.936, 0.978] | 0.0% | 100.0% [100.0%, 100.0%] | 1.000 [1.000, 1.000] | 100.0% / 100.0% |

* Both models flag **every** synthetic attack flow at the default threshold. For A that is cheap: it also flags 58 % of benign traffic, so its useful ranking quality is the AUC column (0.67–0.96), and no attack family scores above the 99th percentile of the diverse benign set (recall @1 % FPR = 0 %).
* B separates all families (AUC ≥ 0.997). The synthetic families are far from the benign library, so this is an easy test; the hardest one (`beacon_tls`) is still caught at 94 % even at 0.1 % FPR on this data.
* **Precision depends on prevalence and is computed, not measured**, from the pooled attack TPR and the diverse-benign FPR: A — 1.7% at 1 % attacks, 16.0% at 10 %; B — 31.0% at 1 %, 83.2% at 10 %, 97.8% at 50 %. At the 1 % prevalence typical of real networks, even B's precision is about a third.

## 5. Adversarial robustness (the 9B evasion attack)

Share of *flagged* attack flows (up to 60 sampled per family) that the greedy feature-perturbation attack (`modules/adv/evasion.attack`, 12 features × 6 rounds, the default budget) turns into unflagged vectors. These are perturbed **feature vectors**, not packets: a real adversary also has to realise them in traffic.

| Family | A: flows attacked | A evaded | B: flows attacked | B evaded |
|---|---|---|---|---|
| `beacon_plain` | 60 | 0.0% [0.0%, 0.0%] | 60 | 1.7% [0.0%, 5.0%] |
| `beacon_tls` | 60 | 3.3% [0.0%, 8.3%] | 60 | 100.0% [100.0%, 100.0%] |
| `exfil_bulk` | 60 | 0.0% [0.0%, 0.0%] | 60 | 100.0% [100.0%, 100.0%] |
| `scan` | 60 | 0.0% [0.0%, 0.0%] | 60 | 100.0% [100.0%, 100.0%] |

B is evaded on three of four families in 100 % of sampled flows. A's evasion rate is near zero; its attack flows start far from its narrow baseline and the default budget does not bring them back (the reason was not investigated further), and A flags most diverse benign traffic anyway, so this is not robustness in any useful sense. This agrees with the recorded 9B experiment (`HANDOFF_FINDINGS.md`): the detector is not robust to a feature-space adversary, and retraining on evaded vectors does not fix that. **No robustness claim is made.**

## 6. Cross-sector consistency

Identical benign flow shapes with the SNI swapped for one classified into each sector by `sectors.py` (400 flows per sector; the classifier's label for each SNI is asserted in the script). The only feature that can differ is `sni_length`/`sni_present`.

| Sector | SNI | A false flags | B false flags |
|---|---|---|---|
| fintech | `pay.bank.test` | 1.5% [0.5%, 2.8%] | 0.0% [0.0%, 0.0%] |
| healthcare | `portal.health.test` | 2.5% [1.0%, 4.2%] | 0.0% [0.0%, 0.0%] |
| smart_city | `cdn.city.test` | 1.8% [0.5%, 3.0%] | 0.0% [0.0%, 0.0%] |
| general | `static.assets.io` | 1.5% [0.5%, 2.8%] | 0.0% [0.0%, 0.0%] |

The spread across sectors is 1.0% for A and 0.0% for B, inside the bootstrap intervals: the detector has no sector-specific behaviour, as designed (sectors only drive scoring weights and reports). That is consistency on *synthetic* sector mixes; per-sector real traffic is untested.

## 7. What would make this a real validation

1. Approved public datasets hashed into a fresh directory with per-flow labels (`scripts/make_labels.py`), evaluated with `spectra eval run` under the honesty rules — the one capture fetched so far (§9) has no labels and is botnet-only.
2. A real benign capture from a network the operator owns, as the second baseline, held out in time from training.
3. Attack traffic not written by the detector's authors, and the 9B harness's evasion rate re-measured on it.
4. Re-run this script's tables on each.

## 8. Findings recorded while building this

* The 0–100 production score saturates at 100 and ties; any ranking metric must use the raw score.
* The single-profile demo baseline is a poor operating point on varied traffic (58 % false flags): train on what the network actually carries (`docs/ml.md`).
* The model is not evasion-robust (§5).

## 9. Real capture: CTU-13 scenario 1 (flag rate only — and confounded)

**What was run (approved by the owner on 2026-11-07).** `botnet-capture-20110810-neris.pcap` from the CTU-13 dataset (Stratosphere/CTU Prague; SHA-256 `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`, 58,266,506 bytes), fetched with `scripts/fetch_datasets.py --only ctu13-s1-pcap` into a fresh directory and verified with `spectra dataset verify`. Scored by `scripts/eval_real_pcap.py` (raw output `docs/evidence/2026-11-07/ctu13-s1-flagrate.json`) with the same two synthetic-trained baselines as §2, plus a control of 300 synthetic, plainly benign plaintext-HTTP flows. Terms: free to use with attribution (see `docs/datasets.md` for the required citation). The per-flow label file (696 MB) was not fetched, so there is **no ground truth here and nothing below is recall, precision or an FPR**.

**What the capture is.** Botnet-host traffic from 2011: 21,254 flows (13,175 TCP, 8,079 UDP), 26 source and 4,193 destination addresses; only **124 flows (0.6%) carry a TLS handshake**. Destination ports: 25 (8,392), 53 (7,698), 80 (1,315), 6667 (974), 4506 (867), 65500 (278) — mostly SMTP spam, DNS, HTTP and IRC, i.e. not encrypted C2.

| Scored by | Capture flag rate | TLS flows in capture | non-TLS flows in capture | **Benign plaintext-HTTP control** |
|---|---|---|---|---|
| A — demo baseline | 100.0% [100.0%, 100.0%] | 100.0% [100.0%, 100.0%] | 100.0% [100.0%, 100.0%] | **100.0% [100.0%, 100.0%]** |
| B — benign-diversity | 100.0% [100.0%, 100.0%] | 99.2% [97.6%, 100.0%] | 100.0% [100.0%, 100.0%] | **100.0% [100.0%, 100.0%]** |

**Reading.** Every flow is flagged, **including the benign control**, on every port. A flag rate that is the same for malicious and benign plaintext flows is not detection; it is the baseline-matching limitation in its extreme form: a detector fitted to synthetic TLS/QUIC traffic treats anything else, and even real TLS flows (flagged 99.2% by B), as anomalous. This run therefore shows two things and no more: **(1)** the parser and feature extractor process a real 58 MB, 21,254-flow capture end to end without failure (about 50 s to parse); **(2)** synthetic-trained models do not transfer to real traffic. It does **not** show that Spectra detects botnets. A meaningful test needs a *real benign baseline from the network under test* plus per-flow labels (`docs/evaluation.md` §3–§4), and for modern encrypted C2 a capture with TLS C2 rather than this 2011 plaintext botnet.

## 10. Real captures, benign-trained: CTU-Normal vs CTU botnet (pcap-level labels)

**Run.** `backend/scripts/bench_ctu.py` (raw: `docs/evidence/2026-11-07/bench/ctu-bench.json`; file SHA-256s in `docs/datasets.md` §5c; commit of the run `0342337` plus the then-uncommitted script, now `e06860a`). Model: the shipped isolation-forest detector, contamination 0.02, trained on **63,567 flows of CTU-Normal captures dated 2017-04-18…30** (scripted HTTPS browsing of Alexa top-1000 sites; 12–17% of flows carry a parsed TLS handshake). Test, later in time: benign = CTU-Normal 2017-05-01 and 05-02 (23,378 flows); positives = five botnet captures (101,976 flows: CTU-13 s1 and s2, rbot, fast-flux, botnet2.infected.1). Scores are the raw isolation-forest scores (the 0-100 score saturates). `CTU-Malware-Capture-Botnet-100/…win5.pcap` was **excluded**: Spectra's reader and Zeek both report it ends inside a record. Positives are **pcap-level**: every flow of a botnet capture counts as malicious, so botnet captures that contain benign background understate recall.

| Measure | Value | 95% CI (1000 bootstrap, seed 1337) |
|---|---|---|
| Benign flag rate at the default threshold | 4.2% | [3.9%, 4.4%] |
| Botnet flow flag rate at the default threshold | 2.9% | [2.8%, 3.0%] |
| ROC-AUC, pooled | 0.746 | [0.742, 0.750] |
| PR-AUC, pooled (**81% of test flows are positive**, so this is inflated; do not compare across datasets) | 0.897 | n/a |
| Recall at benign FPR 1% / 0.1% | 0.1% / 0.0% | n/a |
| Null control: benign vs benign halves, ROC-AUC | 0.494 | [0.487, 0.502] |
| TLS-handshake flows only (316 botnet vs 5,819 benign flows), ROC-AUC | 0.855 | [0.837, 0.873] |

Per botnet capture ROC-AUC vs the benign test: s1 0.635, s2 0.826, rbot 0.767, fast-flux 0.744, botnet2 0.742. **Reading:** the detector ranks botnet flows above benign ones only modestly, and at any operating point an operator would use (≤1% false flags) it detects essentially none of them. The default threshold flags *fewer* botnet flows (2.9%) than benign ones (4.2%). The botnet captures are 2011/2015 plaintext-heavy host traces (0–12% TLS), while the benign side is lab HTTPS; AUC here partly measures "unlike CTU-Normal HTTPS", so even the modest 0.75 is not evidence of malice detection.

**Baselines on the same pcaps** (`ctu-baselines.json`; Suricata 7.0.8 with ET Open fetched 2026-11-07, 69,342 rules / 53,373 enabled; Zeek 7.0.5 stock scripts, no packages). A flow counts as alerted if its 4-tuple appears in a Suricata alert.

| | Benign test flows alerted | Botnet flows alerted |
|---|---|---|
| Suricata + ET Open, **all alerts** | 1.3% [1.15%, 1.47%] (263 of 20,204) | 3.3% [3.16%, 3.40%] (2,945 of 89,872) |
| Suricata + ET Open, **ET rules only** (no `SURICATA …` engine/decoder events, no `ET INFO`) | 0.10% [0.06%, 0.15%] (20) | 0.17% [0.14%, 0.20%] (152) |
| Stock Zeek notices | 0 | 0 |

The "all alerts" row includes Suricata engine events (for example "invalid checksum", a capture artefact) and informational rules, which say nothing about threats; the "ET rules only" row is the fair signature-IDS reference. **Suricata detects essentially none of these botnet flows** (0.17%), and stock Zeek is not an IDS (zero notices is expected, not a tuned-Zeek result). The Zeek JA3 reference was not run as written (installing the third-party Zeek JA3 package was blocked); the fingerprint-list reference was measured with Spectra's own JA3 instead, see §13.

**Supervised upper bound** (RandomForest on the same 39 features, trained **with** labels on the benign train slice vs the other four botnet captures, tested on the held-out one): ROC-AUC 0.91 (s1), 0.94 (s2), 0.97 (rbot), 0.98 (fast-flux), 0.93 (botnet2); recall at 1% FPR 0.58 / 0.68 / 0.81 / 0.79 / 0.07. Because positives are pcap-level and the environments differ, this number mostly shows how separable the capture environments are; it is an upper bound on the headroom of these features, not a competitor.

**Not done here:** cross-dataset (train CTU-Normal / test HIKARI and the reverse), the 9C/9D/9H ablations, the 9B evasion run on real data, performance replay (`bench_perf`, needs `CAP_NET_RAW`/sudo from the human), and the labelled-real-benign baseline from the owner's own network.

## 11. Real captures with per-flow labels: HIKARI-2021/2022 (attacks inside TLS)

**Run.** `backend/scripts/bench_hikari.py` (raw: `docs/evidence/2026-11-07/bench/hikari-bench.json`). Labels come from the dataset's `ALLFLOWMETER_HIKARI2021.csv` and `ALLFLOWMETER_HIKARI2022.csv` (SHA-256 in the JSON), joined to Spectra's flows **by the 4-tuple only** (the CSVs carry no timestamps); 23,856 tuples with conflicting labels were dropped and unlabelled flows excluded. Detector trained on the **benign + background flows of the 2021-04-11/12 captures only** (32,929 flows) and tested on later captures: 2021-04-17 (benign/background only), 2022-04-10 (HTTPS brute force + XMRig miner) and 2022-04-11 (XML brute force + miner): 75,044 benign/background and 10,664 attack flows (2,048 Bruteforce, 3,641 Bruteforce-XML, 4,975 XMRig crypto-miner).

| Measure (Spectra, unsupervised) | Value |
|---|---|
| Benign flag rate at the default threshold (0.140) | 1.9% [1.8%, 2.0%] |
| Attack flag rate at the default threshold | 0.4% [0.3%, 0.5%] |
| ROC-AUC, all attacks | 0.617 [0.609, 0.625] |
| PR-AUC, all attacks (prevalence 12.4%) | 0.334 [0.327, 0.342] |
| Recall at benign FPR 1% / 0.1% | 0.2% / 0.0% |

Per category (ROC-AUC vs all benign): Bruteforce 0.963, Bruteforce-XML 0.966, **XMRig miner 0.219 (scores *lower* than benign)**. For both brute-force categories ~100% of attack flows score above the benign 90th percentile, but only 0.0–0.05% exceed the 99th percentile or the default threshold. **Reading:** the brute-force flows are a distinct, consistent cluster that the model ranks high, yet well inside the benign tail, so the shipped contamination-based threshold (and a 1% FPR budget) misses them; a 10% false-flag budget would catch them, which is not an acceptable operating point. The miner flows look *more* ordinary than the benign mix and are not detected at all. In this lab the attacks are few, regular and synthetic; this is not a general encrypted-traffic claim.

**Baselines on the same 85,708 labelled test flows.** Suricata + ET Open, **ET rules only** (no engine events, no `ET INFO`): **0 of 10,664 attack flows alerted (recall 0%)** and 6 benign flows alerted (0.01%). Counting *all* alerts, including engine/decoder events and informational rules, 19.7% of benign flows alerted (14,758) and still 0 attack flows; that figure measures capture artefacts, not detection quality. TLS brute-force and miner traffic carries no ET signature. Supervised RandomForest (trained with labels on only 247 attack flows available in the training captures, all HTTPS brute force): ROC-AUC 0.594, recall at 1% FPR 19.5%, at 0.1% FPR 13.1% — it does not generalise to the other attack types. Against Suricata's 0 detections, Spectra's ranking of brute force (AUC 0.96) is better, but neither is operationally useful at a low-FPR operating point.

**Caveats specific to this run.** Same lab, same servers for train and test (in-distribution for the network); 4-tuple joining can mislabel reused tuples; the 2021 captures contain almost no attack flows, so most evidence comes from two 2022 captures of about 150 s each; the attacks are lab-generated.

## 12. Real captures, Bot day: CSE-CIC-IDS2018 (labels from the published attack schedule)

**Run.** `backend/scripts/bench_cic2018.py` (raw: `docs/evidence/2026-11-07/bench/cic2018-bench.json`; file hashes in `docs/datasets.md` §5c). The per-host captures are cut off mid-record (8 of 24 here), so the script reads the packets before the cut; the product's strict reader would refuse them. Positives: flows of the ten documented Bot-victim hosts (`172.31.69.{6,8,10,12,14,17,23,26,29,30}`) that have the documented C2 address `18.219.211.138` as an endpoint, inside the documented windows (10:11-11:34 and 14:24-15:55 local, ±120 s): **98,700 flows**. Negatives: all flows of the day's non-victim hosts: **30,107 flows**. 57,434 other victim flows and 44,311 C2 flows outside the windows are excluded and not scored. The time-zone offset is not documented, so it was chosen from the data: UTC−4 puts 98,700 of 143,011 C2 flows inside the windows (UTC−5, which I expected, puts 76,030). Training: two benign client hosts of Wednesday 2018-02-14 (an earlier day).

| Measure (Spectra, unsupervised) | Value |
|---|---|
| ROC-AUC (Bot vs benign) | **0.190** [0.186, 0.194] (below 0.5: Bot flows score *lower* than benign) |
| PR-AUC (prevalence 77%, inflated) | 0.653 |
| Recall at benign FPR 1% / 0.1% | 0% / 0% |
| Benign flag rate at the default threshold | 1.15% [1.02%, 1.26%] |
| Bot flag rate at the default threshold | 0.0% (0 of 98,700) |
| Supervised RandomForest (random 50/50 split of the same flows; optimistic by construction) | ROC-AUC 1.0 |
| Suricata + ET Open, all alerts | Bot 0.96% (946), benign 49.5% (14,911) |
| Suricata + ET Open, ET rules only | **Bot 0.0% (0 of 98,700)**, benign 1.56% (471) |

**Reading.** The Ares C2 traffic is invisible to the unsupervised scorer: it scores the Bot flows as *more* ordinary than the benign mix, and flags none. The RandomForest separating them perfectly shows the 39 features do carry the signal; the isolation forest ranks the dense, repetitive beacon flows as typical, because a dense cluster is not isolated. This is the mechanism Spectra's separate beaconing module (9D, flow-start cadence per host pair) is meant to address, and **it has not been measured on this data**. Suricata with ET Open also detects none of it. **Benign half is dominated by capture artefacts for Suricata:** 49.5% of benign flows triggered an alert, almost all "SURICATA … invalid checksum" engine events and `ET INFO RDP` rules (checked in the Suricata output), not threat rules.

**Caveats.** Positives are only the documented C2-address flows; other Bot-related flows are not labelled and not scored. Negatives are all flows of non-victim hosts, assumed benign because the schedule lists no attack on them, which is not an audit of their traffic. Same AWS lab for train and test; one botnet on ten hosts.

## 13. Gate B remainder: cross-dataset, ablations, adversarial run, throughput, fingerprint list

Raw: `docs/evidence/2026-11-07/bench/gateb.json`, `throughput.json`; script `backend/scripts/bench_gateb.py`. To keep the run tractable the score metrics here use at most 20,000 flows per class (fixed-seed subsample) and 300 bootstrap resamples, unlike §10-§12 (full sets, 1000 resamples); the ROC-AUC values are therefore within sampling noise of the earlier ones, not identical.

**Cross-dataset generalisation** (train on the row's benign slice; each cell = benign flag rate at that model's default threshold / ROC-AUC of the target's attacks vs the target's benign flows):

| trained on ↓ / tested on → | CTU | HIKARI | CIC-2018 |
|---|---|---|---|
| CTU-Normal | 4.1% / 0.75 | 1.8% / 0.54 | 4.0% / 0.59 |
| HIKARI | 15.4% / 0.61 | 1.9% / 0.62 | 15.8% / 0.25 |
| CIC-2018 | 2.3% / 0.67 | 0.8% / 0.48 | 1.0% / 0.19 |

This is the README's "baseline matching" warning, measured. Moving a HIKARI-trained model to CTU or CIC-2018 traffic raises benign false flags from about 2% to about 15-16%, roughly eight-fold; CTU-trained and CIC-trained models stay at 1-4% on the other networks but then detect little anywhere (the CTU-trained model flags 16% of HIKARI attack flows but only 0% of CIC-2018 Bot flows). The in-network cells repeat the §10-§12 results (CTU 0.75, HIKARI 0.62, CIC-2018 0.19).

**Ablations** (with / without 1000 synthetic benign flows at train time, as `spectra train --augment 1000`):

| dataset | ROC-AUC | benign flag rate | attack flag rate |
|---|---|---|---|
| CTU | 0.746 → 0.761 | 4.1% → 3.8% | 2.8% → 2.7% |
| HIKARI | 0.617 → 0.616 | 1.9% → 2.0% | 0.4% → 0.4% |
| CIC-2018 | 0.191 → 0.195 | 1.0% → 1.0% | 0.0% → 0.0% |

9C (augmentation) changes nothing measurable on real data (all differences are small compared with the intervals in §10-§12). **9D (beaconing):** per host-pair gap regularity (`modules.corr.graph.cadence_stats`) on the CIC-2018 Bot victims: the ten C2 pairs have median regularity 0.3468 against 0.0 for the other 1572 pairs; ROC-AUC 0.71 [0.56, 0.82] at pair level. That is the one signal in this report that points towards the Bot traffic, but with 10 positive pairs and a lower bound barely above chance it is weak evidence, and it is a cadence statistic, not a detector verdict. **9H (JA4+): not applicable**: JA4 values are not among the model's 39 features (they feed `spectra intel` matching only), so there is no scoring effect to ablate.

**9B adversarial robustness on real flows** (greedy feature-perturbation attack on flows the detector flags, up to 300 sampled): CTU 555 of the sampled positives flagged, evasion rate **100%** (300 of 300), HIKARI 43 flagged, evasion rate **100%**; CIC-2018: nothing flagged, so nothing to evade (the detector already misses every Bot flow). The median relative change needed to evade was tiny (0.0% and 2.5% of the feature vector). This repeats the synthetic result (§5): evasion is easy.

**Fingerprint-list reference ("Zeek + JA3" substitute).** Spectra's own JA3 of every TLS-handshake flow in the CTU, HIKARI and CIC captures against the abuse.ch SSLBL JA3 blacklist (97 entries parsed; fetched 2026-11-07, the first download attempt returned an HTTP 503 page and was redone): **0 matches** among 14,153 flows with a JA3 (of 229,181 flows in the files processed). The list has been frozen since 2021, and most botnet flows here are not TLS, so this reference neither detects nor falsifies anything. It is Spectra's JA3, not Zeek's.

**Offline throughput** (`backend/scripts/bench_throughput.py`; single process, no NIC; Intel i5-12450HX, 12 threads, Python 3.14; each file read twice): parse-only 6,905 and 6,532 packets/s (ctu_normal--2017-05-01_normal.pcap, Monday_2022-04-11_0622_BRUTEFORCE_XML_150s.pcap); parse + features + per-flow scoring 5,605 and 4,381 packets/s (256 and 427 flows/s); peak RSS about 215 MB. "Packets" counts packets assigned to flows. **One core digests roughly 4-7 thousand packets per second from disk; a 50 kpps link would not fit one core.** This is not the live-capture sizing (veth + tcpreplay, drop counters, p99 latency, an ARM box): `backend/scripts/bench_perf.sh` is written for that and **has not been run**; it needs `sudo`, which only the owner can supply.

**Nightly regression job.** `.github/workflows/nightly-bench.yml` + `backend/scripts/bench_nightly.py` + `ci/nightly_thresholds.json`: trains on CTU-Normal-26, tests CTU-Normal-28 vs the CTU-13 s2 botnet capture (SHA-256 pinned, about 290 MB, cached), and fails on moved flow counts or wrong-direction metric changes. Run locally twice (passes), and with a threshold set to 0.99 it fails with exit 1. **It has not run in GitHub Actions yet**; thresholds are generous (another CPU and Python) and should be tightened after a few CI runs. Note what the baseline run shows: trained on a single 2017-04-28 capture the detector flags 64% of the botnet flows (benign 8.5%), against 2.9% when trained on four captures. The result is very sensitive to the training slice.

## 14. Summary of what Phase B shows so far

Three real public datasets were evaluated with a benign-only training slice from an earlier time and the same signature-IDS baseline (Suricata 7.0.8, ET Open, ET rules only): CTU-Normal vs CTU botnet captures (§10), HIKARI-2021/2022 (§11) and CSE-CIC-IDS2018 Bot day (§12). Across them:

* The unsupervised detector behaves correctly on its null control (benign vs benign AUC 0.49) and keeps benign false flags low (1-4% at the default threshold).
* **It detects almost none of the attacks at the default threshold or at a 1% false-flag budget** (CTU 2.9% of botnet flows flagged, recall 0.1% at 1% FPR; HIKARI 0.4%; CIC-2018 Bot 0 of 98,700).
* Ranking differs by attack type: HIKARI brute force ranks well above benign (AUC 0.96), CTU botnets modestly (0.75), the HIKARI miner (0.22) and CIC-2018 Ares C2 beaconing (0.19) rank *below* benign. Dense, regular flows look ordinary to an isolation forest. The beaconing module (9D) that targets exactly this was not measured here.
* Suricata with ET Open (ET rules only) detects essentially nothing either: 0.17% of CTU botnet flows, 0 of 10,664 HIKARI attack flows, 0 of 98,700 CIC-2018 Bot flows. This comparison is weak (rule/era mismatch, lab-generated attacks, stock Zeek only), so it does not show that Spectra is better than a tuned IDS.
* A supervised RandomForest on the same features separates the classes well on in-distribution splits (CIC-2018 1.0, CTU 0.91-0.98), so the features hold signal that the unsupervised scoring does not use. On unseen attack types (HIKARI) it did not generalise.

**Gate B status.** Done: three Tier-1 datasets with a signature-IDS baseline (Suricata, ET rules only) and a supervised upper bound; bootstrap intervals, recall at 1% and 0.1% FPR, PR-AUC; cross-dataset generalisation; ablations (9C measured, 9D measured at pair level, 9H not applicable); the 9B evasion run on real flows; offline throughput; a nightly regression job (written, verified locally, not yet run in CI). **Not done, and why:** live-capture sizing (needs `sudo`; script written, not run); the Zeek + JA3 reference as specified (third-party package install blocked; a Spectra-JA3 substitute was run); the owner's own-network benign capture (human task); an ARM sizing box; Suricata/Zeek *tuned* baselines. Labels are weak in all three datasets (pcap-level, 4-tuple join, schedule windows). **No claim of detection performance on real networks follows from these runs, and the numbers argue against shipping the default threshold as a detector for these attack types.** Gate B as written ("every published number traceable to a JSON file and a hash") holds for the numbers in §10-§13, with the open items above.

## 15. Phase E0: pair-level beaconing sweep (2026-11-08, synthetic positives)

`backend/scripts/bench_beacon_sweep.py` -> `docs/evidence/2026-11-08/bench/beacon-sweep.json` (inputs hashed, commit recorded, 500-sample bootstrap).
Scorers: Spectra's current gap regularity (`1 - cv`), a **RITA-style re-implementation** (skew/MAD of gaps and sizes; *not RITA*, which has not been run), and a gap-histogram mode share.
Positives are **synthetic** beacons (30 flows, 200 per cell, intervals 30 s / 300 s / 1 h, uniform jitter 0-90 %): idealised, so hits are an upper bound, not a measurement of any real C2 framework. Negatives: (a) 177 real benign pairs (>=10 flows) from CTU-Normal 2017-04-28 and 05-01; (b) *hard negatives*, synthetic steady non-beacon services with gamma-renewal gaps (cv 0.5) and the beacon's size spread (0.05) or a wide one (0.5).

| Finding (300 s interval; other intervals alike unless noted) | Evidence |
|---|---|
| Against real benign pairs, gap regularity separates beacons up to ~50 % jitter (recall 1.0 at 0.6 % pair FPR) and **collapses at 75 % (recall 0.09) and 90 % (0.01)** | the cells, `recall_at_fpr_1pct` |
| The ROC-AUC of 0.98 at 90 % jitter against real pairs is misleading: real benign pairs here are bursty (cv > 1), so *any* steady series ranks above them. Against steady non-beacon services with the same gap spread, AUC is **0.77 at 75 % and 0.36 (below chance) at 90 %** | `hard_negatives` |
| Timing alone cannot separate a heavily jittered beacon from a steady service; size consistency can, **if** services vary in size (RITA-style AUC 1.0 vs wide-size services) and **cannot if** they do not (0.29-0.48 vs identical-size services) | `steady_size_cv_*` |
| The gap-mode-share scorer degrades faster than regularity (AUC 0.69 at 50 % jitter) | cells |
| The RITA-style scorer loses accuracy at long intervals (AUC 0.70 at 1 h with >=10 % jitter) because the absolute MAD scale (30 s, 128 B) penalises long gaps; this may be an artefact of this re-implementation | cells, interval 3600 |

**What this means for the engine (docs/35 E2.1):** gap regularity is a useful but narrow signal. Jitter above ~50 % defeats it, and periodic benign services look the same, so a beacon detector needs destination rarity, size and long-session features and allow-lists on top, which is why docs/35 fuses evidence per host. **Limits:** the real benign set has only 177 pairs (confidence intervals at the 1 % operating point are wide, e.g. [0.0, 1.0]); it has no periodic benign services, so false alerts from NTP/telemetry are not measured here; the real C2 pairs of CIC-2018 (pair-level AUC 0.71 earlier) remain the only real positives. Run RITA on Zeek logs of the same data before any statement about RITA.

**E0 reproduction (2026-11-08).** `scripts/spectra_bench.py --prereg ci/prereg/e0.json` re-ran the CTU benchmark, the beacon sweep and the Gate B script on the same hashed inputs (80 min total, manifest at `docs/evidence/2026-11-08/bench-run/manifest.json`, clean tree at def6f5a). Every numeric value in `ctu-bench.json` and `gateb.json` equals the 2026-11-07 evidence files (0 differences over 91 values each); the beacon sweep equals the earlier run cell for cell. Not covered by the runner yet: HIKARI, CIC-2018 and the Suricata/Zeek baselines (they need the external IDS outputs), RITA, the lab corpus.

## 16. Phase E0: leave-attack-family-out, CTU botnet families (2026-11-08)

`backend/scripts/bench_lofo.py` -> `docs/evidence/2026-11-08/bench/lofo.json`. Each botnet family is held out in turn: a RandomForest trains on benign (CTU-Normal train slice) vs the *other* families and is tested on the held-out family vs the later benign slice (<=20,000 flows per class, 300 bootstrap resamples, seed 1337). Families: neris (2 captures), rbot, fast-flux, botnet2. Labels are pcap-level.

| Held-out family | Supervised ROC-AUC | recall @ 1 % FPR [95 % CI] | Without TLS/port features: AUC / recall | Isolation forest: AUC / recall |
|---|---|---|---|---|
| neris | 0.933 | 0.68 [0.67, 0.68] | 0.917 / 0.68 | 0.731 / 0.001 |
| rbot | 0.972 | 0.86 [0.81, 0.87] | 0.968 / 0.81 | 0.766 / 0.000 |
| fast-flux | 0.975 | 0.74 [0.71, 0.77] | 0.972 / 0.73 | 0.743 / 0.031 |
| botnet2 | 0.934 | 0.07 [0.07, 0.08] | 0.926 / 0.07 | 0.741 / 0.001 |

* A supervised model transfers to unseen families here much better than the isolation forest (AUC 0.93-0.98 vs 0.73-0.77; recall at 1 % FPR 0.07-0.86 vs about 0), unlike the HIKARI result in §11 where it did not generalise. High AUC does **not** guarantee usable recall: botnet2 has AUC 0.93 and recall 0.07.
* **Confound not ruled out.** Dropping the TLS, SNI, ALPN, handshake-timing and port features barely changes anything (AUC -0.00 to -0.02), so the separation does not come from those. It may still come from capture environment (2011 captures vs 2017 captures: packet sizes, timing, MTU), which cannot be separated from attack behaviour with this data. Do not read 0.93-0.98 as "detects botnets"; read it as "an upper bound that includes era effects". The unsupervised AUC (0.73-0.77) is subject to the same confound.
* Same-era benign/malicious data (HIKARI, CIC-2018, the lab corpus) is the fix; this section is not evidence for E3.

## 17. Phase E0: real RITA v5.1.2 vs Spectra on the CIC-2018 Bot day (2026-11-08)

`backend/scripts/bench_rita_cic.py` -> `docs/evidence/2026-11-08/bench/rita-cic.json`. Zeek 7.0.5 logs of the ten Bot-victim captures were imported into RITA v5.1.2 (GPL-3.0, run unmodified as an external tool in a container on an internal-only network; threat-intel feeds and update checks off). Pairs are (victim, external IP) as in §13 / stage 9D, restricted to pairs with >= 20 Zeek connections (RITA's own analysed set): **53 pairs, 10 of them to the C2 address 18.219.211.138** (the Ares C2, about one connection every 1.3 s, 15,811 connections in one victim). Spectra's score is the gap regularity of its flows; RITA's is its beacon score (SNI beacons expanded to the IPs behind them).

| Scorer | ROC-AUC [95 % CI] | PR-AUC | recall at 0 false pairs (1 % FPR budget) | C2 pair scores |
|---|---|---|---|---|
| Spectra gap regularity | 0.85 [0.69, 0.98] | 0.55 | **0.0** | 0.34-0.37 for 8 pairs, 0.0 for 2 |
| **RITA beacon score** | **0.99 [0.97, 1.00]** | **0.97** | **0.9** | 0.90-0.95 for 9 pairs, 0.5 for 1 |

* **On the one real C2 family we have, the open-source reference is far better than Spectra's current beacon signal.** This is the direct answer to docs/35's "beat Zeek+RITA" gate: at present we do not, and E2.1 must close this gap before any claim of leadership. RITA wins here because it combines gap scores with data-size, **duration over many hours and a connection-count histogram**, and it aggregates by SNI; Spectra's score is one number, `1 - cv` of start gaps, which a few long idle gaps ruin.
* 3 non-C2 pairs also score above 0.5 in RITA (false alerts), so RITA is not a free win: at a strict budget its recall is 0.9, not 1.0.
* **Limits:** 53 pairs and 10 positives from a single C2 family (Ares), one network, one day, high connection counts (15k per pair; RITA is known to do less well on slow low-count beacons, which this data does not test). The Spectra jitter sweep of §15 and this result are not comparable (synthetic vs real positives). Not shown: RITA on the jitter sweep, which needs synthetic pcaps, i.e. the lab corpus.
* A bug caught while writing this script, kept as a lesson: RITA reports SNI beacons with the destination IP blank (the addresses are in `server_ips`); keyed on the IP column alone, the first version showed RITA at AUC 0.13 ("RITA misses the C2"). That was wrong; the numbers above come from the corrected join.

## 18. Beacon scorer v2: preregistered gate, held-out set A (2026-11-12): NOT MET

Protocol and amendments: `ci/prereg/e21.json`, `docs/plan-beaconing-detector.md` (v2). Scorer: per internal->external pair (keyed by SNI when present), equal-weight mean of gap regularity on unique seconds (G), forward-size regularity (S), hourly persistence (D) and hourly flatness (H); a verdict needs G and D, i.e. >= 12 distinct seconds and a 3 h span. Weights and the 0.8 threshold were fixed before any run and never changed.

**Dev history on seen data (CIC-2018 Bot day, not evidence).** First smoke (`docs/evidence/2026-11-11/bench/beacon-v2-cic.json`): 51 of 172 non-C2 pairs scored >= 0.8 (50 of them inbound, external source) and the C2 pairs had no timing score because of a "median gap >= 1 s" rule. Amendment 1 (unique-second gaps as in RITA's public method, internal->external only, G required) was the single correction round on this data. Rerun (`2026-11-12/bench/beacon-v2a1-cic.json`): the 10 C2 pairs score 0.59-0.78, the 13 other outbound pairs at most 0.39; nothing reaches 0.8. The threshold was deliberately not moved.

**Held-out set A** (`backend/scripts/bench_beacon_v2_ctu.py` -> `docs/evidence/2026-11-12/bench/beacon-v2a1-ctu.json`). Positives: the 8 pairs (>= 20 flows) that the CTU-13 label files mark as command-and-control, all from one infected host (neris, two captures); rbot and fast-flux yielded no scorable C2 pair. Negatives: 149 pairs from the CTU-Normal captures. A pair without a verdict counts as score 0.

| | Spectra v2a1 | RITA v5.1.2 |
|---|---|---|
| ROC-AUC [95 % CI] | 0.985 [0.962, 1.0] | 0.916 [0.750, 1.0] |
| Recall at zero false pairs (gate) [95 % CI] | **0.375 [0.125, 1.0]** | 0.5 [0.25, 1.0] |
| Recall at <= 1 % false pairs | 0.75 | 0.875 |
| At the tool's alert level | 0.8: recall 0.125, 0 false pairs | 0.5: recall 0.875, 10 false pairs |
| Botnet host's non-C2 pairs alerting (outside the gate) | 31 of 165 | 26 of 165 |

**Gate: FAIL on all three checks** (recall 0.375 < 0.8; lower bound 0.125 < 0.6; 0.125 below RITA, allowed 0.05). Per the preregistration the beacon scorer is **a ranking aid, not a detector**; `beaconing_enabled` stays off by default; no retuning was done after this run.

What the run does and does not show:
* Spectra ranks C2 pairs above benign pairs slightly better than RITA here (AUC 0.985 vs 0.916, intervals overlap), but its scores bunch at 0.73-0.82, so one benign pair at 0.784 (10.0.2.15 -> 208.91.112.53, 9,049 flows) costs five of eight positives at the zero-false-pair point. The fixed 0.8 threshold catches one C2 pair. The same pattern appeared on CIC-2018: the scale is compressed just under the threshold by H and D.
* **The set is too weak to pass or to conclude much from**: 8 positives from one host, wide intervals; 131 of 149 negatives got no Spectra verdict because five of six benign captures are shorter than 3 h, so "0 false pairs at 0.8" is mostly absence of evidence; RITA produced no scores at all for the five benign captures with 1970-based timestamps (cause not investigated), so its false pairs come from one capture; 2011 botnets against 2017 benign traffic.
* 31 non-C2 pairs of the infected host score >= 0.8 (e.g. to Google and Yahoo addresses). They are not labelled C2 (spam and click-fraud traffic of the bot), so they are neither hits nor false alarms under this protocol; on a clean host such periodic pairs would be false alarms. Periodic benign traffic remains the unmeasured risk.

Consequences: the 3 h / 12-second evidence rules make short captures nearly unusable as benchmarks; a credible verdict needs long captures with known beacons and real benign periodic services, i.e. set B (lab corpus) and the owner's own-network capture. Any redesign (for example how H and D enter the score) requires a new preregistration and must be judged on data not used here; CIC-2018 and set A are both spent for that purpose.

## 19. Beacon scorer v2: held-out set B, harmless simulator (2026-11-13): NOT MET

Data: `setb-20261112T1217Z`, 10 h of real TLS 1.3 traffic from 12 simulated client hosts to our own servers on an internal-only Docker network (`backend/scripts/lab/beacon_sim/`, design fixed in `ci/prereg/e21.json` amendment 3 before any traffic; capture hashes in amendment 5). Simulated: idealised beacons on a real network stack; says nothing about any real C2 framework. An earlier run was voided after the host shut down 2 h into it and was never scored. Completeness checks all passed (full 10 h, no suspend, 0 client errors). Scored with the frozen scorer and real RITA v5.1.2 (`backend/scripts/bench_beacon_v2_setb.py` -> `docs/evidence/2026-11-13/bench/beacon-v2a1-setb.json`). 36 gated beacons (jitter <= 50 %), 12 at 75 % (curve only), 96 gate-negative pairs (B1 browsing 72, B2 chat long-poll 12, B3 app polling 12).

| | Spectra v2a1 | RITA v5.1.2 |
|---|---|---|
| ROC-AUC [95 % CI] | 0.858 [0.762, 0.927] | 0.897 [0.807, 0.964] |
| Recall at zero false pairs (gate) | **0.028** | 0.194 |
| At 0.8: recall / false pairs (of 96) | 0.92 / 15 | 0.92 / 15 |
| Recall at 0.8 by jitter 0 / 25 / 50 / 75 % | 1.00 / 0.92 / 0.83 / 0.83 | 1.00 / 0.92 / 0.83 / 0.92 |
| Recall at 0.8 by interval 10 s / 60 s / 300 s / 1800 s | 1.0 / 1.0 / 1.0 / 0.67 | 1.0 / 1.0 / 1.0 / 0.67 |
| Periodic benign scoring >= 0.8 (outside the gate) | telemetry 12/12, time-sync 12/12 | 12/12, 12/12 |

**Gate: FAIL** on all three checks; the default-on condition fails too (15 false pairs at 0.8). Together with set A (§18) the E21 beacon gate is not met; `beaconing_enabled` stays off and the scorer is a ranking aid.

What it shows:
* At its fixed threshold Spectra now catches the beacons it can see: 33 of 36 at 0.8, the same as RITA. The three misses are 30-minute beacons, two of which never reached 20 check-ins in 10 h (counted as misses by amendment 4). Jitter up to 75 % costs little at 0.8 in this idealised setting.
* **The false alarms are periodic services, and my preregistered class design is part of the cause.** All 15 false pairs at 0.8 are B3 app polling (12 of 12) and B2 chat long-poll (3). B3 was defined as "a request every 15 s +-10 % during two 2 h windows" and listed as a gate negative, yet it is periodic by construction, so no timing-based scorer can separate it; RITA flags 10 of 12 too. This flaw is mine and is recorded in amendment 5; the class was not moved after the fact.
* Post hoc, NOT gate evidence: without B3, the zero-false-pair recall is 0.89 for Spectra and 0.86 for RITA, and at 0.8 Spectra has 3 false pairs (B2) against RITA's 5. This only says that the remaining gap is periodic benign traffic.
* Periodic benign services (telemetry, time sync) alert in both tools as predicted: 24 alerting pairs here, i.e. a site would need allow-list entries for each such service. B6 (hourly update check) never reached 20 flows.
* A counting bug was found and fixed after the first scoring pass (one stray IP-keyed connection counted as a 37th beacon); both outputs are kept and the verdict is unchanged.

Consequences: timing, size, persistence and flatness cannot separate a beacon from a periodic service on their own; on these data both Spectra and RITA reach the same ceiling. Beyond that ceiling the evidence has to come from elsewhere: destination rarity across hosts, first-seen destinations, and per-site learning of known periodic services (docs/35 E2.2 and E6). That is the next design step, and it needs a new preregistration and data not used here. The owner's own-network capture is the precision measurement nothing in this section replaces.

## 20. Owner's own network, 72 hours (2026-11-18): false-alarm rates on known-benign traffic

Capture: one Linux laptop's own traffic on its Wi-Fi interface (a client, not a gateway), 72 hourly files from 2026-11-14 11:50 IST, `tcpdump -s 1600`, no suspend or reboot in the system log, no missing hours (`docs/human-benchmark-tasks.md` task 12). All traffic is assumed benign. Only counts are published: the captures and the per-destination detail stay on the owner's machine. It is one host, so nothing here measures destination rarity across hosts.

**Isolation forest** (`scripts/bench_own_network.py` -> `docs/evidence/2026-11-18/own-network/own-network-72h.json`): 39,301 flows; trained on the first 24 h (13,714 flows), tested on the next 48 h (25,587). Flag rate on the test part **1.09 %** against the ~2 % expected if the baseline matched; drift stable (PSI 0.04 on day 2, 0.08 on day 3). The baseline covers this laptop's behaviour, but 1.09 % is still about **140 flagged flows per day on one benign host**, so a flagged flow alone cannot be an alert a person reads.

**Beacon scorer v2a1, frozen** (`scripts/bench_beacon_v2_own.py` -> `docs/evidence/2026-11-18/own-network/beacon-v2a1-own-72h.json`): pairs with >= 20 flows per day 49 / 45 / 39, of which **16 / 13 / 14 score >= 0.8**, i.e. about a third of the eligible pairs are false alerts every day, and **8 destinations alert on all three days**. By the private detail, about 30 of the 43 alerting pair-days are destinations without a server name (keyed by IP), the rest are periodic application services such as weather widgets, update checks and assistant/IDE back ends.

What it shows: the same ceiling as set B (§19), now on real traffic. Periodic benign services fire the timing scorer daily, and they are stable from day to day (8 of them every day). That stability is the opening for the next step: learning per site which destinations are periodic and expected (docs/35 E6), and corroborating timing with other evidence before alerting (E2.2, E4). Any such design is to be preregistered and judged on data not used here; this capture is spent for tuning that step and stays a measurement.

## 21. E22 rare destination: held-out set A, CIC-2018 infiltration days (2026-11-27): ANECDOTAL, cannot pass

Protocol: `ci/prereg/e22.json`, frozen 2026-11-20 before any rarity score existed. Amendments, all committed before any held-out scoring:
- **A1:** the labels and a seeded sample of 40 clean hosts per day.
- **A2:** the RITA mapping, which uses RITA's own `final_score`.
- **A3:** the Suricata mapping, which counts distinct ET-rule signatures per source host.

Scorer `backend/spectra/modules/corr/rarity.py`; per host it takes the maximum over destinations of (1 / number of internal hosts that used the destination) × min(1, distinct hours / 3). Bench `backend/scripts/bench_rarity_e22.py`; evidence `docs/evidence/2026-11-27/e22/`. One positive per day, so by the prereg's own rule this set is **ANECDOTAL** and cannot count toward the gate. The confidence intervals below rest on a single positive and say little. The owner decided on 2026-11-26 that E22 stays off and feeds E4 fusion (docs/35).

Hosts are ranked out of 41 per day (40 sampled plus the victim). A rank written as a range means a tie: the victim could sit anywhere in it.

| Day (victim) | E22 rarity | B1 unique-destination count | B2 RITA v5.1.2 | B3 Suricata ET rules |
|---|---|---|---|---|
| Wed 28-02 (172.31.69.24): rank | 1-6 (tied with 5 clean hosts at 1.0) | 7 | 13 | 2 |
| Wed: ROC-AUC [95 % CI] | 0.938 [0.89, 0.99] | 0.850 | 0.700 | **0.975** |
| Thu 01-03 (172.31.69.13): rank | 1-6 (tied with 5 clean hosts at 1.0) | **1** | 4 | **1** |
| Thu: ROC-AUC | 0.938 [0.89, 0.99] | **1.000** | 0.925 | **1.000** |
| Recall at zero false hosts, Wed / Thu | 0 / 0 | 0 / 1 | 0 / 0 | 0 / 1 |
| E22 alerts at the fixed 0.5 threshold, Wed / Thu | victim + 17 clean / victim + 24 clean | | | |

**What it shows:**
- **Victim evidence:** on both days the victim's top destinations included the attacker address 13.58.225.34 as a destination no other host used, contacted in 4-5 distinct hours.
- **Ties:** E22 gives the same top score (1.0) to 5 of the 40 clean hosts on each day.
- **False alerts at 0.5:** the fixed threshold flags 17-24 of 40 clean hosts, which is far too many for a stand-alone alert.
- **Comparison:** E22 never beats the best baseline. On Thursday the trivial B1 rule and Suricata both put the victim alone at rank 1, and on Wednesday Suricata ranks it 2nd.
- **Host 172.31.69.13 on Wednesday,** the day before its documented infection (a clean host that day): E22 0.33, rank 19-40.

**Dev day (CIC-2018 Bot, seen data, not evidence):** 10 bots all used the same command server, so that destination is not rare.
- E22 ROC-AUC 0.575.
- B1 0.81.
- RITA 0.94, with recall 0.9 at zero false hosts.
- Suricata 0.945.

**Data notes:**
- **Damaged captures:** Zeek stopped at damaged packets in three Wednesday captures (172.31.67.82 with an invalid packet length; 172.31.69.15 and 172.31.69.21 with cut-off tails). Everything before the damage is kept by every tool.
- **RITA first-seen:** each day is imported into RITA on its own, so RITA's first-seen score is 0 by construction.
- **Runner bugs:** the Zeek/Suricata runner had two bugs, both fixed before any scoring. File names with spaces (the victims' captures) were skipped, and Suricata outputs of 8 hosts sampled on both days collided in one folder.

**Verdict:** a weak ranking signal, not a detector. It is kept as fusion evidence; the flag stays off. Set B (CIC-IDS2017) has not been run; the owner must register to download it.

## 22. E4.0 fusion (beacon x rarity): held-out set C, harmless simulator (2026-12-11): NOT MET

Data: `setc-20261211T0625Z`, 10 h of TLS 1.3 traffic from 24 simulated client hosts to our own servers on an internal-only Docker network (`backend/scripts/lab/beacon_sim/setc.py`). The design was fixed in `ci/prereg/e4.json` amendment C1 before any traffic existed, and the capture hashes were recorded in amendment C3 before any detector read the data. Simulated: idealised beacons on a real network stack; this says nothing about any real C2 framework. Completeness checks all passed (24/24 captures, full 10 h, worst heartbeat skew 0.09 s, 78,860 requests and 0 client errors). Scored once with `backend/scripts/bench_fusion_e4.py` at commit c20b269, with Zeek 7.0.5 and real RITA v5.1.2 -> `docs/evidence/2026-12-11/bench/fusion-e4-setc.json`. Unit = host: 10 positives (each beaconing to its own server), 14 negatives, including 2 with a personal periodic service that the design expected fusion to flag.

| Host score | ROC-AUC [95 % CI] | Recall at <= 1 false host (gate metric) |
|---|---|---|
| **Fused f = sqrt(b r)** | 0.929 [0.786, 1.000] | **0.5** |
| E21 beacon alone | 0.600 [0.350, 0.814] | 0.2 |
| E22 rarity alone | 0.821 [0.679, 0.929] | 0.0 |
| B1 trivial count (destinations no other host uses) | 0.914 [0.771, 1.000] | 0.4 |
| B2 RITA v5.1.2 | 0.600 [0.500, 0.750] | 0.2 |

**Gate: FAIL.** The gate needs fused recall >= 0.8 and strictly above E21, E22 and RITA. The second part holds (0.5 against 0.2, 0.0 and 0.2); the first does not.

What it shows:
* **Fusion does what it was designed to do against shared periodic services.** On their own, E21 ranks negatives as high as beacons (its four highest negatives, 0.975 to 0.983, score that on the shared B3 app-polling service) and E22 ties every host that visits a rare site at 1.0. Requiring both on the same destination pushes these down: the fused ROC-AUC is 0.929 against 0.60 and 0.82, and every positive's top destination is its own C2 server.
* **The failure is the preregistered known failure.** The frozen alert rule (b >= 0.8 and r >= 0.5 on one destination) flags all 10 positives and 2 negatives. The two false hosts are exactly the hosts with a personal periodic service (C1 `personal_periodic_negatives`), which are rare and periodic and therefore indistinguishable from a private C2 channel by these two signals. In the ranking they sit at places 6 and 7, between five positives above and five below, so the gate metric (at most one false host) stops at recall 0.5.
* Post hoc, NOT gate evidence: without those two hosts the fused ranking separates all positives from all negatives. This only says that the remaining gap is the rare-and-periodic benign case, which the design predicted.
* The trivial baseline B1 reaches 0.4, close to fusion, because in this lab every C2 server is used by exactly one host. That is a property of the simulator, and it limits what set C can show.

Consequences: on simulated traffic, beacon x rarity fusion removes the shared periodic services that defeated E21 and RITA in §19, but a host-private periodic service looks exactly like a private C2 channel to timing and rarity. Separating them needs evidence neither signal carries (for example per-site learning of known services, or payload-free content features). The E4.0 step gate is not met, the fusion scorer stays unwired, and this cannot satisfy the docs/35 E4 engine gate in any case (no real C2 frameworks, no held-out public data).

## 23. E3 supervised flow model: held-out Stratosphere malware families (2026-12-12): PASS (2 of 5 families), with strong caveats

Design frozen in `ci/prereg/e3.json` (owner approved 2026-12-12) before any held-out file was read: a HistGradientBoosting classifier (HGB) on the 39 metadata features, trained on CTU-13/CTU-Normal, HIKARI-2021 and CIC-2018 Bot-day, isotonic-calibrated on the time-later 20 % of the training captures, operating threshold fixed at 1 % benign FPR on that slice (0.2698; 0.45 % reached). Held out: 9 Stratosphere MCFP captures of 5 families never seen in training (TrickBot 261-1, 327-1; Dridex 218-1, 322-1, 326-1, 346-1; Emotet 264-1; Cobalt 345-1; HTBot 348-1) and 6 CTU-Normal captures of the same era (22, 25, 29-32). File hashes were committed in amendment E3-A2 before scoring. Labels are capture-level: every flow of the named infected host counts as malicious, so recall is a lower bound. Scored with `backend/scripts/bench_e3.py` at commit 5c41a07 via `docs/evidence/2026-12-12/bench/run_e3.sh` -> `docs/evidence/2026-12-12/bench/e3.json` and `e3.stdout.txt`.

**Deviation (E3-A3, owner approved).** The first run stopped on 346-1 because 345-1, 346-1 and 348-1 each end with a partial final record header (2, 14 and 14 bytes, as published). By then it had printed one result (TrickBot, below). The scoring script now reads such files to their last complete record, as Suricata does; nothing else changed. The rerun reproduced the TrickBot numbers exactly. The crashed run's output is kept as `e3.run1-crash.stdout.txt`.

Per family, each against all 108,037 capped held-out benign flows. Gate metric: recall at 1 % FPR (ties never split), 95 % CI from 1000 bootstrap resamples, seed 1337.

| Family (positive flows) | HGB recall@1%FPR [CI] | HGB ROC-AUC | RF recall / AUC | Isolation forest recall / AUC | Gate |
|---|---|---|---|---|---|
| TrickBot (40,000) | 0.072 [0.070, 0.082] | 0.931 | 0.548 / 0.850 | 0.000 / 0.805 | fail |
| Dridex (40,476) | 0.464 [0.459, 0.520] | 0.945 | 0.748 / 0.942 | 0.000 / 0.805 | fail |
| **Emotet** (20,000) | **0.894** [0.890, 0.898] | 0.990 | 0.508 / 0.978 | 0.000 / 0.712 | **pass** |
| Cobalt (485) | 0.023 [0.010, 0.037] | 0.770 | 0.476 / 0.978 | 0.000 / 0.693 | fail |
| **HTBot** (20,000) | **0.588** [0.582, 0.602] | 0.859 | 0.640 / 0.928 | 0.008 / 0.705 | **pass** |

**Gate: PASS.** The gate needs at least 2 families where HGB beats the isolation forest (paired-bootstrap CI of the difference above 0) and HGB recall at 1 % FPR is at least 0.5. Emotet and HTBot meet both; the other three meet only the first.

Secondary numbers (reported, not gated):
* At the fixed operating threshold the held-out benign FPR is 0.24 % (below the 1 % target), with recall 0.015 / 0.158 / 0.563 / 0.014 / 0.519 for TrickBot / Dridex / Emotet / Cobalt / HTBot.
* Ablation without the TLS, SNI, ALPN, handshake-timing and port features: recall 0.270 / 0.341 / 0.642 / 0.247 / 0.471. The two passing families lose a lot of recall but keep some.
* Suricata 7.0.8 + ET Open, share of flows alerted: malware 0.3 % / 0.0 % / 15.9 % / 0.0 % / 6.3 %, benign 0.07 %.
* Host score (max calibrated probability per host): every held-out benign host scores 0.71 or more, and 4 of 6 score 0.999 or 1.0. A host-level alert on the max flow score would flag every benign host, so this model is not usable as a host alert in this form.

What it means, and what it does not:
* **Condition (a) is weak.** The deployed isolation forest has recall 0.000 to 0.008 at 1 % FPR on every family, so "beats the isolation forest" is almost automatic. The usefulness floor (b) did the real work.
* **Each pass rests on one capture and one host.** Emotet is 264-1 alone and HTBot is 348-1 alone. Two infected Windows hosts are thin evidence for a family-level claim.
* **The environment confound is large.** The era probe (2017 CTU benign vs 2018 CIC benign) gives ROC-AUC 0.9965, so capture conditions alone are almost perfectly learnable from these features. The held-out malware ran on the CTU lab network (192.168.1.x), and most held-out benign ran on a VM (10.0.2.15). Some or all of the pass may come from telling these setups apart, not from recognising malware. The ablation drop and the benign host scores near 1.0 are consistent with this, but do not prove it.
* **HGB loses to the random forest at 1 % FPR on 4 of 5 families**, even where its ROC-AUC is higher (TrickBot 0.931 vs 0.850). A likely cause, not tested: isotonic calibration maps many flows to the same value, and the metric never splits ties, so a tied block holding more than 1 % benign gives no recall. The prereg gates on the calibrated HGB, so the RF numbers are a comparison, not a result, and any change to the scored model needs a new preregistration.
* **Cobalt labels could not be checked.** The published `2018-04-03_win11-copy.binetflow.labeled` labels all 60,493 flows "Background" (timestamps in 1970), including the 376 from 192.168.1.121. The script's built-in check reported 0 rows because it parsed the file as comma-separated while the file is tab-separated. That check is reported only, and the count above is a manual recount. Cobalt also has only 485 positive flows.

Consequences: the preregistered E3 gate is met, so supervised flow scoring is worth keeping as an evidence signal. It is not evidence that Spectra detects these families in a real network: two single-host passes, an environment confound measured at AUC 0.9965, and benign hosts scoring near 1.0 all stand against that reading. Nothing is wired into alerting. The next step that would make this convincing is a held-out test where malware and benign traffic share one network (network-matched benign), preregistered before it is read.

## 24. E3.1 learner choice and same-host infection test, Stratosphere mixed captures (2026-12-12): NOT MET

Design frozen in `ci/prereg/e31.json` (owner approved 2026-12-12) after §23, as a new experiment: E3 is not re-scored. It has two stages.

**Stage 1, learner choice on training data only** (`backend/scripts/bench_e31_select.py`, amendment E31-S1, evidence `docs/evidence/2026-12-12/bench/e31-stage1.json`). GroupKFold(5) by source capture over the E3 training set, pooled out-of-fold recall at 1 % FPR: random forest 0.776 (ROC-AUC 0.970), gradient boosting raw 0.763 (0.971), gradient boosting with isotonic calibration 0.759 (0.972). The random forest was selected by the frozen rule, with operating threshold 0.3094 (0.58 % benign FPR on the calibration slice). The three are within 0.017, so this is not evidence that one learner is generally better. Calibration cost gradient boosting little on training data, which weakens the tie explanation suggested in §23.

**Stage 2, same host before and after infection.** Six Stratosphere CTU-Mixed captures: one real Windows user per capture, recorded for 35 minutes to 3 days, infected part-way through, on the same host and network throughout. Families: Bubble Dock adware (Mixed-1, also cleaned and used again), probably Cryptowall (2), adware (3), Locky (4), Vawtrak (5), Simda (7). None is in the training data or in E3. Hashes, infected hosts and infection instants were committed in amendment E31-D1 before any feature was extracted. The instants come from Stratosphere's before/after-infection flow files and agree with the README timelines to within about 15 s. Negatives are the host's flows that end before the infection, positives the flows that start after it. Positives are a mixture: the user keeps working, so many positive flows are normal traffic. Scored once with `backend/scripts/bench_e31.py` at commit 7923cd2 via `docs/evidence/2026-12-12/bench/run_e31.sh` -> `e31.json`, `e31.stdout.txt`. A first attempt refused to start (exit 3) before reading any held-out capture, because the threshold check compared full precision against the 6-decimal value in E31-S1. That was fixed in amendment E31-A2; its output is kept as `e31.run1-refused.stdout.txt`.

| Capture (family) | Flows before / after | RF ROC-AUC [95 % CI] | RF alerts per hour before -> after | RF share of flows alerted before / after | Gate |
|---|---|---|---|---|---|
| Mixed-1 (Bubble Dock) | 17,396 / 34,255 | 0.497 [0.492, 0.502] | 254 -> 370 | 0.30 / 0.27 | fail |
| Mixed-2 (Cryptowall?) | 27,040 / 5,560 | 0.555 [0.547, 0.564] | 170 -> 73 | 0.30 / 0.40 | fail |
| Mixed-3 (adware) | 3,316 / 1,324 | 0.501 [0.482, 0.518] | 1,737 -> 1,821 | 0.45 / 0.47 | fail |
| Mixed-4 (Locky) | 1,032 / 1,305 | 0.546 [0.524, 0.568] | 1,058 -> 2,325 | 0.34 / 0.48 | pass |
| Mixed-5 (Vawtrak) | 1,876 / 1,685 | 0.529 [0.508, 0.547] | 2,976 -> 445 | 0.45 / 0.46 | fail |
| Mixed-7 (Simda) | 2,011 / 253,213 | 0.475 [0.467, 0.483] | 62 -> 12,644 | 0.04 / 0.28 | fail |

**Gate: FAIL.** The gate needs, on at least 4 of the 6 captures, an RF ROC-AUC CI above 0.5 and at least twice the alerts per hour after infection. Only Mixed-4 meets both, and only just.

Other scorers, same captures (ROC-AUC, reported, not gated): gradient boosting raw 0.514 / 0.442 / 0.448 / 0.410 / 0.515 / 0.745; gradient boosting calibrated 0.509 / 0.440 / 0.444 / 0.417 / 0.510 / 0.689; deployed isolation forest 0.496 / 0.507 / 0.507 / 0.488 / 0.521 / 0.170. Pooled over all six captures, recall at 1 % FPR is 0.035 for the RF, 0.134 for both gradient-boosting variants and 0.003 for the isolation forest. Mixed-1 after disinfection (12,437 flows): RF alert share 0.28, the same as before infection (0.30) and during it (0.27). Suricata + ET Open alerted on 0.5 % / 15.1 % / 0.03 % / 16.9 % / 10.7 % / 1.6 % of the before-infection flows and 0.5 % / 2.0 % / 0.0 % / 7.2 % / 15.8 % / 20.5 % of the after-infection flows.

What it shows:
* **On a new network the supervised models do not detect these infections.** On 5 of 6 captures no scorer separates after-infection traffic from the same user's earlier traffic. The ROC-AUCs sit between 0.41 and 0.56, and several are below 0.5. The mixture of malware and normal flows lowers any AUC, but a model that recognised the malware flows would still lift it clearly above 0.5, as gradient boosting does on Simda.
* **The false-alarm rate does not transfer.** The RF was set to 0.58 % benign false positives on training-network data. On these users' clean traffic it flags 4 % to 45 % of flows (hundreds to about 3,000 alerts per hour). Gradient boosting flags 5 % to 11 %. That is the environment effect measured by the §23 era probe, now on real benign traffic.
* **Simda is the exception, and the signal there is volume.** After infection the host made 253,213 flows in 5.6 hours, against 2,011 in the 1.35 hours before. Alerts per hour rose 200-fold, and Suricata also fires on 20 % of those flows, but the RF ranks the infected flows slightly below the clean ones (AUC 0.475), so it fails the gate there. Gradient boosting (raw, 0.745) and Suricata see the change; the selected RF does not.
* **Learner choice made no practical difference.** The stage 1 winner was the worst of the three supervised scorers here on pooled recall. Selection by training-network cross-validation did not predict behaviour on a new network.
* **This also changes how §23 should be read.** The E3 pass came from malware and benign captured on different networks. Here, with network and host held fixed, the same features and learners find almost nothing. That is consistent with the §23 caveat that much of the E3 pass reflects capture conditions, though it does not prove it.

Consequences: the E3.1 gate is not met. No supervised scorer is wired into alerting, and none should be on this evidence. Supervised flow scoring on these 39 features, trained on public lab data, does not carry over to a new user's network. Plausible directions are per-site training (labels or benign baselines from the deployment's own network), host-level volume and novelty signals (the only clear effect here was Simda's traffic volume), and features that describe a host's behaviour over time rather than single flows. Each would need its own preregistration.
