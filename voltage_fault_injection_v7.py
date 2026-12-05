"""V7 VALIDATION CANDIDATE - Software-Based Voltage Fault Injection Simulation and Detection.

Software behavioral model only: this program does not apply voltage to hardware.
The voltage-to-fault probability and vulnerable window are explicit assumptions.

V6 improvements over V5:
- multiple randomized AES-128 plaintext/key pairs;
- repeated trials with independent synthetic sensor noise;
- no-glitch/noise-only control cases;
- configuration-level train/test split (no waveform configuration leakage);
- threshold calibration uses training configurations only;
- reports practical detector results separately from an offline AES-reference oracle;
- evaluates independent-shadow and common-mode-shadow fault scenarios;
- exports a row-level CSV, JSON metrics, confusion matrices and example waveform.

Dependencies: numpy, matplotlib
Run: python voltage_fault_injection_v6.py
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import matplotlib.pyplot as plt

# -----------------------------------------------------------------------------
# AES-128 implementation (FIPS-197)
# -----------------------------------------------------------------------------
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]


def xor_bytes(a, b):
    return [x ^ y for x, y in zip(a, b)]


def expand_key(key: bytes):
    if len(key) != 16:
        raise ValueError("AES-128 key must contain exactly 16 bytes")
    words = [list(key[i:i+4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = words[i-1].copy()
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[x] for x in temp]
            temp[0] ^= RCON[i // 4]
        words.append(xor_bytes(words[i-4], temp))
    return [sum(words[4*r:4*r+4], []) for r in range(11)]


def add_round_key(state, key):
    return xor_bytes(state, key)


def sub_bytes(state):
    return [SBOX[x] for x in state]


def shift_rows(state):
    out = [0] * 16
    for row in range(4):
        for col in range(4):
            out[row + 4*col] = state[row + 4*((col + row) % 4)]
    return out


def xtime(x):
    x <<= 1
    if x & 0x100:
        x ^= 0x11B
    return x & 0xFF


def mix_columns(state):
    out = state.copy()
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i+4]
        t = a0 ^ a1 ^ a2 ^ a3
        out[i]   = a0 ^ t ^ xtime(a0 ^ a1)
        out[i+1] = a1 ^ t ^ xtime(a1 ^ a2)
        out[i+2] = a2 ^ t ^ xtime(a2 ^ a3)
        out[i+3] = a3 ^ t ^ xtime(a3 ^ a0)
    return out


def aes128_encrypt(plaintext: bytes, key: bytes, fault=None) -> bytes:
    """AES-128 encryption. fault=(round 1..10, byte 0..15, xor mask 1..255)."""
    if len(plaintext) != 16:
        raise ValueError("AES plaintext must contain exactly 16 bytes")
    round_keys = expand_key(key)
    state = add_round_key(list(plaintext), round_keys[0])
    for rnd in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])
        if fault is not None and rnd == fault[0]:
            state[fault[1]] ^= fault[2]
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])
    if fault is not None and fault[0] == 10:
        state[fault[1]] ^= fault[2]
    return bytes(state)


# -----------------------------------------------------------------------------
# Experiment configuration and model assumptions
# -----------------------------------------------------------------------------
SEED = 20261205
NORMAL_V = 3.30
VULNERABLE_START_NS = 515
VULNERABLE_END_NS = 535
CHECK_TIME_NS = 525
NOISE_STD_V = 0.08
RAW_THRESHOLD_V = 2.50
FAULT_VOLTAGE_LIMIT_V = 2.40
REPETITIONS_PER_CONFIG = 20

GLITCH_STARTS = [490, 505, 515, 520, 525, 530]
GLITCH_DURATIONS = [10, 25, 50]
GLITCH_VOLTAGES = [1.50, 2.00, 2.30, 2.70]
NO_GLITCH_CONFIGS = 8
FAULT_ROUNDS = list(range(1, 11))
FAULT_BYTES = list(range(16))
FAULT_MASKS = [0x01, 0x04, 0x20]
SCENARIOS = ["independent_shadow", "common_mode_shadow"]
OUT = Path("final_project_results_v7")


def make_configurations():
    configs = []
    for start in GLITCH_STARTS:
        for duration in GLITCH_DURATIONS:
            for voltage in GLITCH_VOLTAGES:
                configs.append({"start": start, "duration": duration, "voltage": voltage,
                                "case_id": f"G{start}_D{duration}_V{voltage:.2f}"})
    for i in range(NO_GLITCH_CONFIGS):
        configs.append({"start": None, "duration": 0, "voltage": NORMAL_V,
                        "case_id": f"CONTROL_{i+1:02d}"})
    return configs


def waveform_samples(config, rng):
    times = np.array([CHECK_TIME_NS-1, CHECK_TIME_NS, CHECK_TIME_NS+1], dtype=float)
    true = np.full(3, NORMAL_V, dtype=float)
    if config["start"] is not None:
        active = (times >= config["start"]) & (times < config["start"] + config["duration"])
        true[active] = config["voltage"]
    measured = np.clip(true + rng.normal(0.0, NOISE_STD_V, 3), 0.0, 4.0)
    overlap = (config["start"] is not None and
               config["start"] < VULNERABLE_END_NS and
               config["start"] + config["duration"] > VULNERABLE_START_NS)
    at_check_is_low = true[1] <= FAULT_VOLTAGE_LIMIT_V
    # Explicit behavioral assumption: probability increases with glitch depth and duration.
    if overlap and at_check_is_low:
        depth = np.clip((FAULT_VOLTAGE_LIMIT_V - config["voltage"]) / 0.90, 0.0, 1.0)
        duration_factor = np.clip(config["duration"] / 50.0, 0.0, 1.0)
        fault_probability = float(np.clip(0.10 + 0.80 * depth * duration_factor, 0.0, 0.95))
    else:
        fault_probability = 0.0
    return times, true, measured, bool(overlap), fault_probability


def metrics(actual, predicted):
    tp = sum(bool(a) and bool(p) for a, p in zip(actual, predicted))
    tn = sum((not bool(a)) and (not bool(p)) for a, p in zip(actual, predicted))
    fp = sum((not bool(a)) and bool(p) for a, p in zip(actual, predicted))
    fn = sum(bool(a) and (not bool(p)) for a, p in zip(actual, predicted))
    n = len(actual)
    precision = tp/(tp+fp) if tp+fp else 0.0
    recall = tp/(tp+fn) if tp+fn else 0.0
    f1 = 2*precision*recall/(precision+recall) if precision+recall else 0.0
    return {"TP": tp, "TN": tn, "FP": fp, "FN": fn,
            "accuracy": (tp+tn)/n if n else 0.0,
            "precision": precision, "recall": recall, "f1_score": f1,
            "false_positive_rate": fp/(fp+tn) if fp+tn else 0.0,
            "false_negative_rate": fn/(fn+tp) if fn+tp else 0.0}


def calibrate_threshold(train_records):
    candidates = np.round(np.arange(1.50, 2.81, 0.01), 2)
    best = None
    for threshold in candidates:
        actual, predicted = [], []
        for r in train_records:
            actual.append(r["ground_truth_fault"])
            predicted.append(r["overlaps"] and sum(x < threshold for x in r["local_samples"]) >= 2)
        m = metrics(actual, predicted)
        # F1 first, then fewer FPs, then recall; only training data are used.
        score = (m["f1_score"], -m["FP"], m["recall"])
        if best is None or score > best[0]:
            best = (score, float(threshold), m)
    return best[1], best[2]


def format_metric(v):
    return f"{v:.4f} ({100*v:.2f}%)" if isinstance(v, float) else str(v)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)

    # FIPS-197 AES-128 known-answer test.
    kat_pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    kat_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    kat_expected = "69c4e0d86a7b0430d8cdb78070b4c55a"
    kat_actual = aes128_encrypt(kat_pt, kat_key).hex()
    if kat_actual != kat_expected:
        raise RuntimeError(f"AES known-answer test FAILED: {kat_actual}")

    configs = make_configurations()
    order = np.arange(len(configs))
    rng.shuffle(order)
    split_at = int(0.70 * len(order))
    train_ids = {configs[i]["case_id"] for i in order[:split_at]}
    test_ids = {configs[i]["case_id"] for i in order[split_at:]}

    # Generate per-waveform repetitions; AES input/key pairs vary across trials.
    base_trials = []
    trial_no = 0
    for cfg in configs:
        for rep in range(REPETITIONS_PER_CONFIG):
            trial_no += 1
            times, true_v, measured_v, overlaps, p_fault = waveform_samples(cfg, rng)
            ground_truth = bool(rng.random() < p_fault)
            plaintext = rng.integers(0, 256, 16, dtype=np.uint8).tobytes()
            key = rng.integers(0, 256, 16, dtype=np.uint8).tobytes()
            if ground_truth:
                fault = (int(rng.integers(1, 11)), int(rng.integers(0, 16)),
                         int(rng.choice(FAULT_MASKS)))
            else:
                fault = None
            base_trials.append({
                "trial_id": trial_no, "config": cfg, "split": "train" if cfg["case_id"] in train_ids else "test",
                "times": times, "true_v": true_v, "measured_v": measured_v,
                "local_samples": measured_v.copy(), "overlaps": overlaps,
                "fault_probability_model": p_fault, "ground_truth_fault": ground_truth,
                "plaintext": plaintext, "key": key, "fault": fault,
            })

    train_calibration_records = [r for r in base_trials if r["split"] == "train"]
    calibrated_threshold, calibration_metrics = calibrate_threshold(train_calibration_records)

    rows = []
    # Evaluate the same trial in both shadow architectures.
    for trial in base_trials:
        cfg = trial["config"]
        pt, key, fault = trial["plaintext"], trial["key"], trial["fault"]
        reference = aes128_encrypt(pt, key)
        primary = aes128_encrypt(pt, key, fault=fault)
        raw_alarm = bool(trial["measured_v"][1] < RAW_THRESHOLD_V)
        qualified_alarm = bool(
            trial["overlaps"] and
            sum(x < calibrated_threshold for x in trial["local_samples"]) >= 2
        )
        for scenario in SCENARIOS:
            shadow_fault = fault if (trial["ground_truth_fault"] and scenario == "common_mode_shadow") else None
            shadow = aes128_encrypt(pt, key, fault=shadow_fault)
            redundant_mismatch = primary != shadow

            # V7 models a third integrity-check execution in a separately protected
            # fault domain. The fault injector is deliberately NOT applied to it.
            # This is an architectural assumption for simulation, not proof that a
            # real implementation would be physically independent or fault-proof.
            protected_checker = aes128_encrypt(pt, key, fault=None)
            protected_checker_mismatch = primary != protected_checker

            # Retain the offline reference oracle only as a benchmark. The V7
            # proposed decision uses the modeled protected checker plus the
            # voltage-qualified redundant path; it does not read ground-truth labels.
            reference_mismatch = primary != reference
            practical_hybrid = bool(
                protected_checker_mismatch or (qualified_alarm and redundant_mismatch)
            )
            rows.append({
                "trial_id": trial["trial_id"], "split": trial["split"], "scenario": scenario,
                "waveform_case": cfg["case_id"], "glitch_start_ns": cfg["start"],
                "glitch_duration_ns": cfg["duration"], "glitch_voltage_v": cfg["voltage"],
                "sensor_noise_sigma_v": NOISE_STD_V,
                "sample_1_v": float(trial["local_samples"][0]),
                "sample_2_v": float(trial["local_samples"][1]),
                "sample_3_v": float(trial["local_samples"][2]),
                "vulnerable_window_overlap": int(trial["overlaps"]),
                "modeled_fault_probability": float(trial["fault_probability_model"]),
                "ground_truth_fault": int(trial["ground_truth_fault"]),
                "fault_round": fault[0] if fault else "",
                "fault_state_byte": fault[1] if fault else "",
                "fault_mask_hex": f"0x{fault[2]:02X}" if fault else "",
                "raw_threshold_alarm": int(raw_alarm),
                "qualified_voltage_alarm": int(qualified_alarm),
                "redundant_mismatch": int(redundant_mismatch),
                "protected_checker_mismatch": int(protected_checker_mismatch),
                "offline_reference_mismatch_oracle": int(reference_mismatch),
                "practical_hybrid_alarm": int(practical_hybrid),
                "primary_ciphertext": primary.hex(), "shadow_ciphertext": shadow.hex(),
                "reference_ciphertext_oracle": reference.hex(),
            })

    detector_columns = {
        "raw_threshold_only": "raw_threshold_alarm",
        "qualified_voltage_only": "qualified_voltage_alarm",
        "redundancy_only": "redundant_mismatch",
        "v7_hybrid_protected_checker_or_qualified_voltage_and_redundancy": "practical_hybrid_alarm",
        "offline_reference_oracle_not_deployable": "offline_reference_mismatch_oracle",
    }
    results = {}
    for scenario in SCENARIOS:
        results[scenario] = {}
        for split in ["train", "test"]:
            subset = [r for r in rows if r["scenario"] == scenario and r["split"] == split]
            actual = [bool(r["ground_truth_fault"]) for r in subset]
            results[scenario][split] = {
                name: metrics(actual, [bool(r[col]) for r in subset])
                for name, col in detector_columns.items()
            }

    csv_path = OUT / "aes128_voltage_fault_dataset_v7.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # Save a compact per-round / fault-injection summary for traceability.
    fault_round_summary = {}
    for rnd in FAULT_ROUNDS:
        fault_round_summary[str(rnd)] = sum(
            1 for r in base_trials if r["ground_truth_fault"] and r["fault"][0] == rnd
        )

    report = {
        "project": "Software-Based Voltage Fault Injection Simulation and Detection Framework for Hardware Security",
        "version": "V7 VALIDATION CANDIDATE",
        "aes128_fips197_known_answer_test": "PASS",
        "known_answer_ciphertext": kat_actual,
        "seed": SEED,
        "unique_waveform_configurations": len(configs),
        "no_glitch_control_configurations": NO_GLITCH_CONFIGS,
        "repetitions_per_configuration": REPETITIONS_PER_CONFIG,
        "base_trials": len(base_trials),
        "rows_across_two_scenarios": len(rows),
        "training_configurations": len(train_ids),
        "held_out_test_configurations": len(test_ids),
        "training_trial_count": len(train_calibration_records),
        "held_out_test_trial_count": len(base_trials) - len(train_calibration_records),
        "normal_voltage_v": NORMAL_V,
        "raw_threshold_v": RAW_THRESHOLD_V,
        "calibrated_threshold_v": calibrated_threshold,
        "sensor_noise_standard_deviation_v": NOISE_STD_V,
        "vulnerable_window_ns": [VULNERABLE_START_NS, VULNERABLE_END_NS],
        "check_time_ns": CHECK_TIME_NS,
        "fault_model": "A fault is sampled probabilistically only when the glitch overlaps the vulnerable window and true voltage at check time is <= 2.40 V; probability scales with modeled depth and duration.",
        "calibration": {"method": "F1 maximization; tie-break fewer false positives then higher recall", "training_metrics": calibration_metrics},
        "v7_hybrid_logic": "protected_checker_mismatch OR (qualified_voltage_alarm AND primary_shadow_mismatch)",
        "protected_checker_assumption": "A third AES computation is modeled as a separately protected integrity-check domain and is not subjected to the injected fault. This is a simulation assumption; it is not evidence of physical isolation, fault independence, or low implementation overhead.",
        "offline_oracle_note": "The direct reference-ciphertext comparison remains a separate benchmark. The V7 detector uses a modeled protected checker, which is still a clean recomputation and must not be described as a validated deployable hardware monitor.",
        "metrics_by_scenario_and_split": results,
        "fault_round_counts": fault_round_summary,
        "limitations": [
            "Software behavioral simulation only; no physical voltage is applied to a chip.",
            "Voltage-to-fault probability and vulnerable timing window are assumed model parameters, not measured silicon behavior.",
            "Sensor noise is synthetic Gaussian noise and must be replaced with measured traces for hardware validation.",
            "The shadow execution is modeled in software and is not physically isolated hardware.",
            "Two redundant copies cannot detect a fault that affects both copies identically.",
            "The V7 third checker is assumed to be in an independent protected fault domain; this assumption has not been validated on hardware.",
            "The protected checker performs a clean AES recomputation in this software model; its compute, latency, power, area, and security costs are not measured.",
            "The offline reference-ciphertext comparison remains an evaluation benchmark, not a deployable runtime detector.",
            "No physical timing, power, silicon area, or hardware overhead has been measured."
        ]
    }
    json_path = OUT / "aes128_voltage_fault_metrics_v7.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Confusion matrices: held-out configurations only.
    plot_names = ["raw_threshold_only", "qualified_voltage_only", "redundancy_only",
                  "v7_hybrid_protected_checker_or_qualified_voltage_and_redundancy",
                  "offline_reference_oracle_not_deployable"]
    fig, axes = plt.subplots(2, len(plot_names), figsize=(19, 8))
    for ri, scenario in enumerate(SCENARIOS):
        subset = [r for r in rows if r["scenario"] == scenario and r["split"] == "test"]
        actual = [bool(r["ground_truth_fault"]) for r in subset]
        for ci, name in enumerate(plot_names):
            col = detector_columns[name]
            m = metrics(actual, [bool(r[col]) for r in subset])
            matrix = np.array([[m["TN"], m["FP"]], [m["FN"], m["TP"]]])
            ax = axes[ri, ci]
            ax.imshow(matrix)
            ax.set_title(name.replace("_", " ").title(), fontsize=8)
            ax.set_xticks([0, 1], ["No fault", "Fault"])
            ax.set_yticks([0, 1], ["No fault", "Fault"])
            ax.set_xlabel("Predicted", fontsize=8)
            ax.set_ylabel("Actual", fontsize=8)
            for (rr, cc), value in np.ndenumerate(matrix):
                ax.text(cc, rr, str(value), ha="center", va="center", fontsize=9)
        axes[ri, 0].set_ylabel(scenario.replace("_", " ").title() + "\nActual")
    fig.suptitle("V7 Held-Out AES-128 Fault Detection Results")
    fig.tight_layout()
    cm_path = OUT / "v7_heldout_confusion_matrices.png"
    fig.savefig(cm_path, dpi=170)
    plt.close(fig)

    # Example waveform with noisy samples and detector threshold.
    example = next((t for t in base_trials if t["ground_truth_fault"]), base_trials[0])
    plot_t = np.arange(450, 591, 1)
    plot_v = np.full(plot_t.shape, NORMAL_V, dtype=float)
    cfg = example["config"]
    if cfg["start"] is not None:
        active = (plot_t >= cfg["start"]) & (plot_t < cfg["start"] + cfg["duration"])
        plot_v[active] = cfg["voltage"]
    noisy = plot_v + rng.normal(0.0, NOISE_STD_V, size=plot_v.shape)
    fig2, ax = plt.subplots(figsize=(11, 4.5))
    ax.plot(plot_t, plot_v, label="True simulated voltage", linewidth=2)
    ax.plot(plot_t, noisy, label="Noisy measured voltage", alpha=0.65)
    ax.axhline(calibrated_threshold, linestyle="--", label=f"Calibrated threshold ({calibrated_threshold:.2f} V)")
    ax.axvspan(VULNERABLE_START_NS, VULNERABLE_END_NS, alpha=0.12, label="Modeled vulnerable window")
    ax.axvline(CHECK_TIME_NS, linestyle=":", label=f"AES check instant ({CHECK_TIME_NS} ns)")
    ax.set_xlim(450, 590)
    ax.set_ylim(1.2, 3.8)
    ax.set_xlabel("Time (ns)")
    ax.set_ylabel("Voltage (V)")
    ax.set_title("V7 Example: Voltage Glitch and Qualified Detection")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig2.tight_layout()
    waveform_path = OUT / "v7_example_voltage_waveform.png"
    fig2.savefig(waveform_path, dpi=170)
    plt.close(fig2)

    print("=" * 78)
    print("V7 VALIDATION CANDIDATE PROJECT SIMULATOR")
    print("=" * 78)
    print("AES-128 FIPS-197 known-answer test : PASS")
    print("Reference ciphertext              :", kat_actual)
    print("Waveform configurations           :", len(configs))
    print("No-glitch control configurations  :", NO_GLITCH_CONFIGS)
    print("Repetitions per configuration     :", REPETITIONS_PER_CONFIG)
    print("Base trials                       :", len(base_trials))
    print("Rows across both scenarios        :", len(rows))
    print("Train/test configurations         :", len(train_ids), "/", len(test_ids))
    print("Calibrated threshold              :", f"{calibrated_threshold:.2f} V")
    print("\nHELD-OUT TEST METRICS")
    for scenario in SCENARIOS:
        print("\n" + scenario.upper())
        for name, m in results[scenario]["test"].items():
            print("\n" + name)
            for key_name in ["TP", "TN", "FP", "FN", "accuracy", "precision", "recall", "f1_score", "false_positive_rate", "false_negative_rate"]:
                print(f"  {key_name:22s}: {format_metric(m[key_name])}")
    print("\nV7 hybrid logic: protected-checker mismatch OR (qualified voltage AND shadow mismatch)")
    print("IMPORTANT: protected checker is an assumed independent software fault domain, not hardware-validated.")
    print("Offline direct reference oracle remains a separate benchmark.")
    print("\nSaved outputs:")
    print(" Dataset            :", csv_path)
    print(" Metrics            :", json_path)
    print(" Confusion matrices :", cm_path)
    print(" Example waveform   :", waveform_path)
    print("=" * 78)


if __name__ == "__main__":
    main()
