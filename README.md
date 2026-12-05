# Software-Based Voltage Fault Injection Simulation and Detection Framework for Hardware Security

A Python-based behavioral simulation framework for studying voltage-glitch fault effects on AES-128 and evaluating fault-detection strategies under independent-shadow and common-mode-shadow scenarios.

> **Scope:** This project is a software simulation. It does not apply physical voltage glitches to a chip or validate a detector on real hardware.

## Overview

Voltage fault injection is a hardware-security concern in which disturbances to a device's supply voltage may cause unintended computation errors. This project models that concept in software using AES-128 as the target workload.

The simulation generates synthetic voltage-glitch waveforms, models the probability of an AES computation fault during an assumed vulnerable timing window, and compares several detection strategies. It evaluates both independent-shadow and common-mode-shadow fault scenarios.

## Main Features

- AES-128 encryption implementation with a FIPS-197 known-answer test.
- Synthetic voltage-glitch waveform generation with configurable start time, duration, and voltage level.
- Synthetic sensor noise added to voltage measurements.
- Probabilistic fault model based on glitch overlap, modeled voltage depth, and duration.
- No-glitch control configurations.
- Independent-shadow and common-mode-shadow scenarios.
- Training/test separation by waveform configuration to avoid configuration overlap between the two splits.
- Voltage-threshold calibration using training configurations only.
- Comparison of raw-threshold, qualified-voltage, redundancy-only, hybrid, and offline reference-oracle approaches.
- Export of row-level CSV data, JSON metrics, confusion matrices, and an example waveform.

## Detection Strategies

The framework compares:

1. **Raw threshold:** Flags a sample based on a voltage threshold.
2. **Qualified voltage:** Uses voltage qualification and waveform-window overlap.
3. **Redundancy only:** Compares primary and shadow AES results.
4. **V7 hybrid:** Combines a modeled protected-checker comparison with qualified voltage and shadow comparison.
5. **Offline reference oracle:** Compares against a direct reference ciphertext. This is an evaluation benchmark, not a deployable runtime detector.

The V7 hybrid decision is:

```text
protected_checker_mismatch
OR
(qualified_voltage_alarm AND primary_shadow_mismatch)
```

The protected checker is modeled as a third AES computation in a separately protected, fault-free domain. That independence is an assumption in this simulation, not a demonstrated hardware property.

## Experimental Configuration

The V7 validation run uses the following configuration:

| Parameter | Value |
|---|---:|
| AES variant | AES-128 |
| Random seed | `20261205` |
| Waveform configurations | 80 |
| No-glitch control configurations | 8 |
| Repetitions per configuration | 20 |
| Base trials | 1,600 |
| Rows across both scenarios | 3,200 |
| Training configurations | 56 |
| Held-out test configurations | 24 |
| Training trials per scenario | 1,120 |
| Held-out test trials per scenario | 480 |
| Nominal voltage | 3.30 V |
| Raw voltage threshold | 2.50 V |
| Calibrated threshold | 2.14 V |
| Synthetic sensor-noise standard deviation | 0.08 V |
| Assumed vulnerable window | 515–535 ns |
| Evaluation check time | 525 ns |

The voltage-to-fault probability relationship, vulnerable timing window, and noise distribution are model parameters. They are not measurements from a physical chip.

## Held-Out Results

The following results are from the V7 software simulation's held-out test configurations.

### Independent-shadow scenario

| Detector | TP | TN | FP | FN | Accuracy |
|---|---:|---:|---:|---:|---:|
| Raw threshold | 39 | 340 | 101 | 0 | 78.96% |
| Qualified voltage | 38 | 361 | 80 | 1 | 83.13% |
| Redundancy only | 39 | 441 | 0 | 0 | 100.00% |
| V7 hybrid | 39 | 441 | 0 | 0 | 100.00% |

### Common-mode-shadow scenario

| Detector | TP | TN | FP | FN | Accuracy |
|---|---:|---:|---:|---:|---:|
| Raw threshold | 39 | 340 | 101 | 0 | 78.96% |
| Qualified voltage | 38 | 361 | 80 | 1 | 83.13% |
| Redundancy only | 0 | 441 | 0 | 39 | 91.88% |
| V7 hybrid | 39 | 441 | 0 | 0 | 100.00% |

**How to interpret these results:** In the common-mode scenario, primary and shadow computations can produce the same incorrect result, so comparing only those two results does not detect the modeled faults. The V7 hybrid detects them because the simulation assumes that the protected checker remains unaffected. Therefore, the 100% result is conditional on that modeled fault-domain assumption. It is not evidence of 100% detection on real hardware.

The offline reference oracle also achieves perfect classification in this modeled dataset, but it is retained as a separate benchmark and must not be presented as a deployable runtime detector.

## Project Structure

```text
Voltage_Fault_Injection_V7/
├── voltage_fault_injection_v7.py
├── README.md
├── .gitignore
├── README_V7.txt
├── v7_run_log.txt
└── final_project_results_v7/
    ├── aes128_voltage_fault_dataset_v7.csv
    ├── aes128_voltage_fault_metrics_v7.json
    ├── v7_heldout_confusion_matrices.png
    └── v7_example_voltage_waveform.png
```

The generated results directory is created automatically when the program runs. Keep the CSV, JSON, and plots with the source code when you want the repository to preserve the exact experiment outputs.

## Requirements

- Python 3.10 or newer recommended
- NumPy
- Matplotlib

## Setup and Run

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
```

### 2. (Optional) Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install numpy matplotlib
```

### 4. Run the simulation

```bash
python voltage_fault_injection_v7.py
```

The program checks the AES-128 FIPS-197 known-answer test and then generates the dataset, metrics, and plots in:

```text
final_project_results_v7/
```

## Important Assumptions and Limitations

- This is a software behavioral simulation; no physical voltage is applied to a chip.
- The voltage-to-fault probability model and vulnerable timing window are assumed parameters, not measured silicon behavior.
- Sensor noise is synthetic Gaussian noise, not recorded sensor data.
- The shadow execution is modeled in software and is not physically isolated hardware.
- Two redundant computations cannot detect a fault that affects both computations identically.
- The V7 third checker is assumed to operate in an independent, protected fault domain. Physical fault independence has not been demonstrated.
- The protected checker performs a clean AES recomputation in this software model. Its implementation cost, latency, power, area, and security overhead are not measured.
- The offline reference-ciphertext oracle is an evaluation benchmark, not a deployable runtime detector.
- No physical timing, power, silicon area, or hardware overhead has been measured.
- Results should not be generalized to real devices without hardware experiments and measured voltage traces.

## Future Work

- Validate the voltage and fault model using measurements from a suitable hardware test platform.
- Replace synthetic sensor noise with measured voltage traces.
- Investigate practical fault isolation for the protected checker.
- Evaluate detection coverage across additional workloads and fault models.
- Measure implementation overhead, including latency, power, and area, on hardware.

## Reproducibility

The simulation uses a fixed random seed (`20261205`) for repeatable dataset generation under the same software environment. Different library versions or code modifications may affect reproducibility.

## Disclaimer

This repository is intended for academic research and educational study of hardware-security concepts through software simulation. It is not a hardware fault-injection tool and should not be interpreted as a security certification or proof of protection against physical attacks.
