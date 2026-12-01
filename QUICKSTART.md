# NetTwin Secure — Quickstart Guide

This guide provides exact commands for launching and evaluating NetTwin Secure on **Windows** and **Linux**.

---

## 1. Windows Installation (PowerShell / Command Prompt)

### Step 1: Open PowerShell or Terminal in the project root
```powershell
cd NetTwin-Secure
```

### Step 2: Create and activate virtual environment
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

> **Note regarding PowerShell script execution:** If you encounter `Execution_Policies` restriction errors, run:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> ```
> Or run Python directly without activating:
> ```powershell
> .venv\Scripts\python.exe main.py
> ```

### Step 3: Upgrade pip and install dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Run the Interactive Console
```powershell
python main.py
```

---

## 2. Linux Installation (Bash / Zsh)

### Step 1: Open terminal in project root
```bash
cd NetTwin-Secure
```

### Step 2: Create and activate virtual environment
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 3: Upgrade pip and install dependencies
```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Run the Interactive Console
```bash
python main.py
```

### Menu Options

| # | Option | What it does |
| :-- | :--- | :--- |
| 1 | View topology | Nodes, links and a PNG diagram of the network |
| 2 | Configuration | Reload default, load a custom YAML, inspect firewall rules, zones and routes |
| 3 | Simulate current network | Latency, bandwidth, availability and disruption score |
| 4 | Analyze security policies | Checks the network against the mandatory security policies |
| 5 | Propose a change | Test a firewall rule, link change or node toggle in an isolated copy, then deploy only if safe |
| 6 | Run security scenarios | Eight predefined attack and misconfiguration scenarios |
| 7 | Find safest optimization | Risk-aware search with zero security violations |
| 8 | ML models | Predict, train, evaluate, generate dataset |
| 9 | History & rollback | Restore the previous configuration |
| 10 | Generate reports | TXT and JSON security assessment reports |
| 11 | View audit records | Latest entries from the SQLite audit trail |
| 12 | Run full demonstration | End-to-end demo of all of the above |
| 0 | Exit | |

---

## 3. Essential Command-Line Operations

| Task | Command | Description |
| :--- | :--- | :--- |
| **Interactive Console** | `python main.py` | Launches the 12-option interactive menu. |
| **Complete Demonstration** | `python main.py --demo` | Runs end-to-end demo without user input. |
| **Verify Security Policies** | `python main.py --verify` | Runs deterministic policy analyzer on baseline. |
| **Train ML Models** | `python main.py --train` | Generates dataset and trains classifiers/regressors. |
| **Evaluate Models** | `python main.py --evaluate` | Prints precision, recall, F1, MAE, and RMSE. |
| **Generate Report** | `python main.py --report` | Generates TXT and JSON security assessment reports. |
| **Display Topology** | `python main.py --topology` | Displays nodes, links, and generates PNG topology plot. |
| **Run Optimizer** | `python main.py --optimize` | Executes Optuna risk-aware configuration optimization. |
| **Run Test Suite** | `pytest -v` | Executes 25 automated unit and integration tests. |
| **Run 3-Way Experiments**| `python scripts/run_experiments.py` | Evaluates Approaches A, B, and C comparatively. |
