"""
Tests for Dataset Generator, ML Pipeline, Optimizer, Database, Scenarios, and Reports
"""

import os
import pytest
from nettwin_secure.dataset_generator import DatasetGenerator
from nettwin_secure.ml_trainer import MLTrainer
from nettwin_secure.ml_predictor import MLPredictor
from nettwin_secure.optimizer import ConfigurationOptimizer
from nettwin_secure.scenario_runner import ScenarioRunner
from nettwin_secure.report_generator import ReportGenerator
from nettwin_secure.database import AuditDatabase
from nettwin_secure.settings import DATA_DIR, MODELS_DIR, REPORTS_DIR, SQLITE_DB_PATH


def test_dataset_generation_reproducible(default_twin):
    gen1 = DatasetGenerator(default_twin, random_seed=42)
    df1 = gen1.generate_dataset(num_samples=10)

    gen2 = DatasetGenerator(default_twin, random_seed=42)
    df2 = gen2.generate_dataset(num_samples=10)

    assert df1.equals(df2)
    assert len(df1) == 10
    assert "is_safe" in df1.columns
    assert "modeled_latency" in df1.columns


def test_ml_training_and_prediction(default_twin, tmp_path):
    gen = DatasetGenerator(default_twin, random_seed=123)
    df = gen.generate_dataset(num_samples=25)

    trainer = MLTrainer(str(tmp_path), random_seed=123)
    meta = trainer.train_models(df, test_size=0.2)

    assert meta["train_samples"] > 0
    assert meta["test_samples"] > 0
    assert "accuracy" in meta["classification_metrics"]

    predictor = MLPredictor(str(tmp_path))
    assert predictor.is_available is True

    pred = predictor.predict(default_twin)
    assert pred.models_available is True
    assert 0.0 <= pred.safety_confidence <= 1.0


def test_regressors_learn_from_correctly_aligned_labels(default_twin, tmp_path):
    """Regression test: all models must share one train/test split.
    With mismatched splits the regressors score far below a mean-only baseline."""
    df = DatasetGenerator(default_twin, random_seed=1337).generate_dataset(num_samples=120)
    meta = MLTrainer(str(tmp_path), random_seed=42).train_models(df)

    assert meta["latency_metrics"]["r2_score"] > 0.5
    assert meta["availability_metrics"]["r2_score"] > 0.5


def test_optimizer_never_recommends_mandatory_violating_candidate(default_twin):
    optimizer = ConfigurationOptimizer()
    res = optimizer.optimize(default_twin)

    assert res.total_candidates_evaluated > 0
    if res.best_candidate:
        assert res.best_candidate.mandatory_violations == 0
        assert res.best_candidate.is_feasible is True


def test_predefined_scenarios_execute(default_twin):
    runner = ScenarioRunner(default_twin)
    # Scenario 1 Baseline
    s1 = runner.run_scenario(1)
    assert s1.recommendation.status == "SAFE_TO_DEPLOY"

    # Scenario 2 Employee direct DB access
    s2 = runner.run_scenario(2)
    assert s2.recommendation.status == "REJECTED"
    assert "Employee" in s2.recommendation.rejection_reason


def test_sqlite_persistence_and_audit(tmp_path):
    db_file = tmp_path / "test_audit.db"
    db = AuditDatabase(str(db_file))

    db.record_audit_event("TEST_ACTION", "Testing SQLite operations")
    logs = db.get_recent_audit_logs()
    assert len(logs) == 1
    assert logs[0]["event_type"] == "TEST_ACTION"

    exp_id = db.record_experiment("Test-Cfg", "Sim run", True, 4.5, 1.0, 0)
    assert exp_id > 0
    exps = db.get_recent_experiments()
    assert len(exps) == 1
    assert exps[0]["latency"] == 4.5


def test_reports_generation_txt_and_json(default_twin, security_analyzer, simulation_engine, tmp_path):
    findings = security_analyzer.analyze_network_security(default_twin)
    sim = simulation_engine.simulate_network(default_twin)

    txt_file = tmp_path / "report.txt"
    json_file = tmp_path / "report.json"

    ReportGenerator.generate_txt_report(default_twin, findings, sim, None, None, str(txt_file))
    ReportGenerator.generate_json_report(default_twin, findings, sim, None, None, str(json_file))

    assert os.path.exists(txt_file)
    assert os.path.exists(json_file)
    assert os.path.getsize(txt_file) > 100
    assert os.path.getsize(json_file) > 100
