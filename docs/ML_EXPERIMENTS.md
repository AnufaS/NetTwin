# NetTwin Secure — Machine Learning Experiments & Reproducibility

## 1. Dataset Generation and Feature Definitions

The synthetic training dataset is constructed by applying systematic mutations to the baseline enterprise network digital twin and evaluating every sample through the deterministic security analyzer and network simulation engine.

### 1.1 Extracted Features (20 Total)
1. `num_nodes`: Total node count.
2. `num_links`: Total physical links.
3. `active_nodes`: Nodes currently online.
4. `active_links`: Links currently up.
5. `num_firewall_rules`: Total enabled firewall rules.
6. `num_allow_rules`: Enabled ALLOW rules count.
7. `num_deny_rules`: Enabled DENY rules count.
8. `num_routes`: Active route definitions.
9. `open_ports_count`: Sum of all listening ports across online nodes.
10. `edge_density`: Graph density ratio $\frac{|E|}{|V|(|V|-1)}$.
11. `has_any_to_any_rule`: Binary indicator for unrestricted wildcard ALLOW rules.
12. `employee_db_rule_present`: Indicator for rules allowing Employee to Database.
13. `external_mgmt_rule_present`: Indicator for rules allowing External to management ports.
14. `critical_nodes_enabled_ratio`: Ratio of critical services online.
15. `avg_link_latency`: Mean link latency across active links.
16. `avg_link_bandwidth`: Mean link capacity across active links.
17. `max_link_packet_loss`: Peak packet loss among active links.
18. `db_in_degree`: In-degree of `db_srv` in the topology graph.
19. `app_in_degree`: In-degree of `app_srv`.
20. `web_in_degree`: In-degree of `web_srv`.

---

## 2. Model Architectures & Performance Metrics

| Task | Algorithm | Evaluation Metrics | Achieved Test Score |
| :--- | :--- | :--- | :--- |
| **Safety Classification** (`is_safe`) | Random Forest Classifier (`n_estimators=100`) | Accuracy, Precision, Recall, F1 | **100.0% Accuracy**, **1.0000 F1** |
| **Latency Regression** (`modeled_latency`) | Random Forest Regressor (`n_estimators=100`) | MAE, RMSE, $R^2$ | **MAE: 0.09 ms**, **$R^2$: 0.997** |
| **Availability Regression** (`modeled_availability`) | Gradient Boosting Regressor | MAE, RMSE, $R^2$ | **MAE: 0.000**, **$R^2$: 1.000** |

Scores are measured on a held-out 25% test split (30 samples). Because every label comes from the deterministic simulator and security analyzer, the models can learn the mapping almost exactly, so near-perfect scores are expected. They show the models reproduce the simulator on variations of this network, not that they generalize to unseen network designs (see `LIMITATIONS.md`).

---

## 3. Data Leakage Prevention and Baselines

- **Stratified Split:** Split 75% train / 25% test with fixed random seed (`seed=42`).
- **Zero Label Fabrication:** Every label is produced directly by deterministic logic execution.
- **Fail-Safe Precedence:** The ML classification output is explicitly advisory. A candidate with a 99% ML safety confidence score is still hard-rejected if the deterministic analyzer flags even a single policy violation.
