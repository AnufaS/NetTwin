# NetTwin Secure — Comprehensive Viva Voce Questions & Answers

### Q1: What is a Network Digital Twin?
**A:** A software-defined, in-silico virtual replica of a physical network's nodes, topology, routing policies, and firewall configurations. It allows security and network teams to test changes and predict risks before deployment.

### Q2: Why use NetworkX for the digital twin model?
**A:** NetworkX provides robust, fast, graph-theoretic data structures (`DiGraph`) and shortest-path algorithms (Dijkstra) in pure Python, enabling zero-overhead topology modeling and isolated candidate cloning.

### Q3: Why is machine learning alone insufficient for cybersecurity policy verification?
**A:** Machine learning produces probabilistic estimates that can suffer from false negatives. In cybersecurity, mandatory policies (e.g. PCI-DSS database segmentation) require 100% deterministic, formal verification.

### Q4: How are firewall rules prioritized in NetTwin?
**A:** Rules are evaluated in strictly ascending numerical order (priority 1 executes before priority 10). The first matching rule determines the outcome.

### Q5: What is Default-Deny behavior?
**A:** If network traffic does not explicitly match any permitted firewall rule, the traffic is dropped automatically by an implicit catch-all rule (`FW-099`, action: `DENY`).

### Q6: What is the purpose of candidate isolation in the configuration engine?
**A:** Candidate isolation uses deep-copy cloning (`twin.clone()`) to ensure that speculative or experimental changes never corrupt or mutate the running baseline configuration.

### Q7: How does rollback work?
**A:** NetTwin maintains a state history stack. When a configuration change is committed, the prior twin state is pushed to the stack. Triggering rollback pops the previous twin snapshot back into memory.

### Q8: What formula is used to calculate modeled path latency?
**A:** Modeled latency is the sum of link latencies along the shortest active graph path: $\sum_{e \in \text{path}} \text{latency}(e)$.

### Q9: How is bottleneck bandwidth defined in simulation?
**A:** It is the minimum capacity among all links forming the active transmission path: $\min_{e \in \text{path}} \text{bandwidth}(e)$.

### Q10: How is critical availability ratio calculated?
**A:** It is the ratio of authorized core business communication pairs that have an active, unbroken topological path in the digital twin.

### Q11: What machine learning models are used in NetTwin Secure?
**A:** A Random Forest Classifier for configuration safety prediction (`is_safe`), a Random Forest Regressor for latency prediction, and a Gradient Boosting Regressor for availability prediction.

### Q12: How are training labels obtained?
**A:** Ground-truth labels are obtained by running generated candidate topologies directly through the deterministic security analyzer and network simulation engine. Labels are never fabricated.

### Q13: What features are extracted from the network topology for ML?
**A:** 20 features including active node count, active link count, firewall rule counts, route counts, open port sums, graph edge density, in-degree metrics, and specific rule vulnerability indicators.

### Q14: How is data leakage prevented during model training?
**A:** By utilizing a fixed random seed (`seed=42`) with stratified train/test splitting (75% train / 25% test), ensuring evaluation occurs strictly on held-out test configurations.

### Q15: What optimization algorithm does NetTwin use?
**A:** NetTwin uses Optuna with the Tree-structured Parzen Estimator (TPE) sampler to search the multi-dimensional parameter space, with a deterministic constrained grid search fallback.

### Q16: What is the objective function of the optimizer?
**A:** Minimize: $\text{Score} = \alpha \cdot \text{Normalized Latency} + \beta \cdot \text{Disruption Risk} + \gamma \cdot \text{Residual Risk}$, subject to hard security constraints.

### Q17: What happens if an optimization candidate achieves ultra-low latency but allows direct DB access?
**A:** The candidate is immediately rejected as infeasible. Hard security constraints supersede objective scores.

### Q18: What are the seven mandatory security policies enforced in NetTwin?
**A:** 
1. Forbid Employee-to-Database direct access.
2. Forbid External-to-Database access.
3. Block external access to management ports (SSH, RDP).
4. Prevent DMZ-to-Database lateral movement.
5. Ensure critical business services remain reachable.
6. Detect ANY-ANY broad allow rules.
7. Detect shadowed or conflicting firewall rules.

### Q19: What is a shadowed firewall rule?
**A:** A rule that will never be triggered because a preceding, higher-priority rule matches the same or broader traffic with an opposing action.

### Q20: How are audit records stored?
**A:** In an embedded SQLite database storing configuration snapshots, security findings, experiment metrics, and operator action logs.

### Q21: Does SQLite audit logging provide tamper-proof security?
**A:** No. SQLite provides structured local history. For tamper-proof non-repudiation in enterprise production, write-once append-only logs or cryptographically signed ledgers would be required.

### Q22: Can NetTwin Secure run without Mininet?
**A:** Yes. Mininet is strictly optional. NetTwin includes a built-in software simulation engine using NetworkX that runs on Windows 10/11 and Linux.

### Q23: Does NetTwin modify the host operating system's network configuration?
**A:** No. NetTwin operates exclusively inside its own memory space and never modifies Windows Defender, iptables, or real network interfaces.

### Q24: What is Scenario 2 in the predefined scenarios?
**A:** Employee workstation attempts direct access to the database server on port 5432, triggering a CRITICAL violation of policy POL-001.

### Q25: What is Scenario 5?
**A:** Failure of the primary backbone link connecting the Core Router to the Internal Firewall, resulting in severed datacenter connectivity and dropped availability.

### Q26: What is Scenario 7?
**A:** A candidate adds an illegal bypass link between employee workstations and the database to improve query latency, which is rejected for violating mandatory zero-trust segmentation.

### Q27: How does the explainable recommendation engine work?
**A:** It maps verified policy violations and simulation metrics into clear natural language, specifying the exact offending rule ID, evidence, security impact, and remediation steps.

### Q28: What is graph edge density?
**A:** The ratio of active directional edges to the maximum possible directed edges in the graph: $|E| / (|V| \times (|V| - 1))$.

### Q29: What is the purpose of the automated `--demo` flag?
**A:** It runs the entire end-to-end research workflow without requiring interactive prompts, verifying topology loading, policy verification, ML training, optimization, and report generation.

### Q30: What are the future research directions for NetTwin Secure?
**A:** Integrating Graph Neural Networks (GNNs) with PyTorch Geometric for zero-shot topology embeddings, expanding to dynamic BGP convergence modeling, and implementing hardware-in-the-loop SDN testing.
