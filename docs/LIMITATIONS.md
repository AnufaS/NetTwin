# NetTwin Secure — Assumptions, Constraints, and Limitations

## 1. Simulation and Digital Twin Assumptions

1. **Calculated vs. Measured Metrics:** All latency and bandwidth numbers produced by NetTwin are software-modeled estimates based on NetworkX shortest-path calculations. They do **not** represent real-time physical wire packet measurements.
2. **Deterministic Routing:** NetTwin computes shortest paths using link latency weights under Dijkstra's algorithm. Dynamic interior routing protocols (e.g., convergence delays in OSPF/BGP during link flap) are simplified into instantaneous topological graph updates.
3. **Queueing Delay and Jitter:** The current basic model does not model M/M/1 buffer queuing delay or stochastic micro-burst packet drops under high saturation.

---

## 2. Machine Learning Generalization Limitations

1. **Domain Generalization:** The models are trained on variations of the modeled multi-tier enterprise architecture. Evaluating completely alien network archetypes (such as peer-to-peer mesh networks or satellite constellations) without retraining will degrade ML predictive accuracy.
2. **Advisory Role:** Machine learning models are inherently statistical approximations. **They must never supersede formal deterministic firewall verification.**

---

## 3. Mininet and Platform Constraints

1. **OS Portability:** The core application runs natively across Windows 10/11 and Linux without any virtualization or Mininet dependency.
2. **Mininet Environment:** Mininet emulation requires a Linux kernel with root permissions, Open vSwitch, and network namespaces. When executed on Windows or non-root Linux environments, the simulation engine automatically falls back to its deterministic software-based NetworkX simulation backend.
3. **Host Safety:** NetTwin Secure operates entirely inside virtual memory. It **never modifies the host OS firewall (iptables/Windows Defender), production routing tables, or real hardware interfaces.**
