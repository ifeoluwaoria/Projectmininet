================================================================================
           ZTA Dissertation Code – Implementation & Experiments
================================================================================

Title:
Evaluating an Agentic SDN‑Driven Zero Trust Architecture for Adaptive 
Lateral Movement Containment in Enterprise Networks

Author:     Ifeoluwa Ojuolape-Oria
Student ID: 00756831
Degree:     MSc Cybersecurity, Threat Intelligence and Forensics
Supervisor: Muhammad Ateeq

================================================================================
                           PROJECT OVERVIEW
================================================================================

This repository contains the complete implementation of two SDN-based security 
systems designed to evaluate adaptive trust scoring against static policies 
for lateral movement containment.

    System A (Static)   – Pre‑defined allowed flows, no adaptation.
    System B (Adaptive) – Trust scoring engine with isolation & recovery.

The experiments compare both systems using Mininet emulation and the Ryu 
SDN controller. All code is open‑source and provided as a reproducible 
baseline for future research.

================================================================================
                           KEY CONTRIBUTIONS
================================================================================

1. Empirical Comparison        – First controlled comparison of static vs 
                                 adaptive trust‑based containment in SDN.

2. Rule‑based Agentic Engine   – Lightweight, deterministic, explainable 
                                 trust scoring (no ML required).

3. Recovery Mechanism (NOVELTY)– Automatic restoration of isolated hosts 
                                 upon trust recovery – distinguishes this 
                                 work from permanent‑isolation approaches.

4. Open‑Source Baseline        – All code provided for reproducibility.

================================================================================
                           FILE STRUCTURE
================================================================================

code/
├── topo_3zone.py                 # Mininet topology (3 zones, 6 hosts)
├── system_a_static.py            # System A – Static controller (baseline)
├── system_b_adaptive.py          # System B – Adaptive trust engine
├── attack_lateral.py             # Basic reconnaissance attack (ARP scan)
├── attack_lateral_advanced.py    # Advanced multi‑phase lateral movement
├── run_experiment.py             # Automated experiment runner
└── README.txt                    # This file

================================================================================
                       KEY FEATURES OF SYSTEM B
================================================================================

🔹 Trust Scoring        – Each host starts with trust = 100.
                          Trust stored in a dictionary keyed by IP address.

🔹 Detection Logic      – Scanning >3 unique destinations triggers trust drop.
                          Each new destination reduces trust by 15 points.

🔹 Isolation            – Trust < 40 → Host isolated (all traffic dropped).
                          Logged as: 🚨 ISOLATING <IP> (trust < 40)

🔹 Recovery (NOVELTY)   – Trust recovers at +1 point per second.
                          Trust ≥ 40 → Host auto‑restored.
                          Logged as: ✅ RESTORED <IP>
                          Destination set cleared to prevent immediate re‑penalty.

================================================================================
                        REQUIREMENTS & DEPENDENCIES
================================================================================

Software               Version        Purpose
-------------------------------------------------------------------------------
Mininet                2.3.0          Network emulation
Ryu SDN Controller     4.34           OpenFlow controller (OpenFlow 1.3)
Python                 3.10           Core programming language
Scapy                  2.7.0          Packet manipulation

Hardware: Kali Linux VM (4 CPU cores, 8 GB RAM, 20 GB storage)
All tools are open‑source and freely available.

================================================================================
                          QUICK START GUIDE
================================================================================

1. Start the Ryu controller (System B – Adaptive):
   $ ryu-manager system_b_adaptive.py

2. Launch Mininet topology (Terminal 2):
   $ sudo python3 topo_3zone.py

3. Run the advanced attack from the Mininet CLI:
   mininet> h1 python3 attack_lateral_advanced.py

4. Observe the Ryu terminal for:
   - Suspicious: 10.0.1.1 scanned 4 hosts
   - Trust of 10.0.1.1 = 85.0
   - 🚨 ISOLATING 10.0.1.1 (trust < 40)
   - Trust of 10.0.1.1 = 77.8
   - ✅ RESTORED 10.0.1.1

================================================================================
                         RUNNING THE EXPERIMENT
================================================================================

To compare System A and System B automatically:

   $ python3 run_experiment.py

Then select option 3 (Compare both). The runner will:
   - Start System A (static) → wait for attack → count isolation events.
   - Start System B (adaptive) → wait for attack → count isolation events.
   - Print a comparison summary.

Expected comparison:
   System A (Static): 0 isolation events
   System B (Adaptive): 1 isolation events

Note: The automated runner may report 0 due to logging buffering. 
Manual verification via terminal observation is recommended (see Limitations).

================================================================================
                            TESTING RESULTS
================================================================================

| System    | Isolation Events | Lateral Movement Containment | Adaptation |
|-----------|------------------|------------------------------|------------|
| A (Static)| 0                | ❌ Failed – attacker reached all zones | None |
| B (Adaptive)| 1+             | ✅ Succeeded – isolated before Admin zone | Trust‑based |

Key findings:
- System A fails to contain lateral movement.
- System B detects scanning, isolates, and recovers automatically.
- The recovery mechanism is a novel contribution.

================================================================================
                           LIMITATIONS
================================================================================

| Limitation               | Description | Future Work |
|--------------------------|-------------|-------------|
| ARP Cache Staleness      | After restoration, ARP caches required manual flushing. | Controller‑triggered gratuitous ARP replies. |
| Detection Granularity    | Only scanning (unique destinations) detected. | Add port scanning, flow rate anomalies. |
| False Positives          | Not quantified. | Run legitimate traffic and measure FP rate. |
| Logging Buffering        | Automated runner affected by log buffering delays. | Implement real‑time log streaming. |
| Scalability              | Per‑host trust only. | Extend to per‑application or per‑session. |

These limitations are discussed in detail in Chapter 5 (Results) and 
Chapter 6 (Conclusion) of the dissertation.

================================================================================
                          ACKNOWLEDGEMENTS
================================================================================

This work was carried out as part of the MSc Cybersecurity, Threat 
Intelligence and Forensics programme. The author acknowledges the 
guidance and support of Muhammad Ateeq (Supervisor).

================================================================================
                      LEGAL & ETHICAL CONSIDERATIONS
================================================================================

All experiments were conducted within a local Mininet emulation on a 
single Kali Linux VM. No live networks, human participants, or personal 
data were involved. The attack scripts were developed solely for 
evaluating the system's containment capabilities and were never executed 
on live systems. This work aligns with the University of Salford's 
ethical guidelines (University of Salford, 2026).

================================================================================
                            CONTACT
================================================================================

For questions regarding this code, please contact:
   Ifeoluwa Ojuolape-Oria

================================================================================
