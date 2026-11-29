# Low-Rate SDN-Aimed DoS: Full Research Plan

Nov 29, 2026 · @Job-Steve-Job

## 1. Where the original report stands

Your report is a design sketch with no results, and its central mechanism already appears, unevaluated, in the Discussion section of the FloodDefender journal paper. The full research therefore cannot be sold as a new detector. It has to be the first rigorous test of an identity-based idea against an attacker who adapts.

**What the report proposes.** Two checks on table-miss packets that FloodDefender's frequency detector does not flag: (a) the source has no earlier DHCP or ARP packet; (b) the source appears on a new in-port with no earlier PORT\_DOWN. A threshold limits false alarms, and FloodDefender or FloodGuard does the mitigation. The evaluation is five Mininet scenarios, from no defence up to FloodGuard plus the new module.

**What holds.** The threat is real, and the blind-spot argument has since been supported: [vSwitchGuard](https://par.nsf.gov/servlets/purl/10290148) notes that FloodGuard and FloodDefender reason from Packet-In rate, and 2024 to 2026 work on low-rate flow-table attacks ([FloRa](https://arxiv.org/html/2410.19832v1), [MWD-CFM](https://cs.newpaltz.edu/~lik/publications/Dan-Tang-IEEE-ToN-2026.pdf)) treats low-rate SDN attacks as an open problem.

**What a critical reviewer will say.**

| # | Weakness | Why it matters |
| --- | --- | --- |
| 1 | Novelty. FloodDefender's Discussion section ("Low-Rate Attacks") describes both conditions, DHCP/ARP absence and in-port change without PORT\_DOWN, as a possible countermeasure, with no prototype or results (read via fetch; check Section IX yourself before citing). | The contribution shrinks to implementing and evaluating it. That is a fair contribution, but it must be stated as such. |
| 2 | Check (a) catches spoofed sources only. Your own threat model says the attacker "compromises a user", and a genuine host already has DHCP/ARP history. One ARP packet also primes a spoofed source. | Recall against the realistic attacker is unproven and may be low. |
| 3 | Check (b) re-creates TopoGuard's host-migration precondition (Port-Down before a move). Skowyra et al. (DSN 2018) published bypasses of that precondition. | Reviewers will ask why this holds up here when it did not there. |
| 4 | No threshold, no false-positive analysis. Static-IP hosts never send DHCP, and ARP may never reach the controller if it is flooded proactively. VM migration and roaming move hosts legitimately. | "Blocked forever" harms benign users unless a recovery path is defined. |
| 5 | The impact claim is unquantified. The report says low-rate attacks "consume most" resources, then says they cannot disable a switch. | Without a rate-versus-damage curve there is no evidence the blind spot matters. |
| 6 | The evaluation is a list, not a protocol. No attack tool, rates, topology size, repetitions, metric definitions or statistics. FloodGuard and FloodDefender code were not found released. | Baselines must be re-implemented, which is a validity risk to disclose. |
| 7 | Citation hygiene (see below). | Easy to fix, and it signals care. |

**Citation fixes in the report.** References \[5\] and \[8\] are the same FloodGuard paper. \[2\] (ToN 2020) and \[12\] (INFOCOM 2017) are the journal and conference versions of FloodDefender, so cite one as primary. References \[4\] and \[10\] show identical page ranges, so check both. In Related Work, the sentence beginning "In FloodGuard Hu et al." cites \[9\], which is Hu and Luo's network-monitoring paper, not FloodGuard. Reference \[6\] is a one-page prolog; the survey itself is Kreutz et al., Proc. IEEE 2015.

**How to describe this work in applications.** Say you formalised and plan to evaluate a countermeasure sketched in FloodDefender's discussion, rather than that you proposed a new detection method. Your outreach drafts currently use the second wording. Fix that before the next batch goes out.

## 2. Literature review

The literature splits into five clusters, and your report currently engages only the first. **Read status:** ● = full text opened during this review; ○ = abstract or search snippet only. Read every ○ paper in full before citing its details in a paper or email.

### 2.1 Control-plane saturation: attacks and defences

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [AVANT-GUARD](https://people.engr.tamu.edu/guofei/paper/AvantGuard-CCS13.pdf) | CCS 2013 | Connection migration (switch proxies the TCP handshake) and actuating triggers. FloodGuard's own related work says it stops only TCP-based flooding. | ○ |
| [Scotch](https://researchr.org/publication/WangGHLC14/bibtex) | CoNEXT 2014 | Scales control-path capacity with a vSwitch overlay; [journal extension](https://www.nist.gov/publications/elastically-augmenting-control-path-throughput-sdn-deal-internet-ddos-attacks) in ACM ToIT 2023. | ○ |
| [FloodGuard](https://people.engr.tamu.edu/guofei/paper/FloodGuard_DSN15.pdf) | DSN 2015 | Proactive flow-rule analyzer plus packet migration into a data-plane cache, released to the controller by rate limit and round robin. | ○ |
| [LineSwitch](https://www2.ee.washington.edu/research/nsl/papers/TON.pdf) | IEEE/ACM ToN 2017 | Probabilistic proxying and blacklisting in the data plane; its conference version also describes a buffer-saturation attack on AVANT-GUARD. | ○ |
| [FloodDefender](https://www4.comp.polyu.edu.hk/~shanggao/publications/Detection_and_Mitigation_of_DoS_Attacks_in_Software_Defined_Networks.pdf) | ToN 2020 (INFOCOM 2017) | Frequency-feature detection; table-miss engineering, SVM packet filter on packet, byte and reverse-flow counts, flow-rule management. Tested with Ryu and Mininet plus a hardware switch, at 100 and 500 PPS. Low-rate attacks are discussed, not evaluated. | ● |
| [FloodShield](https://zhangmenghao.github.io/papers/TrustCom2018-FloodShield.pdf) | TrustCom 2018 | Source address validation that filters forged packets in the data plane, plus stateful packet supervision. The closest earlier use of address validation against this attack. | ○ |
| [DoSGuard](https://pmc.ncbi.nlm.nih.gov/articles/PMC8840592) | Sensors 2022 | Targets DoS with faked source addresses; detector uses OpenFlow message and flow features, mitigator filters malicious packets. | ○ |

### 2.2 Low-rate attacks

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [Shrew attack](https://users.cs.northwestern.edu/~akuzma/rice/shrew/) | SIGCOMM 2003 | Origin of the low-rate idea: short, periodic bursts that exploit TCP timeouts and are hard for routers to detect. | ○ |
| [FloRa](https://arxiv.org/html/2410.19832v1) | arXiv, Oct 2024 | LOFT attack: each packet installs a rule, and the attacker re-sends before the idle timeout. Features: packet arrival frequency, a content relevance score, and a possible-spoofed-IP check (BCP38). CatBoost reached 99.49% accuracy and 0.01% FPR on 39,950 emulated flows. Authors list real deployment and retraining time as open. | ● |
| [MWD-CFM](https://cs.newpaltz.edu/~lik/publications/Dan-Tang-IEEE-ToN-2026.pdf) | IEEE ToN, vol. 34, 2026 | Multi-window detection (nine features, Fisher score) and an MLP that deletes malicious rules. Raises a sensitivity coefficient when it detects probing. Limits: Mininet only, attacker not identified or blocked, controller assumed trusted. | ● |
| [TASOS](https://www.link.springer.com/article/10.1007/s10207-024-00897-x) | Int. J. Inf. Secur. 2024 | Automated flow-table saturation orchestrator; notes that restricted packet generation lowers detection risk. Check whether its code is public. | ○ |
| [Low-rate DDoS in SDN, ML survey](https://www.doi.org/10.3390/sym14081563) | Symmetry 2022 | Maps low-rate attacks onto SDN layers (controller, control channel, data channel, buffer). Useful for scoping. | ○ |
| [AdaDoS](https://arxiv.org/abs/2510.20566) | arXiv, Oct 2025 | Reinforcement-learning attacker that adapts rhythm to evade rule-based and ML detectors in SDN under partial observation. | ○ |

### 2.3 Host identity and topology integrity

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [TopoGuard](https://people.engr.tamu.edu/guofei/paper/TopoGuard_NDSS15.pdf) | NDSS 2015 | Host-location hijacking and link fabrication; defence checks pre- and post-conditions of a host move, including a Port-Down signal. Your check (b) is this idea. | ○ |
| [SPHINX](https://www.ndss-symposium.org/ndss2015/ndss-2015-programme/sphinx-detecting-security-attacks-software-defined-networks/) | NDSS 2015 | Detects topology and forwarding attacks from flow graphs built from OpenFlow messages. | ○ |
| [Port Probing and Port Amnesia](https://par.nsf.gov/servlets/purl/10065098) | DSN 2018 | Bypasses TopoGuard and SPHINX, then extends TopoGuard. Direct evidence that port-state checks can be evaded. | ○ |
| [SAVI-DHCP, RFC 7513](https://www.rfc-editor.org/rfc/rfc7513) | IETF 2015 | Standard way to bind a DHCP-assigned address to a binding anchor and filter forged sources. Your check (a) is a weaker form of this. | ○ |
| [SDN-SAVI](https://archive.cps-vo.org/node/35861) | SIGCOMM 2016 | Controller application that enforces SAVI by installing binding tables in switches; preliminary design. | ○ |

### 2.4 Learning-based detection and its robustness

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [Kitsune](https://arxiv.org/abs/1802.09089) | NDSS 2018 | Online, unsupervised autoencoder ensemble with incremental feature extraction; runs on a Raspberry Pi. | ○ |
| [Lucid](https://arxiv.org/pdf/2002.04902) | IEEE TNSM 2020 | Lightweight CNN for DDoS detection; code released. | ○ |
| [Whisper](https://arxiv.org/abs/2106.14707) | CCS 2021 | Frequency-domain features of packet sequences; authors report about 90% accuracy under evasion attacks. Candidate feature family for periodic low-rate patterns. | ○ |
| [Flow-Merge](https://par.nsf.gov/biblio/10144826) | IEEE DSC 2019 | Adversarial flows against DL-based DDoS detection in SDN; only 49.31% detection after adversarial training. | ○ |
| [Hydra and Neptune](https://github.com/sdshayward/AdversarialSDN-Hydra/wiki) | IEEE NFV-SDN 2019 | Open adversarial test tool and an ML-based NIDS for SDN. Reusable harness for the adaptive-attacker study. | ○ |
| [elShehaby and Matrawy](https://arxiv.org/html/2306.05494v5) | arXiv, rev. 2026 | Counterpoint: argues evasion attacks are impractical against ML-NIDS, especially dynamic ones. Cite it to keep the threat model honest. | ○ |

### 2.5 Data-plane defences, datasets and surveys

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [Jaqen](https://www.usenix.org/conference/usenixsecurity21/presentation/liu-zaoxing) | USENIX Security 2021 | Switch-native detection and mitigation of volumetric DDoS on programmable switches. Volumetric, not low-rate. | ○ |
| [SmartCookie](https://www.usenix.org/conference/usenixsecurity24/presentation/yoo) | USENIX Security 2024 | Split-proxy SYN-flood defence on programmable switches; artifact released. Shows the data-plane route for the future-work direction. | ○ |
| [InSDN](https://researchrepository.ucd.ie/handle/10197/12615) | IEEE Access 2020 | Open SDN intrusion dataset (DoS, DDoS, probe, botnet and more), CC BY-NC. Check for any class that matches low-rate saturation. | ○ |
| [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) | ICCST 2019 | Reflection and exploitation DDoS; not SDN-specific. | ○ |
| Surveys: [Kreutz et al.](https://arxiv.org/pdf/1406.0440), [Scott-Hayward et al.](https://pureadmin.qub.ac.uk/ws/files/16066743/SDN_Security_Survey_FinalFile.pdf), Yan et al. (IEEE COMST 2016) | 2015 to 2016 | Background and taxonomy for the introduction. | ○ |

**Reading order for you.** FloodDefender (all of it, especially Section IX), then FloodShield, TopoGuard with Port Probing and Port Amnesia, FloRa, MWD-CFM, Whisper, AdaDoS.

### 2.6 Added in the second search round

All rows are ○: read at abstract or snippet level only. Venues and years are as the linked pages show them; where a page did not show one, the cell says so.

| Work | Venue | What it contributes | Read |
| --- | --- | --- | --- |
| [LOFT attack (conference)](https://eudl.eu/pdf/10.1007/978-3-319-78813-5_18) and [journal version with LOFTGuard](https://ieeexplore.ieee.org/document/9968106) | Cao et al., conference paper; IEEE journal (year not verified) | Computes a lower bound on the attack rate that keeps flow tables overflowed, from inferred network configuration; LOFTGuard is a data-to-control-plane collaborative defence. Origin of the re-send-before-timeout pattern that FloRa builds on. | ○ |
| [ALFO and ALFO-Guard](https://doaj.org/article/35acc6a0ea5644c7b7877694f4b7529c) | IEEE Access, Jan 2024 (Zeng, Wang, Liu) | Low-rate overflow attack that adapts its mode to the switch's flow-entry eviction mechanism, plus a detection and mitigation framework. A published adaptive attacker on the data plane. | ○ |
| [HSDT](https://mdpi.com/2076-3417/13/22/12232) | Applied Sciences 2023, 13(22) | History-based dynamic timeouts using a 2D counting Bloom filter against table overflow. Relevant to the idle-timeout parameter in E1 to E5. | ○ |
| [LSAV](https://aj.tubitak.gov.tr/elektrik/issues/elk-23-31-7/elk-31-7-3-2302-85.pdf) | Karakoç and Alagöz, Turkish J. Electr. Eng. Comput. Sci. 31(7), 2023 | Lightweight source address validation in SDN against IP-spoofing DDoS, aimed at ISP networks. | ○ |
| [SECAP Switch](https://link.springer.com/article/10.1007/s10922-022-09714-z) | J. Netw. Syst. Manag. (2022 per the DOI) | P4-based switch that verifies source addresses in protocol headers, built for attacks that evade control-plane defences, including data-plane ARP cache poisoning. | ○ |
| [SIPAV-SDN](https://www.academia.edu/43399069/SIPAV_SDN_Source_Internet_Protocol_Address_Validation_for_Software_Defined_Network) | Venue not shown on the page | Binds source IP and MAC to a switch port to validate packet sources. Very close to your checks A and B. | ○ |
| [Defending SDN against packet injection attacks using deep learning](https://arxiv.org/pdf/2301.08428) | arXiv 2301.08428 | Defends against spoofed Packet-In injection by tracking Packet-In source and destination addresses. | ○ |
| [In-depth analysis of DDoS anomaly detection in SDN (DPAD, LSF)](https://link.springer.com/10.1186/s13638-026-02630-9) | J. Wirel. Commun. Netw., 2026 | DPAD joins flow-level deviations with host-level behavioural entropy to catch low-rate attacks. The nearest published relative of Check C. | ○ |
| [Rényi entropy-based detection and mitigation](https://assets-eu.researchsquare.com/files/rs-7572986/v1/b73ed76a475fe1fd018c3475.html) | Research Square preprint, not peer reviewed | Targets high-rate, low-rate and IP/MAC spoofing threats with entropy. Treat as unreviewed. | ○ |
| [Reinforcement Learning for Autonomous Defence in SDN](https://arxiv.org/pdf/1808.05770.pdf) | Han, Rubinstein, Abraham et al., arXiv 1808.05770 | Adversarial reinforcement learning against SDN defences, with attention to attack timing and adversarial training. Background for tier T3. | ○ |
| [Host Usurp Attack](https://www.atlantis-press.com/article/25870804.pdf) | Venue not shown on the page | Hijacks a host's identity when its server goes offline temporarily, for example during maintenance or migration. Directly relevant to the limits of Check B. | ○ |

**What these change.**

- Source address validation in SDN is a crowded area (FloodShield, DoSGuard, LSAV, SECAP, SIPAV-SDN). The contribution cannot rest on binding sources. It rests on evaluating binding plus behaviour against the tiers in Section 5, under benign churn, which none of these titles claims to do. Check that claim against the full texts before you make it.
- LOFT and ALFO already show attackers that infer timeouts and adapt to eviction. The periodic re-trigger pattern in Section 7.3 is the LOFT-style behaviour, and E4 should include a timeout-aware search dimension (re-send interval against the idle timeout), not only rate and burst.
- DPAD is the closest relative of Check C, so the ablation in E2 should compare against its feature idea (flow-level plus host-level entropy) before claiming the C features are new.

## 3. Gap analysis: literature versus your report

The literature leaves five gaps your work can legitimately address, and one claim you can no longer make. The claim to drop is that nobody has proposed host-identity checks against SDN-aimed DoS: FloodDefender's discussion, FloodShield and FloRa's spoofed-IP feature all touch it.

| Gap | Evidence in the literature | What this study does about it |
| --- | --- | --- |
| G1. The DHCP/ARP plus port-state countermeasure has never been implemented or measured. | FloodDefender Section IX gives the idea in a paragraph, with no prototype, thresholds or results. | Build it, calibrate it, and report recall, false positives and cost. |
| G2. Nobody maps where rate- and frequency-based detectors stop seeing an attack, or what damage the attacker does in that band. | FloodDefender tested at 100 and 500 PPS and did not evaluate low-rate attacks. FloRa and MWD-CFM target flow-table (TCAM) overflow with ML, not the packet-in and control-channel budget under a rate threshold. | An evasion-region map: attack rate and field diversity against detection and benign-side damage (experiment E1). |
| G3. Identity-based checks have not been tested against an adaptive attacker. | MWD-CFM adjusts its sensitivity when probed, and AdaDoS shows learned adaptive attackers exist, but neither attacks an identity-binding check. Port Probing and Port Amnesia broke the port-state precondition elsewhere. | A four-tier attacker model, including priming, a compromised genuine host and a feedback-tuned attacker (E2, E4). |
| G4. The cost to benign users is unreported. | Evaluations use static hosts. Host mobility, static IPs, proxy ARP and VM migration are absent. | A benign-churn study with controlled mobility events (E3). |
| G5. Baselines and traces are not reproducible. | No public code was found for FloodGuard or FloodDefender; the flow-table work reports one emulated topology each. | Open re-implementation of the detectors plus the generated low-rate traces and run configurations. |

**Stretch gap (only if time allows).** Real hardware or a programmable switch: FloodDefender used a hardware switch, while MWD-CFM and FloRa are emulation only, and SmartCookie shows a released data-plane artifact is feasible.

**Positioning statement (a hypothesis until results exist).** This study gives the first implementation and adversarial evaluation of identity-bound detection of low-rate SDN-aimed DoS. It characterises the evasion region of rate-based defences and identifies where identity evidence fails and what behavioural evidence must complement it.

Both outcomes are publishable. If identity checks hold up, you have a cheap, deployable defence. If they fail at tiers T1 and T2 (defined in Section 5), you have a well-evidenced negative result and a hardened design. Do not decide which story you are telling before the data arrives.

## 4. Research questions, hypotheses and contributions

Four questions carry the study, and each maps to one experiment group in Section 8. Hypotheses are stated so that results can contradict them.

| RQ | Question | Hypothesis | Experiment |
| --- | --- | --- | --- |
| RQ1 | Below what attack rate and field diversity does a FloodDefender-style frequency detector stop firing, and how much damage does an attacker cause inside that band? | H1: a band exists in which the detector stays silent while benign first-packet latency rises measurably (proposed criterion: p95 increase of at least 20% over the no-attack baseline). | E1 |
| RQ2 | Does a host-identity detector (DHCP/ARP binding plus port-state consistency) catch that band, and at what false-positive cost under benign host churn? | H2: recall is high against spoofed-source attackers; false positives stay bounded once legitimate migration is modelled. | E2, E3 |
| RQ3 | How does each defence degrade as the attacker gains capability: priming, a compromised genuine host, feedback tuning? | H3: identity checks fail at tiers T1 and T2; adding behavioural evidence restores detection at T2 at bounded cost. | E2, E4 |
| RQ4 | What does detection cost the controller, and does it compose with existing mitigation? | H4: overhead grows linearly with active sources and stays small relative to the attack's own load. | E5, E6 |

**Contributions, if the results support them.**

1. An open implementation of the identity-bound detector and re-implemented rate- and frequency-based baselines.
2. An evasion-region map for rate-based defences under low-rate saturation, with a damage measure inside the band.
3. A tiered adversary model and the first evaluation of identity-binding checks against it.
4. A benign-churn false-positive analysis, plus released traces and run configurations.

The 20% criterion in H1 and every threshold in this section are proposals. Fix them in a short pre-registration note before running anything, so they cannot drift toward the results.

## 5. Threat model

The attacker controls one or more edge hosts and tries to waste control-plane resources while staying under detection. Four tiers separate what the identity check can and cannot see, which is the core of RQ3.

**Assumptions.** The controller, switches and control channel are trusted. The network runs reactive OpenFlow forwarding. The attacker can craft any L2 to L4 field, knows the defence design (Kerckhoffs) but not its thresholds at T0 to T2, and can observe whether its own traffic is blocked. A compromised switch, a controller exploit and ARP-poisoning man-in-the-middle are out of scope.

| Tier | Attacker | What it does | Which check it should defeat |
| --- | --- | --- | --- |
| T0 | Naive spoofer | Randomises MAC, IP and ports at a low constant rate; never sends DHCP or ARP. | None. This is the case the report designed for. |
| T1 | Primed spoofer | Sends one ARP (and, if feasible, a DHCP exchange) per forged identity before flooding with it. | Check (a), if bindings come from ARP alone. |
| T2 | Compromised genuine host | Uses its real MAC and IP, which already have valid bindings, and varies only ports and destinations. | Check (a) and check (b). Only behavioural evidence can see it. |
| T3 | Adaptive | Starts as T1 or T2, then tunes rate and burst timing from block/no-block feedback (grid or bandit search; reinforcement learning as an extension). | Any fixed threshold. |

**Variants applied at every tier.** Constant rate against periodic bursts in the Shrew style, and one source against k distributed sources sharing the rate. The aim is to see whether per-source evidence survives distribution.

**Ethics and containment.** All attack traffic stays inside the emulated network on an isolated machine, with no route to external interfaces.

## 6. Proposed method: the redesigned detector

The detector keeps your two checks, changes how bindings are created, adds a behavioural layer for the tiers the identity checks cannot see, and replaces the single threshold with a calibrated score. It runs as one Ryu application.

&#91;embedded content: detector pipeline · 3 checks, 1 fusion, 1 response\]

Switch events feed the binding table; three checks score each source; fusion decides; mitigation escalates in steps.

1. **Source binding table (SBT).** The controller records (MAC, IP, switch, in-port) with a provenance and a timestamp. A snooped DHCP acknowledgement gives a strong binding, an ARP observation alone gives a weak one, and an operator entry covers static-IP hosts. This follows the binding idea in SAVI-DHCP. In your report any ARP counts, which a tier-T1 attacker satisfies with one packet.
2. **Check A, identity.** A table-miss packet from a source with no strong binding raises a score; a weak binding raises it less.
3. **Check B, location.** A bound source seen on a different in-port raises a score unless a PORT\_STATUS down event for the old port came first within a window W, or a post-move probe shows the old location is unreachable (the TopoGuard pre- and post-conditions). Port Probing and Port Amnesia show port state can be gamed, so B is evidence, not a verdict.
4. **Check C, behaviour (new).** Per-source features from the Packet-In stream over several window lengths: Packet-In count, header-field entropy over destinations and ports, and inter-arrival regularity, including a frequency-domain component in the spirit of Whisper to expose periodic re-sending (FloRa describes attackers re-sending just before the idle timeout). These are candidates; the ablation in Section 8 decides which stay. Start with an unsupervised model trained on benign traffic only (Isolation Forest, which you have used), and a supervised Random Forest as an upper bound.
5. **Score fusion.** A weighted sum or a small decision tree combines A, B and C. The threshold is calibrated on benign training traces to a stated false-positive budget (proposal: at most 0.1% of benign sources per hour), not set by hand.
6. **Response ladder.** Alert, then a per-source OpenFlow meter, then a drop rule with a hard timeout and automatic review. Nothing is blocked permanently, which answers weakness 4 in Section 1.

**A design decision to test.** If ARP and DHCP are handled by proactive rules, the controller never sees them and the SBT stays empty. The detector therefore installs high-priority rules that copy ARP and DHCP to the controller. That adds Packet-In load, and experiment E5 measures it.

## 7. Experimental setup

The setup follows the closest published work (Ryu, Mininet, Open vSwitch, OpenFlow 1.3, Scapy attacks, replayed data-centre traces) so results stay comparable, and it adds three controls those papers lack: CPU isolation, a rate-limited control channel and a benign-churn generator. All values below are proposals to be frozen after calibration experiment E0.

### 7.1 Platform

| Component | Choice | Why |
| --- | --- | --- |
| Host | One dedicated Linux machine with a fixed CPU governor. Controller pinned to its own cores, emulation on the rest. Nothing else running. | CPU contention between emulated switches and the controller changes Packet-In latency and corrupts the damage measurement. |
| Emulator | Mininet with Open vSwitch, OpenFlow 1.3. Record every version. | FloRa used Mininet 2.3.0, and MWD-CFM used OpenFlow 1.3 on Open vSwitch. Use a currently supported Open vSwitch release and report it. |
| Controller | Ryu. ONOS as a generality check if time allows. | FloodDefender, FloRa and MWD-CFM all used Ryu. Check Ryu's compatibility with your Python version before building on it. |
| Control channel | A dedicated virtual link between switches and controller, capped with `tc` at 10 Mbps and 1 ms delay by default; repeat key runs at 100 Mbps. | By default a Mininet controller sits on the host's loopback, which has effectively unlimited capacity, so channel saturation cannot occur. FloodDefender cites a practical switch-to-controller bandwidth under 10 Mbps. Confirm this behaviour in E0. |
| Controller apps | A1: reactive L2 learning. A2: reactive shortest-path routing. | FloodDefender modified Ryu's learning switch. FloodGuard reports that saturation hurts a load balancer more than a hub, so app choice matters. |
| Topologies | TP1: five switches, 50 hosts (tree), matching FloodDefender's detection test. TP2: an Internet Topology Zoo graph with hosts attached. | MWD-CFM used a Zoo backbone; TP2 tests that results are not tree-specific. |
| Switch state | Flow table 2000 entries, idle timeout 10 s; repeat with 20 s. | The values used by MWD-CFM and FloRa respectively. |

### 7.2 Detectors compared

| ID | Detector | Source and caveat |
| --- | --- | --- |
| B0 | No defence | Control condition. |
| B1 | Packet-In rate threshold | The simplest rate defence; the floor for B2 and B3. |
| B2 | FloodGuard-style | Detection only: Packet-In rate, buffer and controller memory, CPU, as your report describes it. |
| B3 | FloodDefender-style | Frequency bins (0 to 10, 10 to 100, above 100 packets) over 5 s windows. The paper gives no numeric thresholds, so tune them on the training split and publish the sensitivity. |
| P0 | Your report: checks A and B | ARP counts as a binding, fixed threshold. |
| P1 | A and B with strong bindings | DHCP-derived bindings, calibrated threshold. |
| P2 | A, B and C | The full design from Section 6. Ablations: C alone, A+C, B+C. |

Mitigation is the response ladder from Section 6 in every case, so detection is the only variable. FloodGuard and FloodDefender code was not found released. Ask the FloodDefender corresponding author for code, and if none exists, say plainly that B2 and B3 are your re-implementations, since results then describe your implementation of the idea.

### 7.3 Traffic

| Class | Generator | Parameters (proposed sweep) |
| --- | --- | --- |
| Benign background | `tcpreplay` of a public data-centre trace with address rewriting (FloRa and MWD-CFM both replayed IMC data-centre traces); `iperf` for bulk flows. | Offered load matched to the control-channel cap. |
| Benign probes | A probe host starting a new 5-tuple every 100 ms and timing the first packet. | Gives the primary damage metric. |
| Benign identity | Hosts run DHCP on join and ARP before first contact; a share are static-IP. | 10% static-IP hosts. |
| Benign churn | Joins, leaves, port flaps, host moves with a port-down, and VM-style moves without one. | Four intensities, in events per hour. |
| Attack | Scapy, custom generator. | Total rate: 5, 10, 20, 50, 100, 200, 500 PPS. Fields: all randomised, or L4 ports only. Pattern: constant, burst, or periodic re-trigger. Sources: 1, 4 or 16 sharing the rate. Tier T0 to T3. 180 s after a 60 s warm-up. |

### 7.4 Measurements

| Group | Metric | How it is measured |
| --- | --- | --- |
| Detection | Recall per attack source, false positives per benign source-hour, precision, F1, AUROC across thresholds, time to detect. | Detector log against ground-truth labels from the generator. |
| Damage | Benign first-packet latency (p50, p95, p99), benign loss, Packet-In rate, control-channel bytes per second, flow-table occupancy. | Probe host; `tcpdump` on the control link; `ovs-ofctl` dumps. |
| Cost | Controller CPU and memory, per-Packet-In processing time, binding-table size. | `pidstat` and in-app timers. |

**Primary outcomes** (the three the paper will stand on): the evasion-region map; benign p95 latency inflation inside and outside it; recall at a false-positive rate of 0.1% or less.

**Logging for reproducibility.** Every run writes a configuration file with the seed, versions, topology, rates and tier, plus raw logs and a one-row summary. Without this, the results cannot be defended in review.

## 8. Evaluation protocol

Seven experiments, 2,520 runs in total, answer the four research questions, and E0 gates everything after it. If E0 cannot reproduce known behaviour (an undefended network saturating its control channel under a high-rate attack), nothing downstream is trustworthy.

| Exp. | Question | Varied | Outcome | Pass criterion | Runs |
| --- | --- | --- | --- | --- | --- |
| E0 | Does the testbed reproduce known behaviour? | B0 and B3 at 500 PPS | Channel utilisation, alarm | Control channel saturates under B0 and B3 alarms, as FloodDefender reports | 40 |
| E1 (RQ1) | Where do B1 and B3 stop firing, and what damage remains? | 7 attack rates plus a no-attack control, against B0, B1, B3 | Alarm rate and p95 latency inflation against attack rate | H1: a silent band with at least 20% p95 inflation | 480 |
| E2 (RQ2, RQ3) | How does each detector fare at each tier? | 4 tiers, 5 detectors (B0, B3, P0, P1, P2), 3 rates chosen from E1 | Recall at 0.1% false-positive rate; time to detect | H3: P0 and P1 drop at T1 and T2; P2 recovers T2 | 1,200 |
| E3 (RQ2) | What does identity checking cost benign users? | 4 churn intensities against B3, P0, P1, P2 | False positives per benign source-hour; benign sources blocked | Budget met, or the break-point intensity reported | 320 |
| E4 (RQ3) | Can a feedback-tuned attacker find the blind spot? | B3 and P2, 3 tuning budgets | Rate and burst found; damage reached for the budget | Reported as a curve; no fixed criterion | 120 |
| E5 (RQ4) | What does detection cost, and how does it scale? | 50, 100, 200, 500 hosts against B3, P1, P2 | Controller CPU and memory, per-Packet-In time | H4: roughly linear growth | 120 |
| E6 (RQ4) | Do findings hold elsewhere? | TP2 with app A2 against B3, P1, P2, 4 tiers | Same as E2 | Same ranking as E2, or the difference explained | 240 |

**Compute budget.** At 20 repeats per cell (10 in E5) the plan totals 2,520 runs. At 5 to 8 minutes per run, which covers a 60 s warm-up, 180 s of attack, cool-down and set-up, that is 210 to 336 hours, or about 9 to 14 days of continuous single-machine time. Run serially: parallel runs on one host contaminate the timing measurements.

**Statistics.**

- 20 repeats per cell, against the 10 attacks per setting FloodDefender reported. Seeds randomised and logged.
- Report means with 95% bootstrap confidence intervals. Compare detectors on paired runs (same seed and traffic) with the Wilcoxon signed-rank test, Holm-corrected across comparisons, and give effect sizes beside p-values.
- Calibrate thresholds only on training runs with their own seeds. Train and tune on T0, then evaluate on held-out seeds and on T1 to T3, so adaptation to the harder tiers is never leaked into tuning.
- A run is excluded only for a testbed fault (controller crash, host CPU saturation), under a rule written down in advance.

**Ablations and sensitivity.** Remove A, B or C in turn; weak against strong bindings; window lengths for C; threshold sweep to a full ROC curve; control-channel cap (10 against 100 Mbps); idle timeout (10 against 20 s).

**Before E1 starts,** write a one-page pre-registration: hypotheses H1 to H4, the three primary outcomes, all thresholds, the tests above and the exclusion rule. Send it to me and I will review it as a hostile reviewer would.

## 9. Threats to validity, timeline and hand-over

**Internal validity.**

- B1 to B3 are my re-implementations from the papers, and none of the originals has released code. Each design decision is logged, B3 is checked against FloodDefender's published behaviour in E0, and the code is released with the results so others can contest it.
- Controller CPU contention can masquerade as an attack effect. Runs are serial, the controller is pinned to its own cores, host load is recorded per run, and a run is excluded only under the rule fixed before E1.
- Mininet's loopback control channel hides saturation unless it is capped. E0 exists to verify that the cap produces the known saturation before anything else is measured.
- Thresholds tuned on the seeds they are then tested on would inflate every result. Calibration and test use separate seeds, and the held-out tiers are never used for tuning.

**Construct validity.**

- Benign first-packet latency measures what a user feels, but not flow-table exhaustion or data-plane loss. Controller CPU and Packet-In rate are recorded alongside to cover part of that gap.
- T0 to T3 are my model of an attacker, not an exhaustive adversary. The T3 search has a fixed tuning budget, so E4 gives a lower bound on what a determined attacker could find.
- Synthetic benign churn may understate real mobility. E3 therefore reports the intensity at which the false-positive budget breaks, rather than a single figure, so a reader can map it to their own network.

**External validity.**

- One controller (Ryu), one software switch (Open vSwitch) and emulation, not hardware. Hardware switches differ in Packet-In rate limits and table-miss handling. E6 varies topology and application, not controller or switch, and the write-up will say so.
- Two applications and two topologies support a claim about those, not about SDN in general.

**Statistical validity.**

- Twenty repeats give usable intervals but not power against small effects. Effect sizes are reported beside p-values, and Holm correction covers the comparison family.
- Hypotheses, outcomes and tests are fixed in the pre-registration, so a negative result is reported as a result.

**Timeline.** A proposal, not a commitment: twelve weeks on one dedicated machine, starting on a Monday. The 9 to 14 days of E1 to E6 compute fits weeks 8 to 10 only if the harness is fully automated and E0 has already frozen the settings, so a failed E0 delays everything after it.

&#91;embedded content: twelve-week plan · 5 phases, 1 gate\]

The pre-registration is frozen at the end of week 7, the experiments run in weeks 8 to 10, and weeks 11 and 12 go to analysis and writing.

**What to send back.** When the runs are done, the full write-up can be drafted from these:

- One CSV with a row per run: run id, experiment, detector, attacker tier, attack variant and rate, number of sources, topology, application, seed, repeat, and the outcomes (alarm, time to detect, recall, benign false-positive sources, benign sources blocked, first-packet latency p50, p95 and p99, Packet-In rate, controller CPU, binding-table size, excluded flag and reason).
- The configuration file for every experiment, the code commit, and the versions of Ryu, Python, Open vSwitch and Mininet.
- Raw controller logs for E0 and for every excluded run.
- The signed pre-registration and the E0 report with the frozen thresholds.

Figures are not needed from you; I will build them from the CSV. The write-up (introduction, method, results, discussion) is then checked claim by claim against the data and against the pre-registered plan.

## 10. References and reading status

Only three papers (FloodDefender, FloRa, MWD-CFM) were opened in full for this review (●). Everything else was read at abstract or snippet level (○), so every detail attributed to a ○ paper must be checked against the paper before it appears in an application, an email or the write-up. Venues and years are as the linked pages state them; author lists are left out here because I did not verify them, so take them from the papers when you cite.

The eleven works added in the second search round (Section 2.6) are not repeated in the table below; they carry the same ○ status and their links are in Section 2.6.

| Work | Venue | Link | Read |
| --- | --- | --- | --- |
| AVANT-GUARD | CCS 2013 | [PDF](https://people.engr.tamu.edu/guofei/paper/AvantGuard-CCS13.pdf) | ○ |
| Scotch | CoNEXT 2014 | [record](https://researchr.org/publication/WangGHLC14/bibtex) | ○ |
| FloodGuard | DSN 2015 | [PDF](https://people.engr.tamu.edu/guofei/paper/FloodGuard_DSN15.pdf) | ○ |
| LineSwitch | IEEE/ACM ToN 2017 | [PDF](https://www2.ee.washington.edu/research/nsl/papers/TON.pdf) | ○ |
| FloodDefender | IEEE/ACM ToN 2020 (INFOCOM 2017) | [PDF](https://www4.comp.polyu.edu.hk/~shanggao/publications/Detection_and_Mitigation_of_DoS_Attacks_in_Software_Defined_Networks.pdf) | ● |
| FloodShield | TrustCom 2018 | [PDF](https://zhangmenghao.github.io/papers/TrustCom2018-FloodShield.pdf) | ○ |
| DoSGuard | Sensors 2022 | [article](https://pmc.ncbi.nlm.nih.gov/articles/PMC8840592) | ○ |
| Shrew attack | SIGCOMM 2003 | [page](https://users.cs.northwestern.edu/~akuzma/rice/shrew/) | ○ |
| FloRa (LOFT) | arXiv, Oct 2024 | [arXiv](https://arxiv.org/html/2410.19832v1) | ● |
| MWD-CFM | IEEE ToN, vol. 34, 2026 | [PDF](https://cs.newpaltz.edu/~lik/publications/Dan-Tang-IEEE-ToN-2026.pdf) | ● |
| TASOS | Int. J. Inf. Secur. 2024 | [article](https://www.link.springer.com/article/10.1007/s10207-024-00897-x) | ○ |
| Low-rate DDoS in SDN, ML survey | Symmetry 2022 | [article](https://www.doi.org/10.3390/sym14081563) | ○ |
| AdaDoS | arXiv, Oct 2025 | [arXiv](https://arxiv.org/abs/2510.20566) | ○ |
| TopoGuard | NDSS 2015 | [PDF](https://people.engr.tamu.edu/guofei/paper/TopoGuard_NDSS15.pdf) | ○ |
| SPHINX | NDSS 2015 | [programme page](https://www.ndss-symposium.org/ndss2015/ndss-2015-programme/sphinx-detecting-security-attacks-software-defined-networks/) | ○ |
| Port Probing and Port Amnesia | DSN 2018 | [PDF](https://par.nsf.gov/servlets/purl/10065098) | ○ |
| SAVI-DHCP, RFC 7513 | IETF 2015 | [RFC](https://www.rfc-editor.org/rfc/rfc7513) | ○ |
| SDN-SAVI | SIGCOMM 2016 | [record](https://archive.cps-vo.org/node/35861) | ○ |
| Kitsune | NDSS 2018 | [arXiv](https://arxiv.org/abs/1802.09089) | ○ |
| Lucid | IEEE TNSM 2020 | [arXiv](https://arxiv.org/pdf/2002.04902) | ○ |
| Whisper | CCS 2021 | [arXiv](https://arxiv.org/abs/2106.14707) | ○ |
| Flow-Merge | IEEE DSC 2019 | [record](https://par.nsf.gov/biblio/10144826) | ○ |
| Hydra and Neptune | IEEE NFV-SDN 2019 | [wiki](https://github.com/sdshayward/AdversarialSDN-Hydra/wiki) | ○ |
| elShehaby and Matrawy | arXiv, rev. 2026 | [arXiv](https://arxiv.org/html/2306.05494v5) | ○ |
| Jaqen | USENIX Security 2021 | [page](https://www.usenix.org/conference/usenixsecurity21/presentation/liu-zaoxing) | ○ |
| SmartCookie | USENIX Security 2024 | [page](https://www.usenix.org/conference/usenixsecurity24/presentation/yoo) | ○ |
| InSDN | IEEE Access 2020 | [repository](https://researchrepository.ucd.ie/handle/10197/12615) | ○ |
| CIC-DDoS2019 | ICCST 2019 | [dataset page](https://www.unb.ca/cic/datasets/ddos-2019.html) | ○ |
| Kreutz et al., SDN survey | 2015 | [arXiv](https://arxiv.org/pdf/1406.0440) | ○ |
| Scott-Hayward et al., SDN security survey | 2016 | [PDF](https://pureadmin.qub.ac.uk/ws/files/16066743/SDN_Security_Survey_FinalFile.pdf) | ○ |
| Yan et al., SDN and DDoS survey | IEEE COMST 2016 | no link verified; locate it yourself | ○ |
| Your report: Detection of Low Rate SDN Aimed DoS Attacks | Sapienza University of Rome, 2022 (unpublished report) | your file | n/a |

**Before you cite anything from this list,** read the ○ papers that your claims rest on, starting with the reading order in Section 2. Check Section IX of FloodDefender yourself before you repeat my reading of it to a professor.

## 11. Preliminary results from the browser simulator

**These are not the real experiment.** Everything in this section comes from the reduced-order, stochastic simulator at the link above (a seeded, compressed stand-in for the Ryu/Mininet testbed), run headless in four sweeps with 6 to 8 repeats per cell — far fewer than the 20 the pre-registered protocol calls for. Treat every number here as a hypothesis to check with E0–E6, not as a finding to cite. I fixed one real defect in the simulator before running these: its control-channel and controller-CPU capacities were set so far above the attack-rate slider's range (5–500 pps) that saturation could never appear on screen at any setting, which silently defeated the whole point of the tool. Both caps are now scaled so the dynamic is visible within the slider range; the interface says plainly that this is a compressed, illustrative scale, not a literal bytes-to-packets conversion.

### 11.1 Where a rate-based detector goes blind (RQ1, a single source, constant rate)

| Detector | 5 pps | 10 pps | 20 pps | 50 pps | 100 pps | 200 pps | 500 pps |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B0 (none) | never | never | never | never | never | never | never |
| B1 (global rate) | never | never | never | never | never | **detects** | detects |
| B3 (frequency bins) | never | 38% of runs | **detects** | detects | detects | detects | detects |

Benign p95 latency inflation (undetected, B0) climbs smoothly from about −1% at 5 pps to 69% at 100 pps, then jumps sharply at 200 and 500 pps as aggregate traffic approaches the channel/CPU ceiling. B3 catches the attack by 20 pps and its response ladder visibly caps the damage from there (55% inflation at 100 pps under B3 versus 69% with no defence), but a single source below about 10 pps evades every detector here while doing very little visible damage on its own — consistent with the literature's point that a lone low-rate source is not the threat; distribution and flow-table exhaustion are (Section 11.3 below).

### 11.2 Identity checks against the four tiers (RQ2/RQ3, 100 pps, one source)

| Detector | T0 naive | T1 primed | T2 compromised host | T3 adaptive |
| --- | --- | --- | --- | --- |
| B3 (rate/frequency) | detects | detects | detects | detects |
| P0 (any binding counts) | detects | **0% detected** | **0% detected** | **0% detected** |
| P1 (strong binding required) | detects | **0% detected** | 0% detected | 0% detected |
| P2 (A + B + C) | detects | detects | **0% detected** | 0% detected (score 0.925 of 1.0) |

Two results here matter more than the rest of the table:

- **P0 fails exactly as predicted** — one ARP packet (T1) or a genuine compromised identity (T2) defeats it completely. This is the weakness the whole project is built on, and the simulator reproduces it cleanly.
- **P1 does not yet catch T1, and P2 does not yet catch T2, under the default equal-weight threshold.** A weak (ARP-only) binding currently earns half credit (A = 0.5), which alone never crosses the fusion threshold of 1.0, so "require a strong binding" does not by itself stop a primed spoofer in this run. P2 recovers T1 by combining that half credit with the behavioural term, but its behavioural score here depends only on rate and pattern — nothing that actually distinguishes a compromised host's traffic from a benign one — so it cannot pull T2 over the threshold (score stuck at 0.625) and only narrowly misses T3 (0.925). **This directly contradicts the optimistic half of H3 ("adding behavioural evidence restores detection at T2") as currently calibrated**, and says plainly that the real Check C's entropy and inter-arrival features (Section 6), not just a rate/pattern proxy, are what the T2 result will actually turn on. Calibrate the threshold and the weights against real data in E0 before trusting either direction.

### 11.3 Distributing the same total rate across more sources (RQ3, 100 pps total)

| Pattern | k=1 | k=4 | k=16 |
| --- | --- | --- | --- |
| B3, constant | detects | detects | **evades (0%)** |
| B3, periodic (LOFT-style) | detects | detects | detects |

Splitting a constant-rate attack across 16 sources takes each source under B3's 10 pps floor and defeats it completely — the exact distributed-evasion effect Section 5's tier variants are meant to probe. A periodic, LOFT-style re-trigger pattern is caught regardless of how many sources share it, but causes very little simulated latency damage (2–5% inflation) at any k. That low number is a limitation of the simulator, not a finding: **it does not model flow-table (TCAM) occupancy at all**, and the real damage from this attack family in the literature (FloRa, LOFT, ALFO) is table exhaustion, not channel or CPU load. Read the periodic row as "detected, damage not modelled," not as "detected, harmless."

A separate modelling caveat surfaced in this sweep: the latency model's queueing term is a simple M/M/1-style formula that diverges as utilisation nears its cap. Once aggregate traffic (or a burst's instantaneous peak) gets close to that ceiling — seen at 500 pps in 11.1 and during the burst pattern at k=4/16 — the percentage-inflation figure becomes very large and unstable between runs. Read those cases as "the model destabilises," not as a literal multiple of baseline latency.

### 11.4 False alerts from benign host churn (RQ2, no attacker present)

| Detector | 0/hr | 4/hr | 10/hr | 25/hr | 50/hr |
| --- | --- | --- | --- | --- | --- |
| B3 | 0 | 0 | 0 | 0 | 0 |
| P0 / P1 / P2 (identical) | 0 | 0 | \~0.2 | \~0.4 | \~0.2 |

Figures are false alerts per benign source-hour. B3 never false-alerts from churn, since it never looks at identity or location — a clean, expected result. P0, P1 and P2 share identical numbers here because all three use the same location (Check B) logic, and a valid identity never offsets a location-based alarm in the current fusion rule; that is a design property worth naming explicitly, not an error. The headline number — roughly 0.2 to 0.4 false alerts per benign source-hour at realistic churn — is two to three orders of magnitude above the proposed budget of at most 0.1% (0.001) per benign source-hour in Section 6. **Treat this as a warning sign, not a point estimate**: it rests on fewer than one churn event per run on average in a 90-second simulated run, so the true rate could be much higher or lower. It is exactly the question the real E3 experiment exists to answer properly, and it argues for checking the "legitimate migration" grace window (how long after a PORT\_DOWN a move is still accepted) before assuming the budget is achievable.

## 12. Discussion (preliminary, simulator-only)

Read against the four hypotheses in Section 4:

- **H1** (a silent-but-damaging band exists): supported qualitatively for a single source — B3 is blind below about 10 pps, and damage there is small but non-zero. The more important version of H1, a band that is both silent and seriously damaging, only shows up here once distribution or table exhaustion is in play, neither of which this simulator fully captures (11.3).
- **H2** (identity checks give high recall against spoofed sources, bounded false positives under churn): the recall half held for the simplest case (T0) but not for T1 under default weights (11.2), and the false-positive half is the most concerning result in this whole run — churn-driven false alerts look like they could blow through the proposed budget by two to three orders of magnitude (11.4), though on very little data.
- **H3** (identity checks fail at T1/T2; behavioural evidence restores T2): the first half held. The second half did not hold here — P2's behavioural term, as simplified in the simulator, could not recover T2 or T3 under the default threshold. This is the clearest actionable finding of the whole exercise: before claiming the full design (A+B+C) beats a compromised host, the real Check C needs its entropy and inter-arrival features, calibrated on real training traffic, not a rate/pattern stand-in.
- **H4** (overhead and compositionality): not exercised in this round of sweeps; the simulator does not model controller memory or binding-table size, only CPU and channel pps.

**What this changes about the plan.** Nothing in Sections 4–9 needs to be rewritten — the pre-registration, the threshold-calibration step in E0, and the explicit "all values are proposals" language already anticipated exactly this kind of miscalibration. What these runs add is a short, concrete pre-E0 checklist: (1) verify whether a weak binding should count for more than half credit, or the fusion threshold should be lower, so P1 has a chance of catching T1 at all; (2) do not expect the current three-feature sketch of Check C to catch a compromised host — build and test the fuller feature set from Section 6 before claiming H3's second half; (3) measure the real false-positive rate under churn early and specifically, since the preliminary number here is far outside budget; (4) add flow-table occupancy as a tracked outcome from the first real run, since it is likely where the periodic/LOFT-style attacker actually does its damage, not in channel latency.

The sweep CSVs and the headless Python model that produced them are saved alongside the controller code, not in this doc; ask if you want them sent over.
