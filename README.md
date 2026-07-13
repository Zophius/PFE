# PFE: Autonomous Cybersecurity Red-Blue Team Simulation

This project implements an intelligent red-blue team simulation system using machine learning (PPO) for autonomous adversarial attack planning and anomaly detection for network defense.

## Project Overview

**PFE** combines defensive (Blue Team) and offensive (Red Team) cybersecurity agents:

- **Blue Team**: Network traffic analysis, anomaly detection, correlation engine, and intrusion prevention system
- **Red Team**: Reinforcement learning-based adversarial attack planner with multi-stage exploitation strategies

## Features

### Blue Team (Defense)
- **Multi-Protocol Analyzers**: SSH, HTTP, FTP, and SMB traffic analysis
- **ML-based Anomaly Detection**: Isolation Forest model trained on network flows
- **Correlation Engine**: Correlates security events from multiple sources
- **IPS Engine**: Intrusion Prevention System with real-time alerting
- **Web Dashboard**: Real-time monitoring and statistics via Flask + Socket.IO
- **Event Logging & Database**: Persistent storage of security events

### Red Team (Offense)
- **PPO-based Attack Agent**: Reinforcement learning model for autonomous attack planning
- **Multi-stage Reconnaissance**: Nmap stealth/aggressive scans, UDP scanning, service enumeration
- **Credential Attacks**: SSH, FTP, Telnet, SMTP brute-force via Hydra
- **Exploitation**: SMB enumeration, directory brute-forcing, CVE verification
- **Evasion Strategies**: IDS/IPS evasion techniques
- **Baseline Comparison**: Comparative analysis with random and rule-based agents

## Project Structure

```
PFE/
├── Blue/                      # Defensive team components
│   ├── blue_server.py         # Flask server + Socket.IO dashboard
│   ├── ssh_analyzer.py        # SSH traffic analysis
│   ├── http_analyzer.py       # HTTP traffic analysis
│   ├── ftp_analyzer.py        # FTP traffic analysis
│   ├── correlation_eng.py     # Event correlation engine
│   ├── ips.py                 # Intrusion Prevention System
│   ├── feature_extractor.py   # Network feature extraction
│   ├── database.py            # Event logging & storage
│   ├── ml_sender.py           # ML model scoring interface
│   ├── live_scorer.py         # Real-time anomaly scoring
│   ├── pcap_receiver.py       # PCAP file handling
│   ├── dashboard.html         # Web UI
│   ├── validate.py            # Model validation utilities
│   ├── isolation_forest_model.pkl  # Trained ML model
│   ├── scaler.pkl             # Feature scaler
│   ├── flows_clean.csv        # Training data
│   ├── config.py              # Configuration
│   └── static/                # Frontend assets
│
├── Red/                       # Offensive team components
│   ├── red_env.py             # Gymnasium environment for RL agent
│   ├── train_red_agent.py     # PPO training script
│   ├── deploy_red_agent.py    # Agent deployment
│   ├── attack_planner.py      # Attack planning logic
│   ├── reconnaissance.py      # General reconnaissance
│   ├── nmap_deep.py           # Stealthy Nmap scanning
│   ├── nmap_udp.py            # UDP scanning
│   ├── smb_enumerate.py       # SMB enumeration
│   ├── ssh_analyzer.py        # SSH analysis (note: different from Blue)
│   ├── ftp_analyzer.py        # FTP analysis (note: different from Blue)
│   ├── smtp_enum.py           # SMTP enumeration
│   ├── directory_best.py      # Directory brute-forcing (dirb)
│   ├── hydra_attack.py        # Hydra brute-force wrapper
│   ├── exploits.py            # Exploitation utilities
│   ├── evasion.py             # IDS/IPS evasion
│   ├── version_merger.py      # Version detection fusion
│   ├── passive.py             # Passive reconnaissance
│   ├── persist_advanced.py    # Persistence mechanisms
│   ├── baseline_comparison.py # Baseline agent comparison
│   ├── test_red_env.py        # Environment testing
│   ├── models/                # Trained RL models
│   │   ├── best_model.zip
│   │   └── final_ppo_red_agent.zip
│   └── logs/                  # TensorBoard logs
│       ├── PPO_1/
│       ├── PPO_2/
│       └── PPO_3/
│
├── requirements.txt           # Python dependencies
└── README.md                  # This file
```

## Installation

### Prerequisites
- Python 3.8+
- Network access (for some scanning tools)

### Setup

1. Clone the repository:
```bash
git clone https://github.com/Zophius/PFE.git
cd PFE
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Install system dependencies (if needed):
```bash
# Ubuntu/Debian
sudo apt-get install nmap hydra

# macOS
brew install nmap hydra
```

## Usage

### Blue Team (Defense)

Run the defensive server and dashboard:
```bash
cd Blue
python blue_server.py
```

Access the dashboard at `http://localhost:5000`

The server will:
- Listen for network traffic on port 5000
- Provide real-time anomaly detection
- Display security events and alerts via web interface

### Red Team (Offense)

#### Training the PPO Agent
```bash
cd Red
python train_red_agent.py
```

#### Deploying a Pre-trained Agent
```bash
cd Red
python deploy_red_agent.py
```

#### Running a Single Attack
```bash
cd Red
python attack_planner.py
```

#### Comparing Attack Strategies
```bash
cd Red
python baseline_comparison.py
```

## Configuration

Key configuration files:
- `Blue/config.py` - Blue team settings
- `Red/red_env.py` - RL environment parameters

## Dependencies

See `requirements.txt` for full list. Key packages:
- **ML/RL**: scikit-learn, stable-baselines3, gymnasium, TensorFlow
- **Network**: scapy, pymetasploit3
- **Web**: flask, flask-socketio
- **Data**: pandas, numpy, joblib

## Machine Learning Models

### Blue Team Model
- **Type**: Isolation Forest (Scikit-learn)
- **Input**: Network flow features (30+ dimensions)
- **Output**: Anomaly score [0, 1]
- **Training Data**: `flows_clean.csv`

### Red Team Model
- **Type**: PPO (Proximal Policy Optimization)
- **Framework**: Stable-baselines3
- **Environment**: Custom Gymnasium environment
- **Observation Space**: Phase flags, service flags, success flags, scan counts
- **Action Space**: 15 actions (reconnaissance, exploitation, evasion, retreat)
- **Training Stages**: Easy, Medium, Hard, Expert

## Performance

- **Blue Team**: Anomaly detection with configurable sensitivity
- **Red Team**: Multi-stage attack planning with 15+ action types and progressive difficulty levels

## Future Improvements

- [ ] Real network integration
- [ ] Additional attack vectors
- [ ] Improved evasion techniques
- [ ] Distributed simulation
- [ ] Advanced correlation rules
- [ ] Multi-agent coordination

## License

[Specify your license here]

## Contact

For questions or collaboration, reach out to the project maintainer.

---

**Note**: This is a research project for cybersecurity education and authorized penetration testing. Unauthorized access to computer systems is illegal.
