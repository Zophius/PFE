import pytest
import numpy as np
from red_env import RedAgentEnv

@pytest.fixture
def env():
    """Fixture to provide a fresh environment before each test."""
    test_env = RedAgentEnv(target_ip="192.168.1.100", wordlist_path="/fake/path/wordlist.txt", training_mode=True, deterministic_mock=True)
    test_env.reset()
    return test_env

def test_environment_initialization(env):
    """Test that the environment starts clean and conforms to limits."""
    assert env.step_count == 0
    assert env.max_steps == 25
    assert len(env.discovered_ports) == 0
    obs = env._obs()
    assert np.array_equal(obs["phase_flags"], np.zeros(14, dtype=np.int8))
    assert np.array_equal(obs["service_flags"], np.zeros(7, dtype=np.int8))
    assert np.array_equal(obs["success_flags"], np.zeros(10, dtype=np.int8))

def test_penalties_before_scanning(env):
    """Test that exploiting before scanning yields penalties and no state change."""
    # Action 2 (SMB Stealth), 5 (Dirb), 6 (SSH Brute), 11 (Searchsploit), 12 (Metasploit)
    for action in [2, 5, 6, 11, 12]:
        obs, reward, terminated, truncated, info = env.step(action)
        # Expected reward: Negative due to violation of sequential pipeline
        assert reward < 0
        # State should remain frozen
        assert np.array_equal(obs["phase_flags"], np.zeros(14, dtype=np.int8))

def test_successful_scan_state_changes(env):
    """Test that a network scan updates state appropriately in training mode."""
    # Take Action 0 (Nmap Stealth Scan)
    obs, reward, terminated, truncated, info = env.step(0)
    
    # Expected reward: -1 (base) + 15 (discovered ports reward) = 14
    assert reward == 14
    assert obs["phase_flags"][0] == 1 # Scan marked complete
    
    # Deterministic mock sets everything to True
    assert obs["service_flags"][0] == 1 # FTP 
    assert obs["service_flags"][1] == 1 # SSH 
    assert obs["service_flags"][2] == 1 # Http 
    assert obs["service_flags"][3] == 1 # MySQL
    assert obs["service_flags"][4] == 1 # Postgres
    assert obs["service_flags"][5] == 1 # Telnet
    assert obs["service_flags"][6] == 1 # SMB
    
    assert len(env.discovered_ports) == 7

def test_penalty_for_repeated_actions(env):
    """Test that iterating identical actions severely penalizes the agent."""
    env.step(0) # First scan
    
    # Second scan
    obs, reward, terminated, truncated, info = env.step(0)
    
    # Expected reward: -1 (base) - 10 (repeated penalty) = -11
    assert reward == -11

def test_ultimate_kill_chain(env):
    """Test the ultimate kill chain where Metasploit achieves a shell and persistence."""
    
    # Setup State Machine artificially
    env.phase_flags[0] = 1 # Scan complete
    env.phase_flags[11] = 1 # Searchsploit complete
    env.success_flags[0] = 1 # CVE found
    
    # Action 12: Metasploit Exploitation
    obs, reward, terminated, truncated, info = env.step(12)
    
    # Base -1, Win +200 = 199
    assert reward == 199 
    assert obs["phase_flags"][12] == 1 # MSF flag
    assert terminated is True # Agent reached the absolute goal
    assert "KILL CHAIN" in info["msg"]
