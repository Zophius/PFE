import os
import numpy as np
from stable_baselines3 import PPO
from stable_baselines3.common.env_util import make_vec_env
from stable_baselines3.common.callbacks import BaseCallback, EvalCallback, StopTrainingOnRewardThreshold
from red_env import RedAgentEnv, STAGE_EASY, STAGE_MEDIUM, STAGE_HARD, STAGE_EXPERT

G    = '\033[92m'
Y    = '\033[93m'
R    = '\033[91m'
B    = '\033[94m'
C    = '\033[96m'
W    = '\033[0m'
BOLD = '\033[1m'

TARGET_IP       = "192.168.56.107"
DICTIONARY_PATH = os.environ.get("WORDLIST_PATH", "/home/vold/Desktop/meow.txt")

LOG_DIR   = "./logs/"
MODEL_DIR = "./models/"
os.makedirs(LOG_DIR,   exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

# Curriculum thresholds — advance stage when eval reward exceeds these values
STAGE_1_THRESHOLD        = 250.0
STAGE_2_THRESHOLD        = 180.0
STAGE_3_THRESHOLD        = 230.0
STAGE_EXPERT_STOP_REWARD = 280.0
MIN_EVALS_PER_STAGE      = 10

ACTION_NAMES = {
    0: "nmap_stealth", 1: "nmap_aggr",     2: "smb_stealth",
    3: "smb_bal",      4: "smb_aggr",      5: "dirb",
    6: "ssh_brute",    7: "ftp_brute",     8: "telnet_brute",
    9: "searchsploit", 10: "metasploit",   11: "retreat",
    12: "evasion",     13: "nmap_udp",     14: "smtp_enum",
}


class EpisodeMetricsCallback(BaseCallback):
    """Logs per-episode kill-chain and action distribution to TensorBoard."""

    def __init__(self, verbose=0):
        super().__init__(verbose)
        self._episode_actions  = []
        self._episode_step     = 0
        self._kill_chain_done  = False

    def _on_step(self) -> bool:
        action = int(self.locals["actions"][0])
        self._episode_actions.append(action)
        self._episode_step += 1

        done = self.locals["dones"][0]
        info = self.locals["infos"][0]

        if info.get("kill_chain_complete", False):
            self._kill_chain_done = True

        if done:
            self.logger.record("episode/kill_chain_complete", int(self._kill_chain_done))
            steps = self._episode_step if self._kill_chain_done else self.training_env.get_attr("max_steps")[0]
            self.logger.record("episode/steps_to_completion", steps)

            counts = np.bincount(self._episode_actions, minlength=len(ACTION_NAMES))
            for action_id, name in ACTION_NAMES.items():
                self.logger.record(f"actions/{name}", int(counts[action_id]))

            stage = self.training_env.get_attr("curriculum_stage")[0]
            self.logger.record("curriculum/stage", stage)

            self._episode_actions  = []
            self._episode_step     = 0
            self._kill_chain_done  = False

        return True


class CurriculumCallback(EvalCallback):
    """Advances curriculum stage when eval reward crosses the per-stage threshold."""

    def __init__(self, training_envs, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.training_envs     = training_envs
        self.current_stage     = STAGE_EASY
        self._stage_eval_count = 0

    def _on_step(self) -> bool:
        super()._on_step()

        mean_reward = getattr(self, "last_mean_reward", -np.inf)
        if self.eval_freq > 0 and self.n_calls % self.eval_freq == 0:
            self._stage_eval_count += 1

        if self._stage_eval_count < MIN_EVALS_PER_STAGE:
            return True

        if self.current_stage == STAGE_EASY and mean_reward >= STAGE_1_THRESHOLD:
            self._advance_stage(STAGE_MEDIUM, mean_reward)
        elif self.current_stage == STAGE_MEDIUM and mean_reward >= STAGE_2_THRESHOLD:
            self._advance_stage(STAGE_HARD, mean_reward)
        elif self.current_stage == STAGE_HARD and mean_reward >= STAGE_3_THRESHOLD:
            self._advance_stage(STAGE_EXPERT, mean_reward)
        elif self.current_stage == STAGE_EXPERT and mean_reward >= STAGE_EXPERT_STOP_REWARD:
            print(f"\n[{Y}CURRICULUM{W}] Niveau EXPERT résolu (récompense={mean_reward:.1f}) — arrêt.")
            return False

        return True

    def _advance_stage(self, new_stage, trigger_reward):
        stage_labels = {STAGE_EASY: "FACILE", STAGE_MEDIUM: "MOYEN", STAGE_HARD: "DIFFICILE", STAGE_EXPERT: "EXPERT"}
        print(f"\n{C}{'─'*80}{W}")
        print(f"  [{Y}CURRICULUM{W}] Avancement de niveau : "
              f"{stage_labels[self.current_stage]} → {stage_labels[new_stage]}")
        print(f"  Récompense déclencheur : {trigger_reward:.1f}")
        print(f"{C}{'─'*80}{W}\n")

        self.current_stage     = new_stage
        self._stage_eval_count = 0
        self.last_mean_reward  = -np.inf
        self.best_mean_reward  = -np.inf

        for venv in self.training_envs:
            venv.env_method("__setattr__", "curriculum_stage", new_stage)

        if hasattr(self, "eval_env") and self.eval_env:
            self.eval_env.env_method("__setattr__", "curriculum_stage", new_stage)


def main():
    print(f"[{B}*{W}] Initialisation de l'entraînement Curriculum — cible: {TARGET_IP}")
    print(f"[{B}*{W}] Niveaux: FACILE → MOYEN → DIFFICILE → EXPERT")
    print(f"[{B}*{W}] Seuils: Niv 1 → 2 @ {STAGE_1_THRESHOLD}  |  Niv 2 → 3 @ {STAGE_2_THRESHOLD} | Niv3→4 @ {STAGE_3_THRESHOLD}\n")

    env_fn = lambda: RedAgentEnv(
        target_ip=TARGET_IP,
        wordlist_path=DICTIONARY_PATH,
        training_mode=True,
        deterministic_mock=False,
        curriculum_stage=STAGE_EASY,
    )
    env = make_vec_env(env_fn, n_envs=1)

    eval_env_fn = lambda: RedAgentEnv(
        target_ip=TARGET_IP,
        wordlist_path=DICTIONARY_PATH,
        training_mode=True,
        deterministic_mock=False,
        curriculum_stage=STAGE_EASY,
    )
    eval_env = make_vec_env(eval_env_fn, n_envs=1)

    curriculum_callback = CurriculumCallback(
        training_envs=[env],
        eval_env=eval_env,
        callback_on_new_best=None,
        eval_freq=500,
        best_model_save_path=MODEL_DIR,
        verbose=1,
    )

    metrics_callback = EpisodeMetricsCallback(verbose=0)

    print(f"[{B}*{W}] Construction de l'agent PPO avec MultiInputPolicy...")
    model = PPO(
        "MultiInputPolicy",
        env,
        verbose=1,
        tensorboard_log=LOG_DIR,
        n_steps=512,
        batch_size=64,
        n_epochs=10,
        learning_rate=3e-4,
        ent_coef=0.01,
        clip_range=0.2,
    )

    print(f"\n{C}{'─'*80}{W}")
    print(f"[{B}*{W}] Démarrage de la boucle d'entraînement (500,000 étapes)...")
    print(f"    Moniteur en direct: tensorboard --logdir ./logs/")
    print(f"{C}{'─'*80}{W}\n")

    try:
        model.learn(
            total_timesteps=500_000,
            callback=[curriculum_callback, metrics_callback],
        )
    except KeyboardInterrupt:
        print(f"\n[{R}!{W}] Entraînement interrompu — sauvegarde du checkpoint...")
        model.save(os.path.join(MODEL_DIR, "interrupted_ppo_red_agent"))
        print(f"[{G}+{W}] Checkpoint sauvegardé.")
        return

    print(f"\n[{G}✅ SUCCÈS{W}] Entraînement terminé !")

    final_path = os.path.join(MODEL_DIR, "final_ppo_red_agent")
    model.save(final_path)
    print(f"[{B}*{W}] Modèle final → {final_path}.zip")
    print(f"[{B}i{W}] tensorboard --logdir ./logs/")


if __name__ == "__main__":
    main()
