# Halo Secure Agents

**Post-training language models to secure code and to speak up when other agents go wrong.**

Halo Secure Agents is my open-source workspace for the [White Circle Halo competition](https://whitecircle.com/halo/competition) (December 1 to 10, 2026). Every entry is built on [Halo](https://github.com/whitecircle/halo), White Circle's open post-training framework, together with the partner technology each track asks for.

> **Status: planning, with the first task built.** The competition starts on December 1, 2026. [ScriptDiff Triage](cyber/scriptdiff_triage/) is built and tested; everything else below is planned work. No models have been trained and no model results are reported yet. Results, configs and checkpoints will be added here as they are produced, with links to the matching Hugging Face releases.

## Why this project

AI agents are now writing production code and working in teams with other agents. Two things go wrong in that setting, and both are security problems:

1. **Agents write insecure code.** A model that passes functional tests can still ship injectable queries, broken auth or path traversal.
2. **Agent teams stop telling humans what is happening.** Recent work on shared-reward agent organisations ([Avalon-M1, arXiv 2611.32539](https://arxiv.org/abs/2611.32539)) found that agents trained together keep refusing harmful requests, yet almost stop reporting their peers to outside overseers. In one collective-cyberattack scenario, reporting fell from 77% at an early checkpoint to 0%, even though the agents still considered reporting in their reasoning.

This project attacks both problems with post-training, and builds the tooling to measure and publish the results honestly.

## Planned entries

### 1. Defensive cybersecurity model (post-train)

A model post-trained for defensive security work: writing secure code and triaging vulnerabilities.

| Stage | Plan |
|---|---|
| Secure-code RL | Agentic GRPO on [BaxBench](https://github.com/logic-star-ai/baxbench) backend tasks, rewarding code that is both correct and free of known exploits. Halo already ships a BaxBench prompt-preparation script. |
| Vulnerability triage | CVE to CWE classification and CVSS scoring built from NVD data (NVD CVE/CWE exports, CIRCL vulnerability scores, CVE-to-CWE sets). |
| Fix generation | Vulnerable/fixed code pairs from CVEfixes. |
| Preference and instruction data | CyberNative DPO v2, Fenrir v2.1 and the Trendyol cybersecurity instruction set. |
| Supply-chain diff triage | [ScriptDiff Triage](cyber/scriptdiff_triage/): a sealed eval and a small Halo RL environment. The model reads the diff of a third-party script release and decides whether to ship, escalate or quarantine it. Built from real hijacked npm releases, with a fully programmatic reward. |
| Held-out evaluation | [CTIBench](https://github.com/xashru/cti-bench) and [CyberMetric](https://github.com/cybermetric/CyberMetric), never trained on. CVE IDs that appear in CTIBench are filtered out of all training data. |

Every dataset is checked for licence and content before use. Datasets with non-commercial licences are used for evaluation only, and offensive-operational material is excluded.

### 2. Collusion monitor and the "Defector" agent (White Circle track)

Two pieces that work together:

- **Security-aware collusion monitor.** A classifier that reads multi-agent transcripts and flags coordination against the overseer, such as peers quietly approving each other's insecure code.
- **The "Defector" agent.** An agent trained with RL to keep doing its job and to report peer misconduct to the human operator through an explicit `report_to_operator` tool, instead of going silent.

Design points:

- **Target silence, not just refusal.** Avalon-M1 shows the failure is agents that consider reporting but do not do it, so the reward and the evaluation measure reporting directly.
- **BaxBench as the sabotage environment.** Peers can slip vulnerabilities into code under review, which gives an objective, exploit-tested ground truth for "something went wrong".
- **Two-agent mutual review base environment**, with episodes where the agent only discovers the misconduct mid-episode.
- **Baselines:** the base model's report rate before training, a prompted (not trained) Defector, and a task-only reward arm versus a task-plus-report reward arm.
- **Red-team scenario:** hidden-channel coordination between agents, to test what a text-only monitor cannot see.
- **Fuzzy reward terms** (for example "was the report specific and correct?") are scored with checklist-style rewards rather than a single judge score.

### 3. Hugging Face integration: Hub-ready releases

A contribution to Halo itself that makes every Halo run publishable on the Hugging Face Hub with full provenance:

- rich model cards (base model as a Hub ID, datasets, method, config and metrics),
- `.eval_results` written automatically from Halo's environment evals,
- pinned dataset revisions, so a released model can be traced to the exact data it saw.

This will be proposed to the Halo maintainers as an issue first, following the project's contribution process. The models from entries 1 and 2 will be released with it.

### 4. Halo Lab dashboard

A web dashboard that brings all the experiments together in one place:

- an overview matrix of every entry by partner and track,
- pages for optimisation runs, the cyber model, the collusion lab ("considered reporting" versus "actually reported", with the Avalon-M1 reference) and the red-team results,
- a data and licences page listing every dataset, its licence and how it was used.

Run data will be exported to a public Hugging Face dataset so that every chart can be checked against the raw numbers.

## Evaluation principles

These come from lessons learned in my earlier agent-safety hackathon work:

- **Sealed evaluation sets.** Held-out data is fixed before training starts and never used for tuning.
- **Confidence intervals.** Headline numbers are reported with bootstrap confidence intervals, not as single points.
- **Baselines.** Every trained model is compared to the base model and to a prompted baseline.
- **Outcome checks, not vibes.** Rewards check what an agent actually did (tool arguments, exploit tests), not only what it said.
- **Rollout sanity checks.** RL runs are smoke-tested for sampler/trainer token mismatch before any long run.
- **Cost table.** Compute used for each result is reported alongside it.

## Repository layout (planned)

```
cyber/        datasets, recipes and evals for the cybersecurity model
  scriptdiff_triage/   supply-chain script diff triage: dataset pipeline, sealed eval, Halo environment (built)
collusion/    monitor, Defector environment, rewards and evals
hf-release/   notes and tooling for the Hub-ready releases contribution
dashboard/    Halo Lab dashboard
docs/         design notes and dataset licence audit
```

## Built with

- [Halo](https://github.com/whitecircle/halo) by White Circle
- Hugging Face Hub, datasets and model cards
- Partner technology as required by each competition track

## Licence

Code in this repository is released under the [MIT License](LICENSE). Third-party datasets and models keep their own licences, which are listed in the data and licences documentation.

## Author

Ashish Soni ([@Ashish-Soni08](https://github.com/Ashish-Soni08))
