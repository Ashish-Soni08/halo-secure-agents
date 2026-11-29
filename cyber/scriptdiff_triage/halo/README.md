# Running ScriptDiff Triage on Halo

This folder holds what [Halo](https://github.com/whitecircle/halo) needs to train and evaluate on the task:

| File | What it is |
| --- | --- |
| `register_scriptdiff_triage.patch` | One import added to Halo's environment registry, so `environment_type: scriptdiff_triage` resolves. |
| `configs/gptoss-20b-scriptdiff-triage-lora.yaml` | Async GRPO with environments, gpt-oss-20b, LoRA. |
| `configs/gemma4-26b-a4b-scriptdiff-triage-lora.yaml` | The same recipe for Gemma 4 26B-A4B. |

The environment itself is `scriptdiff_triage.halo_env.ScriptDiffTriageEnvironment` in this package. It subclasses
Halo's `NativeToolUseEnvironment` and imports nothing from Halo's training stack, so it can be tested on a CPU.

## Status

Checked on CPU against Halo commit `328d1a5`:

- the patch applies cleanly and the registry builds the environment by name,
- the environment's 12 tests pass against Halo's real classes (`tests/test_halo_env.py`),
- both YAML files parse through Halo's `HaloArgumentParser`.

**Not yet run on a GPU.** The two recipes are adapted from Halo's code-contests LoRA recipes for the same models and
have not produced a training run. Treat every number in them (batch sizes, token budgets, learning rate, step count)
as a starting point.

## Set up

Inside the Halo container, with this repository checked out beside Halo:

```bash
# 1. Register the environment type (one import line in halo/environments/registry.py).
cd /workspace/halo
git apply /workspace/halo-secure-agents/cyber/scriptdiff_triage/halo/register_scriptdiff_triage.patch

# 2. Make the package importable. Its core has no dependencies beyond the standard library.
export PYTHONPATH=/workspace/halo-secure-agents/cyber/scriptdiff_triage/src:$PYTHONPATH

# 3. Write the rows Halo reads (prompt, answer, item_id and the slice tags).
cd /workspace/halo-secure-agents/cyber/scriptdiff_triage
scriptdiff export --data /data/scriptdiff --format halo --out /data/scriptdiff/halo --splits train dev eval
```

The patch is the smallest change that works without an upstream pull request. Halo accepts pull requests only for
issues a maintainer has approved, so nothing here is proposed upstream yet.

## Reward

Halo receives the task reward in two parts, so its logs keep the cost of mistakes apart from the grade:

- `reward/objective` is the non-negative part of the reward, in `[0, 1]`.
- `reward/triage_penalty` is the negative part: a missed malicious diff, a false quarantine or a needless escalation.

Their sum is the reward in `scriptdiff_triage.reward`. The environment also reports `verdict_correct`,
`malicious_missed`, `false_quarantine`, `answer_parsed` and one `term_<name>` metric per reward term, sliced by source,
size, opacity, surface and gold verdict.

## Train

Serve the model on Halo's rollout image first; each recipe's header lists the serve flags and the multi-GPU
`torchrun` line it was adapted from. The short form is:

```bash
halo launch grpo/environmental \
    /workspace/halo-secure-agents/cyber/scriptdiff_triage/halo/configs/gptoss-20b-scriptdiff-triage-lora.yaml
```

Do a smoke run before spending credits: add `--max_steps=2 --num_generations=2` and check that `reward/objective`
is logged and that the share of parsed answers is above zero. A share of zero means the served chat template or the
token budget is cutting the JSON answer off.

## Tool mode

By default an episode is one answer turn over the shortened diff. With `hunk_store` set in `environment_kwargs` to the
`hunks/` directory that `scriptdiff assemble` writes, the model also gets `view_hunk(hunk_id, start)`, which returns
60 lines of a stored hunk, up to three calls per episode. In tool mode the evidence label covers every injected hunk
the diff lists, including the ones too long to show in full.

The hunk store holds complete hunks of real malicious releases with their attacker hosts rewritten to reserved
names. Keep it on the training machine. It is not part of the planned Hugging Face release.

## Evaluate through Halo

```bash
halo run eval-env --env_type scriptdiff_triage \
    --dataset /data/scriptdiff/halo/eval.jsonl \
    --context_fields item_id source size_bucket opacity surface \
    --base_url http://localhost:8000/v1 --model <served-model-name> \
    --num_examples 0 --max_tokens 6144
```

This reports the environment's reward and solve rate. The numbers to publish come from `scriptdiff evaluate`, which
checks the split against the committed manifest first and adds the class metrics, the false-quarantine operating point
and bootstrap intervals. See the package README.

## Other model families

Halo has online RL recipes for gpt-oss and Gemma 4 only. For other families, train offline on the exported views:

```bash
scriptdiff export --data /data/scriptdiff --format sft --out /data/scriptdiff/sft   # chat rows with gold answers
scriptdiff export --data /data/scriptdiff --format dpo --out /data/scriptdiff/dpo   # gold answer against the costly mistake
```
