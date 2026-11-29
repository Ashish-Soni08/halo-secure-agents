# Publishing to the Hugging Face Hub

**Not published yet, on purpose.** These steps are for the competition's submission period (December 1 to 10, 2026).
Nothing in this folder uploads anything by itself.

## What goes in the dataset repository

```
README.md        this folder's README.md (the dataset card)
LICENSE.md       this folder's LICENSE.md
eval.yaml        this folder's eval.yaml (benchmark registration)
manifest.json    ../data/manifest.json
campaigns.json   ../data/campaigns.json
data/train.jsonl  data/dev.jsonl  data/eval.jsonl     the built split files
```

Leave out the `hunks/` directory that `scriptdiff assemble` writes beside the split files. It holds complete hunks of
the malicious releases for the environment's tool mode, and it can be rebuilt from upstream by anyone who needs it.

## Steps

1. Check the split files against the manifest. Do not upload a build that fails.

   ```bash
   scriptdiff verify --data /data/scriptdiff --manifest data/manifest.json
   ```

2. Create the repository as **private** and turn the access gate on before any data is in it.

   ```bash
   hf repo create scriptdiff-triage --repo-type dataset --private
   ```

   Then, in the repository's Settings on the Hub, enable "gated user access" and choose manual approval. The card's
   `extra_gated_*` fields supply the form.

3. Stage and upload.

   ```bash
   mkdir -p /tmp/sdt-hub/data
   cp hub/README.md hub/LICENSE.md hub/eval.yaml data/manifest.json data/campaigns.json /tmp/sdt-hub/
   cp /data/scriptdiff/{train,dev,eval}.jsonl /tmp/sdt-hub/data/
   hf upload <hub-user>/scriptdiff-triage /tmp/sdt-hub . --repo-type dataset
   ```

4. Open the dataset page, check that the viewer shows three splits and that the gate form appears when signed out.

5. Make the repository public only when the gate is confirmed. Note the commit hash: model cards and
   `.eval_results` files should pin it as the dataset revision.

6. For each evaluated model, copy `eval_results_template.yaml` to `.eval_results/scriptdiff-triage.yaml` in the
   model repository and fill it from `results.json`.

7. Publish the traces beside the scores. For each run, put `results.json` and the `--save-replies` file in a second
   dataset repository (`<hub-user>/scriptdiff-triage-runs`, one folder per model) and point the result's `source.url`
   at it. Read the replies first: a rationale may quote a line of a diff. Gate that repository the same way if any
   reply does.

## Before publishing, decide

- Whether the test split should live in its own repository behind manual approval, with train and dev in a second
  one that approves automatically. Hugging Face's guide to agentic evaluations recommends keeping active test items
  apart; the cost is two repositories and two revisions to pin.
- Whether the test split should stay behind manual approval while the competition runs.
- Whether to ask Hugging Face to add the dataset to the benchmark allow-list, which the leaderboard needs (the
  feature is in beta).
