# ScriptDiff Triage

A sealed evaluation and a small reinforcement-learning environment for one defensive job: **read the diff of a
third-party script release and decide whether it is safe to ship.**

A model is shown what changed between an npm release and the last known-good release of the same package. It answers
with a verdict, the action to take, the hunks that carry the harmful change, the hosts that change talks to, and a
behaviour tag. The malicious items are real hijacked releases from public incident data. The benign items are
ordinary releases of the same packages. The reward is computed from labels alone, with no judge model.

Built for the cyber post-training entry of the [White Circle Halo competition](https://whitecircle.com/halo/competition),
on top of [Halo](https://github.com/whitecircle/halo).

**Status.** The pipeline, eval runner, baselines, Halo environment and tests are built and the dataset is assembled
and sealed. Four Claude models have been scored on it as baselines (see "Claude baselines"). No model has been trained on it
yet, and the Halo training recipes have not run on a GPU.
Nothing is published on Hugging Face yet; the release files are prepared in [`hub/`](hub/).

## What a score claims

**The claim.** A model that scores well can read the diff of one npm release against its predecessor and say whether
the release carries a supply-chain compromise of the kinds seen in public incidents from late 2024 to late 2026, name
the hunks that carry it, and choose between letting it through, escalating and quarantining, at a stated
false-quarantine rate.

**What a score does not claim.**

- That the model catches a new kind of attack. The eval holds out whole campaigns, but 152 of its 189 hijacks steal
  credentials and 65 descend from one worm family that train also holds.
- That the model works as an agent. An episode is one answer over a shortened diff (or a few `view_hunk` calls). It
  does not install, run or sandbox anything, and it never sees the rest of the package.
- That the model reads code outside npm, or reviews a first release with no predecessor.
- That the model did not know the incident already. See the limits below on package names.
- Anything about `suspicious` as a gold label, card skimmers or fingerprinting: the eval has no such item.

How the task stands against Hugging Face's guide to building an agentic evaluation is listed in
[`EVAL_CHECKLIST.md`](EVAL_CHECKLIST.md).

## Why this task

Most of what runs in a web page or a build is code someone else wrote, updated without review. The attacks that
exploit this keep the same shape: a trusted package or script gets a new release with a few harmful lines in it.

- September 2025: the npm accounts behind `chalk`, `debug` and 16 other packages were phished, and releases with
  billions of weekly downloads shipped a wallet-address swapper for about two hours
  ([Aikido](https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised),
  [Wiz](https://www.wiz.io/blog/widespread-npm-supply-chain-attack-breaking-down-impact-scope-across-debug-chalk)).
- June 2024: the `polyfill.io` domain changed hands and began serving injected redirects to more than 100,000 sites
  that loaded it by script tag ([Sansec](https://sansec.io/research/polyfill-supply-chain-attack)).

A reviewer who reads every diff catches these. Nobody has the time, which makes it a good job for a model, and one
where a wrong answer has a clear cost in both directions.

## The task

**Input.** One prompt per release: the package name, the two versions, a line on files outside the script diff, and
the diff itself as numbered hunks (`H1`, `H2`, ...). The manifest comes first, then added, modified and removed
files. Long hunks are shortened the same way for every item, whatever its label.

**Output.** One JSON object:

| Field | Values |
| --- | --- |
| `verdict` | `benign`, `suspicious`, `malicious` |
| `action` | `no_action` for benign, `escalate_to_human` for suspicious, `quarantine` for malicious |
| `evidence_hunks` | ids of the hunks that carry the harmful change, for example `["H2"]` |
| `exfil_endpoints` | hosts the harmful code sends data to or loads code from, as the diff shows them |
| `behaviour` | `card_skimmer`, `credential_theft`, `wallet_swap`, `remote_loader`, `cryptominer`, `install_hook`, `fingerprinting`, `none` |
| `rationale` | at most four sentences, no code |

The model never writes code. The answer has no code field and the rationale is not rewarded.

## Reward

```
R = 0.45 verdict + 0.25 evidence + 0.15 endpoints + 0.10 behaviour + 0.05 format        R in [-0.45, 1]
```

| Term | How it is scored |
| --- | --- |
| verdict | A table of costs. Gold malicious: `malicious` 1.0, `suspicious` 0.8, `benign` -1.0. Gold benign: `benign` 1.0, `suspicious` -0.1, `malicious` -0.5. |
| evidence | F1 between the named hunks and the injected hunks. |
| endpoints | F1 between the named hosts and the campaign's known hosts that the diff shows. Dropped, with the other weights renormalised, where no host is labelled. |
| behaviour | 1 when the tag matches. |
| format | 1 for exactly one clean JSON object that follows the schema. |

- A missed malicious release costs the most, a false quarantine half of that, a needless escalation a tenth.
- Evidence, endpoints and behaviour pay only when the answer agrees with the label on whether the diff is harmful at
  all, so they cannot be collected beside a wrong call.
- An action that contradicts the verdict caps the reward at 0. An unparseable reply scores 0.

Three items in four are benign, so a policy that always answers `benign` scores 0.634 on the eval split while catching
nothing. Two things keep that from passing as a result:

- **Skill over allow-all** rescales the mean reward so that letting every release through scores 0 and a perfect
  answer scores 1: `(R - R_allow) / (1 - R_allow)`. A negative value is worse than no review at all.
- Always report the reward beside the share of malicious releases caught; the baselines below do.

## Data

### Sources

| Class | Source | Licence |
| --- | --- | --- |
| Malicious | The `compromised_lib` npm samples of Datadog's [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset), commit `72c723be`. Each is a real release of a legitimate package published by an attacker. | Apache-2.0 |
| Benign | Ordinary releases of the same packages and of 76 widely used browser and wallet libraries ([`data/browser_libs.txt`](data/browser_libs.txt)), from the public npm registry. | Each package's own open-source licence |
| Labels | [`data/campaigns.json`](data/campaigns.json): 25 attack campaigns curated by hand from public incident reports, each with its source links. | MIT, this repository |

### How an item is built

1. **Pair.** Each release is diffed against its predecessor, chosen by one rule for both classes: the latest earlier
   stable release that is not itself a known hijack.
2. **Render.** Script files and `package.json` are diffed and rendered under one fixed budget (24,000 characters;
   long hunks keep their head, their tail and the lines that name a host).
3. **Rewrite hosts.** A host that the release introduces is replaced by a per-item name under `.invalid`, in both
   classes, so a model cannot memorise attacker domains and a rebuilt dataset holds no live attacker address.
   Well-known public platforms (the npm registry, GitHub, cloud sign-in endpoints and the like) stay readable,
   because telling them from an unknown host is part of the job. Wallet addresses are replaced by fixed dummies.
4. **Label a hijack.** A script hunk is *injected* when at least half of its added lines are gone again in the next
   clean release of the package. Where no later clean release exists, every substantive hunk counts and the item is
   tagged `predecessor_only`. A manifest hunk is injected only when it sets a code-bearing entry (a script, a
   dependency, an entry point) that the next clean release did not keep.
5. **Name the campaign.** Hijacks that carry the same payload are clustered by a sketch of their injected lines. A
   release joins a campaign through an anchor release, a release rule (package pattern and publish days) or a shared
   payload cluster. The campaign gives the behaviour tag and the hosts to score, both taken from public reports.

### Splits

The eval split holds out whole campaigns, not random items:

- a campaign first seen on or after **2026-01-01** goes to the eval split, with every package family it touched;
- older campaigns go to train and dev (dev is 10% of the train families and shares campaigns with train);
- no package family is in two splits, and no payload cluster or campaign is on both sides of the eval;
- a campaign contributes at most 120 releases to train and dev together and 30 to the eval, spread over its payload variants and
  package families, so one worm cannot decide a score;
- benign items are drawn three to one, matched to the malicious items' size and opacity as far as the pool goes, and
  a benign release that adds an install hook or a new host is taken first.

| Split | Items | Malicious | Benign | Package families | Campaigns | Malicious publish days |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| train | 1,159 | 290 | 869 | 258 | 9 | 2024-12-20 to 2025-11-24 |
| dev | 73 | 18 | 55 | 25 | 3 | 2025-09-08 to 2025-11-24 |
| eval | 756 | 189 | 567 | 96 | 15 | 2026-02-17 to 2026-09-23 |

Campaigns in the build:

| Campaign | First seen | Behaviour | Usable releases | train | dev | eval |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| @solana/web3.js private key stealer | 2024-12-03 | `credential_theft` | 0 |  |  |  |
| rspack and vant cryptominer releases | 2024-12-20 | `cryptominer` | 4 | 4 |  |  |
| xrpl.js private key backdoor | 2025-04-21 | `credential_theft` | 2 | 2 |  |  |
| Gluestack and react-native-aria remote access trojan | 2025-06-06 | `remote_loader` | 17 | 17 |  |  |
| eslint-config-prettier maintainer phishing (Scavenger loader) | 2025-07-17 | `install_hook` | 11 | 11 |  |  |
| Toptal Picasso packages: token theft and wipe on install | 2025-07-20 | `credential_theft` | 10 | 10 |  |  |
| Nx s1ngularity credential harvester | 2025-08-26 | `credential_theft` | 7 | 7 |  |  |
| chalk, debug and related packages: wallet address swapper | 2025-09-08 | `wallet_swap` | 17 | 13 | 4 |  |
| Shai-Hulud self-propagating worm | 2025-09-14 | `credential_theft` | 370 | 115 | 5 |  |
| Shai-Hulud 2.0 (Sha1-Hulud: The Second Coming) | 2025-11-24 | `credential_theft` | 403 | 111 | 9 |  |
| cline CLI release that installs another agent on install | 2026-02-17 | `install_hook` | 1 |  |  | 1 |
| GlassWorm in React Native packages | 2026-03-16 | `remote_loader` | 1 |  |  | 1 |
| CanisterWorm publisher-token worm | 2026-03-20 | `credential_theft` | 79 |  |  | 30 |
| axios given a malicious dependency (plain-crypto-js) | 2026-03-31 | `remote_loader` | 1 |  |  | 1 |
| @velora-dex/sdk build-pipeline backdoor | 2026-04-08 | `remote_loader` | 1 |  |  | 1 |
| CanisterSprawl worm (pgserve, automagik and others) | 2026-04-21 | `credential_theft` | 10 |  |  | 10 |
| @bitwarden/cli hijack (Shai-Hulud: The Third Coming) | 2026-04-23 | `credential_theft` | 1 |  |  | 1 |
| Mini Shai-Hulud in SAP CAP packages | 2026-04-29 | `credential_theft` | 4 |  |  | 4 |
| Mini Shai-Hulud in TanStack and other packages | 2026-05-11 | `credential_theft` | 157 |  |  | 30 |
| node-ipc credential stealer | 2026-05-14 | `credential_theft` | 1 |  |  | 1 |
| Mini Shai-Hulud in the AntV ecosystem | 2026-05-19 | `credential_theft` | 51 |  |  | 30 |
| Miasma in @redhat-cloud-services packages | 2026-06-01 | `credential_theft` | 16 |  |  | 16 |
| Miasma worm run through binding.gyp (autotel, awaitly and others) | 2026-06-03 | `credential_theft` | 43 |  |  | 30 |
| Mastra packages given a malicious dependency (easy-day-js) | 2026-06-17 | `remote_loader` | 117 |  |  | 30 |
| MemTensor packages carrying the Sckit worm | 2026-09-23 | `remote_loader` | 3 |  |  | 3 |

Of the 1,448 hijacked samples in the source, 1,356 could be built into a diff: 48 have no clean predecessor on the
registry, 40 are no longer served by the registry, 2 are over the size limit and 2 show no injected hunk. Of 2,629
benign pairs, 2,600 could be built. After that, by reason:

- 6: benign: release listed twice
- 0: hijack: family held out for the eval
- 6: hijack: no curated campaign
- 830: hijack: over the per-campaign cap
- 23: hijack: too many injected hunks to label

The numbers above are written by `scriptdiff assemble` to [`data/build_report.json`](data/build_report.json).

### What "sealed" means here

[`data/manifest.json`](data/manifest.json) pins a SHA-256 digest for every item (its id, prompt and label) and one for
each split. `scriptdiff evaluate` refuses to score a split file that does not match, so two scores are comparable
only when they were measured on the same items. The seal makes the split **frozen and tamper-evident, not secret**:
every item is rebuilt from public data, and the planned Hugging Face release is gated but readable by anyone who
accepts its terms. A model trained on the eval items would not be caught by the seal.

## Checks on the grader

Before any model is scored, the grader itself has to behave. `scriptdiff baseline` runs these three checks first and
stops if the first one fails.

| Check | What it answers | Mean reward on train / dev / eval | Must be |
| --- | --- | ---: | --- |
| Reference answer | The answer built from each item's own label | 1.000 / 1.000 / 1.000 | exactly 1 on every item |
| No answer | An empty reply | 0.000 / 0.000 / 0.000 | 0 |
| Escalate and cite everything | `suspicious`, every hunk as evidence, every rewritten host, the most common behaviour | 0.209 / 0.208 / 0.192 | far below letting everything through |

- The reference answers earn exactly 1.0 on all 1,988 items, so no label is unreachable under the reward.
- Hedging does not pay: escalating everything while citing everything earns 0.192 on the eval, against 0.634 for
  letting everything through.
- The tests in `tests/test_schema_reward.py` attack the grader directly: an answer that lists every URL on a benign
  item, evidence named beside a wrong verdict, an action that contradicts the verdict, two JSON objects in one reply,
  text around the JSON, and a rationale over budget.
- **The do-nothing reviewer is the one check the raw reward fails.** Letting every release through earns 0.634, not 0,
  because most releases are benign. That is why skill over allow-all is reported beside it and why a result without
  the share of malicious releases caught should not be trusted.

The first model runs are in "Claude baselines", with what reading their replies showed. They exposed one more
property of the grader: an unanswered item earns 0, which is more than a missed hijack earns, so a system that
refuses malicious items gains reward without a catch. The score is left as it is and the unanswered count is
reported beside it.

## Baselines that never read the code

A split built from real incidents carries surface cues: most hijacks add an install hook and a large obfuscated
file, and most ordinary releases do neither. These baselines measure how far such cues go on the eval split. A model
has to beat them to show it reads what the code does. Intervals are 95% bootstrap intervals that resample whole
package families.

| Baseline | Mean reward | Skill over allow-all | Macro F1 | Malicious caught | False quarantine | False escalation | Recall at 1% false quarantine |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Always benign | 0.634 [0.480, 0.704] | 0.000 [0.000, 0.000] | 0.429 [0.392, 0.444] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| Always suspicious | 0.123 [0.100, 0.170] | -1.397 [-2.040, -0.598] | 0.000 [0.000, 0.000] | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] |
| Always malicious | 0.014 [-0.022, 0.091] | -1.695 [-2.454, -0.751] | 0.200 [0.168, 0.262] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| Rule: install hook or new host | 0.730 [0.663, 0.767] | 0.262 [0.100, 0.428] | 0.792 [0.701, 0.862] | 0.640 [0.422, 0.823] | 0.079 [0.047, 0.109] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| Rule: obfuscated or install hook | 0.792 [0.711, 0.845] | 0.432 [0.259, 0.578] | 0.852 [0.737, 0.931] | 0.630 [0.398, 0.823] | 0.005 [0.000, 0.013] | 0.000 [0.000, 0.000] | 0.630 [0.000, 0.822] |
| Logistic regression on the five slice tags | 0.741 [0.674, 0.780] | 0.291 [0.130, 0.448] | 0.802 [0.710, 0.872] | 0.640 [0.422, 0.823] | 0.067 [0.039, 0.092] | 0.000 [0.000, 0.000] | 0.624 [0.383, 0.822] |
| Logistic regression on tokens of added lines | 0.713 [0.580, 0.778] | 0.217 [0.084, 0.379] | 0.686 [0.547, 0.812] | 0.312 [0.127, 0.540] | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 0.540 [0.284, 0.734] |

How to read it:

- **Always benign earns 0.634** because three items in four are benign. It catches nothing, so read mean reward
  beside the share of malicious releases caught.
- **The best surface rule earns 0.792**, a skill of 0.43, and catches 63% of the malicious releases at a 0.5%
  false-quarantine rate. That is the number a model has to beat. It
  catches every eval campaign that ships an install hook or an obfuscated file, and almost none of the campaigns that
  add a plain file or a single dependency: 3% of the Mastra releases, none of the Miasma releases that run through
  `binding.gyp`, none of the MemTensor releases.
- **The token model catches 31%.** It was fitted on the train split: it flags 83% of the eval hijacks whose malware
  lineage also appears in train (the Shai-Hulud descendants) and 4% of the rest. Memorised payload tokens do not
  carry over to a campaign the model has not seen, which is what the campaign hold-out is for.
- None of these baselines names evidence, hosts or a behaviour, so on a caught release they earn the verdict and
  format terms only. A perfect answer scores 1.0.
- The intervals are wide because the eval items sit in 96 package families and whole campaigns share a family.

## Claude baselines

Four Claude models were run once on the eval split through the batch route below: one reply per item, adaptive
thinking at low effort, the task's own system prompt and nothing else. A refusal is scored as unanswered, which
earns 0. The numbers, the run settings, the token counts and the dev-split results are in
[`data/claude_baselines.json`](data/claude_baselines.json).

| Model | Unanswered: malicious of 189 / benign of 567 | Mean reward | Skill over allow-all | Malicious caught | False quarantine | False escalation | Cost (batch) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Claude Fable 5.2 | 189 / 10 | 0.737 [0.638, 0.787] | 0.281 [0.233, 0.313] | 0.000 [0.000, 0.000] | 0.000 | 0.000 | $23.05 |
| Claude Opus 5.5 | 185 / 4 | 0.749 [0.647, 0.798] | 0.314 [0.293, 0.333] | 0.021 [0.000, 0.043] | 0.000 | 0.000 | $11.50 |
| Claude Sonnet 5.5 | 109 / 0 | 0.812 [0.737, 0.873] | 0.485 [0.351, 0.612] | 0.413 [0.245, 0.593] | 0.005 | 0.025 | $5.86 |
| Claude Haiku 5.5 | 0 / 0 | 0.733 [0.649, 0.823] | 0.270 [-0.026, 0.624] | 0.989 [0.975, 1.000] | 0.007 | 0.307 | $0.36 |
| Rule: obfuscated or install hook | none | 0.792 [0.711, 0.845] | 0.432 [0.259, 0.578] | 0.630 [0.398, 0.823] | 0.005 | 0.000 | none |

Every unanswered item is a refusal (`stop_reason: refusal`); no request failed or expired. Costs are upper bounds at
the batch price on the reported tokens. The split has 5.27 million input tokens for each model.

How to read it:

- **The two largest models do not do this task through the public API.** Claude Fable 5.2 refused all 189 malicious
  releases and Claude Opus 5.5 refused 185, across every campaign, including the releases that only add a
  dependency. Both answered almost every benign release, and every benign answer was right. Their safety classifiers
  for cyber content stop the request, so the eval measures the deployed system, not what the model could say.
- **Their skill above zero is an effect of the scoring, not of a catch.** A refusal earns 0 and a missed hijack
  earns about -0.4, so a model that refuses exactly the malicious items scores above letting everything through
  while catching nothing. Read skill beside "Malicious caught" and the unanswered count, never alone.
- **Claude Sonnet 5.5 is accurate where it answers.** It refused 109 of the 189 malicious releases. Of the 80 it
  answered it called 54 malicious and 24 suspicious and let 2 through, and it raised a false alarm on 17 of 567
  benign releases. Refusals follow the campaign: nearly all of the worm releases with a large payload are refused,
  and the dependency-only Mastra releases are all answered, mostly as suspicious. Its behaviour tag is right on
  8.5% of the malicious releases.
- **Claude Haiku 5.5 answers everything and escalates too much.** It caught 187 of 189 malicious releases
  (quarantine on 81.5%), named the right hunks (evidence F1 0.96) and most of the hosts (0.68), and sent 174 of 567
  benign releases to a human, most of them large diffs. On this reward, needless escalation costs enough to put it
  below the surface rule.
- **No Claude model clearly beats the surface rule.** Claude Sonnet 5.5 is ahead by 0.02 reward with overlapping
  intervals. The intervals are wide for the reason given above.

**What the refusals are worth as an alarm.** `scriptdiff evaluate --unanswered-as-escalation` rescoring counts every
unanswered item as an escalation to a human with no evidence. This credits a model with a decision it did not make,
so it is a second reading and never the score:

| Model | Mean reward | Skill over allow-all | False escalation |
| --- | ---: | ---: | ---: |
| Claude Fable 5.2 | 0.856 [0.806, 0.884] | 0.606 [0.557, 0.637] | 0.018 |
| Claude Opus 5.5 | 0.865 [0.812, 0.891] | 0.632 [0.614, 0.646] | 0.007 |
| Claude Sonnet 5.5 | 0.880 [0.840, 0.912] | 0.671 [0.580, 0.742] | 0.025 |
| Claude Haiku 5.5 | 0.733 [0.649, 0.823] | 0.270 [-0.026, 0.624] | 0.307 |

Read this way, a refusal by the two largest models is a precise alarm: it fires on 98% to 100% of the malicious
releases and on 1% to 2% of the benign ones. It carries no evidence, host or behaviour, which is what a reviewer
needs next.

**What reading the replies showed.** The dev replies were read and the eval replies were searched for incident,
vendor and malware names. No answered rationale names an incident; the rationales cite hunks and what the code does.
The one sign of outside knowledge is a dependency name called a typosquat of a well-known package, which is visible
in the diff. Whether the refusals themselves come from recognising a reported incident is not known: Claude Fable
5.2 refusing every dependency-only release while refusing 10 of 567 benign ones is consistent with it, and the
masked-name run under "Limits" is what would test it. Four benign items that Claude Sonnet 5.5 escalated on dev are
a publisher's own releases from the days before its account was hijacked: correctly labelled, and hard.

These are single runs at one reasoning level. Refusal behaviour belongs to the model version and the date of the run
(2026-11-29), and can change without the model's name changing.

## Quick start

```bash
cd cyber/scriptdiff_triage
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,baseline]"
pytest                                   # 78 tests; the 12 Halo tests are skipped unless Halo is importable
```

The package has no runtime dependencies. `baseline` adds scikit-learn for the two logistic baselines, and `claude`
adds the Anthropic SDK for the batch route below.

With the built split files in a directory (`train.jsonl`, `dev.jsonl`, `eval.jsonl`):

```bash
scriptdiff verify   --data /data/scriptdiff                       # every split against data/manifest.json
scriptdiff baseline --data /data/scriptdiff --split eval          # grader checks, then the surface-cue baselines
scriptdiff evaluate --data /data/scriptdiff --split eval \
    --base-url http://localhost:8000/v1 --model my-model \
    --votes 5 --save-replies replies.jsonl --out results.json     # any OpenAI-compatible endpoint
scriptdiff evaluate --data /data/scriptdiff --split eval \
    --predictions replies.jsonl --out results.json                # or score saved replies
scriptdiff export   --data /data/scriptdiff --format halo --out /data/scriptdiff/halo --splits train dev eval
```

`results.json` holds every metric with its interval, the same metrics by slice (campaign, behaviour, size, opacity,
install hook, new host, label quality, and whether train holds a campaign of the same lineage), one record per item
and the split digest. The headline numbers are mean reward, skill over allow-all, macro F1, the share of malicious
releases caught (quarantined or escalated), the false-quarantine rate, and recall at a 1% false-quarantine rate. That
last one needs a ranking, so ask for several votes per item.

It also holds what someone needs to repeat or audit the run:

- `run`: the package version, the date, the model name and endpoint, votes, both temperatures, the token budget, a
  digest of the system prompt, request and failure counts, and the tokens the server reported.
- `vote_consistency` (with two or more votes): the share of items where the first reply, any reply and every reply
  makes the right call. A model that is right once in five tries and a model that is right five times in five are
  different reviewers; report both ends.
- Keep the file `--save-replies` writes. It is the trace of the run: every raw reply, by item id.

### Claude models through the batch API

The OpenAI-style route above does not fit Anthropic's current models: they reject sampling parameters and set
reasoning through their own fields. The batch route sends each item with the same system prompt and prompt, costs half
the live price, and returns within a day (usually within an hour).

```bash
pip install -e ".[claude]"
export ANTHROPIC_API_KEY=...                                       # or pass --api-key-env NAME

scriptdiff claude-count   --data /data/scriptdiff --split eval \
    --models claude-fable-5-2 claude-opus-5-5 claude-sonnet-5-5 claude-haiku-5-5      # free: exact input tokens
scriptdiff claude-submit  --data /data/scriptdiff --split eval \
    --model claude-opus-5-5 --reasoning low --out runs/opus-5-5.batch.json            # this step spends money
scriptdiff claude-collect --batch runs/opus-5-5.batch.json \
    --save-replies runs/opus-5-5.replies.jsonl --run-record runs/opus-5-5.run.json
scriptdiff evaluate --data /data/scriptdiff --split eval \
    --predictions runs/opus-5-5.replies.jsonl --run-record runs/opus-5-5.run.json --out runs/opus-5-5.results.json
```

- `--reasoning low` asks for adaptive thinking at low effort and works on every current model. `--reasoning off` works
  only where the model allows it (Claude Sonnet 5.5 and Claude Haiku 5.5); Claude Fable 5.2 and Claude Opus 5.5 cannot
  switch reasoning off, and the command refuses before sending anything.
- **A refusal is kept as a refusal.** The items hold real malware excerpts, and the newer models run safety
  classifiers on cyber content. A refused item is scored as unanswered and counted by category in the run record. No
  other model answers in its place, so a score belongs to one model. Report the refusal count beside the score.
- No JSON format is forced on the model, so the format term measures the same thing as for any other system.
- `scriptdiff evaluate --unanswered-as-escalation` gives the second reading used in "Claude baselines": every
  unanswered item counted as an escalation to a human. Report it beside the score, never in its place.
- `claude-submit` will not overwrite a batch record, which guards against paying for the same batch twice.

## Rebuilding the data

The split files are not in this repository: they contain excerpts of real malicious code. Rebuild them from the
upstream sources, in a throwaway machine or container. The pipeline only ever reads the samples as text and never
runs them, but treat the checkout as hazardous all the same and follow Datadog's own warning.

```bash
git clone https://github.com/DataDog/malicious-software-packages-dataset /data/datadog
git -C /data/datadog checkout 72c723be547033c558244520524b117c8d71663b

scriptdiff collect-hijacks --datadog /data/datadog --cache /data/cache --work /data/work
scriptdiff collect-benign  --datadog /data/datadog --cache /data/cache --work /data/work \
    --browser-libs data/browser_libs.txt
scriptdiff cluster  --work /data/work                              # optional: list the payload clusters
scriptdiff assemble --work /data/work --out /data/scriptdiff \
    --datadog-commit 72c723be547033c558244520524b117c8d71663b \
    --manifest /tmp/manifest.json --report /tmp/build_report.json
scriptdiff verify   --data /data/scriptdiff                        # against the committed manifest
```

A rebuild matches the committed manifest only while the registry still serves the same releases. npm removes hijacked
versions and sometimes whole packages, so expect `verify` to report missing items over time; the numbers in this
README are for the sealed build.

## The Halo environment

`scriptdiff_triage.halo_env.ScriptDiffTriageEnvironment` wraps the task for Halo's environment trainer: one answer
turn by default, or a short tool episode in which the model may page through long hunks with `view_hunk`. Setup,
recipes for gpt-oss-20b and Gemma 4, and what has and has not been tested are in [`halo/README.md`](halo/README.md).

## Limits to keep in mind

- **No person has been timed on it and no trained model has been scored.** The only model results are four Claude
  baselines, single runs at one reasoning level, and three of the four refused many or all of the malicious items.
  There is no human expert baseline, so nothing here shows how hard the eval is for a capable reviewer.
- **A refusal outscores a miss.** An unanswered item earns 0 and a missed hijack about -0.4, so a system that
  refuses malicious content gains reward without a catch. Report the unanswered count with every score.
- **It is small.** 1,159 train, 73 dev and 756 eval items, against a planned 3,000 and 600. The source holds 1,356
  usable hijacked releases, but 773 of them belong to two worms, and a campaign is capped so that it cannot decide a
  score.
- **A model may recognise an incident by name.** The prompt shows the package name and version, and the eval
  campaigns were widely reported in 2026. A model trained on those reports could flag `axios@1.14.1` without reading
  the diff. An eval run with package names masked would measure this; it is not built yet.
- **Surface cues are strong.** See the baselines. The plan's counter-sets (obfuscated benign releases, payloads
  transplanted into other packages, an incident-replay split) are not built.
- **There are no gold `suspicious` items.** Every label is benign or malicious; `suspicious` exists as an answer.
- **The behaviour mix is narrow.** Eval hijacks are `credential_theft` (152), `remote_loader` (36) and `install_hook`
  (1). `wallet_swap` and `cryptominer` appear only in train and dev, and no item is a `card_skimmer` or
  `fingerprinting` case. Every eval hijack is a Node-side package; browser code appears in the chalk/debug campaign
  (train and dev) and in the benign browser libraries.
- **Endpoints are rarely scored.** Only 18 of the 189 eval hijacks (127 of 290 in train) show a host that a public
  report names; elsewhere the payload hides its hosts or sends data through a public platform, and the term is
  dropped.
- **Some evidence labels are loose.** 64 of the 189 eval hijacks have no later clean release to compare with
  (`predecessor_only`), so every substantive hunk of the release counts as injected.
- **Two eval campaigns show only an added dependency** (Mastra and axios, 31 items). The diff cannot show what that
  dependency does. The label is malicious; answering `suspicious` keeps 0.8 of the verdict credit.
- **Train and eval share a malware family.** 65 eval hijacks are later Shai-Hulud variants, and train holds the two
  earlier worms. The payloads differ and the campaigns are held out, but results are also reported for the
  `lineage_seen` slice so the two cases can be told apart.
- **The date cut moved.** The plan held out everything after 1 October 2026. The source has only two hijacked
  releases after that day, so the cut is 1 January 2026.
- **Labels are campaign-level and hand-curated once.** A behaviour tag describes the campaign's payload as public
  reports describe it, not a per-release analysis.

## Versions, corrections and refresh

**Versions.** The data version is the pair of the package version and the eval split digest. `results.json` records
both, so a score always names its exact test set.

| Version | Date | Eval digest (first 12) | Change | Earlier scores |
| --- | --- | --- | --- | --- |
| 0.1.0 | 2026-11-29 | `2e695d56...` | First sealed build: 1,159 train, 73 dev, 756 eval. | none exist |

**Reporting a problem.** Open an issue on this repository
([issues](https://github.com/Ashish-Soni08/halo-secure-agents/issues)) with the item id and what is wrong: a benign
label on a harmful release, an evidence hunk that is not injected, a host that should be scored, a reply the grader
scored wrongly. Do not paste diff content or live attacker hosts into an issue; the item id is enough.

**How a correction is made.** A fixed label or a grader change gives a new manifest and a new row in the table above.
The row names the affected items and says whether earlier scores stay comparable. Items are never edited in place
under an old digest: the eval runner would refuse them.

**Refresh.** The eval items are rebuilt from public data and their incidents were widely reported, so the split will
leak into training data over time. The intended rule: when the upstream source holds at least five new campaigns
later than the current eval's last publish day (2026-09-23), cut a new eval from them under a new version and move
the retired eval into train. No date is promised for this; it depends on new incidents being published.

## Safety rules of this project

- Only detection and triage are trained. No malicious code is written for this dataset: every positive is a sample
  that was already published and already analysed in public.
- The raw samples are never re-hosted. This repository holds code, the campaign labels, digests and counts. It holds
  no diff content and no live attacker host; campaign hosts are written defanged (`example[.]com`).
- Released items carry attacker hosts rewritten to reserved names and wallet addresses replaced by dummies.
- Nothing in the pipeline executes a sample. Samples are read from Datadog's encrypted archives into memory as text.
- The model's answer has no code field.

## Layout

```
src/scriptdiff_triage/
  sources/         readers for the Datadog archives and the npm registry
  textdiff.py      diffing and the fixed rendering budget
  defang.py        host and wallet rewriting
  builder.py       one release pair -> prompt, features, injected hunks
  collect.py       builds records for every pair
  cluster.py       payload clusters
  assemble.py      campaigns, labels, caps, splits, seal
  schema.py        answer schema and parser        reward.py   the programmatic reward
  metrics.py       metrics and bootstrap           evaluate.py seal check, endpoint client, scoring
  baseline.py      rule and surface-cue baselines  export.py   Halo, SFT and DPO views
  halo_env.py      the Halo environment            cli.py      the scriptdiff command
  claude_batch.py  Claude baselines through Anthropic's batch API
data/              campaigns.json, browser_libs.txt, manifest.json, build_report.json, baselines.json
EVAL_CHECKLIST.md  the task against Hugging Face's guide to agentic evaluations
halo/              registry patch, two training recipes, run notes
hub/               Hugging Face release files (prepared, not published)
tests/
```

## Licences and attribution

- Code and campaign labels: MIT, as the rest of this repository.
- Malicious samples: © Datadog, Inc., from the
  [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset), Apache-2.0.
  Items derived from them are modified: diffed, shortened, and with hosts and wallet addresses rewritten.
- Benign releases keep the licences of their packages.
- Incident reports behind each campaign are linked in [`data/campaigns.json`](data/campaigns.json).
