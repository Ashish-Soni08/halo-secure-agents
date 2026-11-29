# ScriptDiff Triage against Hugging Face's guide to agentic evaluations

Checked on 2026-11-29 against
[How to build and maintain an agentic evaluation](https://huggingface.co/blog/agentic-evals) (Hugging Face).
**Meets** means the repository does it today. **Partly** means it does some of it, with the gap named. **Misses**
means it is not done; the last column says what would close it.

One difference in kind first. The guide is written for agentic tasks: a model works in an environment over many
steps and a verifier checks the end state. ScriptDiff Triage is a single answer over a diff, graded from labels, with
an optional three-call tool mode. The guide's advice on environments, reference solutions and traces still applies,
but in a thinner form.

## The eight steps

| Step in the guide | Status | Where, or what is missing |
| --- | --- | --- |
| 1. Define a narrow claim | Meets | "What a score claims" in the [README](README.md), with what a score does not claim. |
| 2. Find a starting task | Partly | No existing task was adopted whole. The parts are existing ones: Datadog's public incident samples for the data, Halo's environment base class for the episode. |
| 3. Run it unchanged: the reference solution, then one model | Meets | The reference answers run and earn 1.0 on all 1,988 items. Four Claude models were then run unchanged on the dev split and the eval split ("Claude baselines" in the README). |
| 4. Adapt the task | Meets | The adaptations are written down: one predecessor rule and one rendering budget for both classes, host rewriting, campaign caps, the date cut that moved. |
| 5. Check the evaluation: the reference must pass, a do-nothing agent must fail, a shortcut must fail | Partly | "Checks on the grader" in the README. The reference passes and an empty reply scores 0. Letting every release through scores 0.634 raw, which is why skill over allow-all (0 for that policy) is reported. The surface-cue shortcut reaches a skill of 0.43: stated, not removed. |
| 6. Read the traces, including the passing ones | Partly | The dev replies of four models were read and the eval replies were searched for incident names and sorted by campaign, slice and outcome. That found the refusals, the reward a refusal gains over a miss, and a group of hard benign items. The 2,527 answered eval replies have not each been read by a person. |
| 7. Report the score with its uncertainty, and with consistency across repeats | Meets | 95% bootstrap intervals that resample whole package families (the guide's clustered errors). With `--votes k`, `vote_consistency` reports the right call on the first reply, on any reply and on every reply (the guide's pass@k and pass^k). |
| 8. Compare several models under pinned conditions | Partly | Four Claude models, same prompt digest, same split digest, same reasoning level and token budget, recorded in each `results.json`. One run each, one provider. No open or trained model yet. |

## The lessons

| Lesson in the guide | Status | Where, or what is missing |
| --- | --- | --- |
| Try to break the grader before others do | Partly | The reward tests attack it (every hunk cited, every URL listed, evidence beside a wrong verdict, contradicting action, two answers in one reply) and the hedging check runs on the real splits. No outside review yet. |
| Invite public review, keep a correction record | Meets | "Versions, corrections and refresh" in the README: where to report, how a correction is versioned, a change log that says whether earlier scores stay comparable. |
| Construct validity: say what is not measured | Meets | "What a score claims" and "Limits to keep in mind". |
| Contamination | Partly | Whole campaigns are held out by date and family, hosts are rewritten, the dataset card carries a canary string and the release is gated. But the items are rebuilt from public data and the 2026 incidents were widely reported, and the prompt shows the package name. The masked-name run that would measure this is not built. |
| Saturation | Partly | The surface baselines show how much headroom is real (a skill of 0.43 is free). A refresh rule is written; no harder counter-set exists yet. |

## What to release, by component

| Component | Status | Where, or what is missing |
| --- | --- | --- |
| Task: dataset card with source, changes, licence and limits | Meets | [`hub/README.md`](hub/README.md), prepared and not published. |
| Task: public dev split, test items behind a gate with manual approval | Partly | The card gates the whole dataset, because train and dev also hold malicious excerpts. A separate, manually approved repository for the test split is a choice left open in [`hub/UPLOAD.md`](hub/UPLOAD.md). |
| Environment: declared, with pinned dependencies | Meets | The card names the environment class, its two modes and the Halo commit it was checked against. The package has no runtime dependencies. |
| Agent harness: pinned and named in each result | Meets | The system prompt is in the package and its digest is in `results.json`; the result template's `notes` name the package version and settings. |
| Rollouts and traces | Partly | The raw replies of eight runs are kept, outside the repository because a rationale may quote a line of a diff. The upload notes say how to publish them, gated, beside a result. Not published. |
| Reference solution | Meets | `export.gold_reply`, checked on every item by `scriptdiff baseline`. |
| Evaluation harness: a run record | Meets | The `run` block of `results.json`. |
| Verifier: grader code, tolerances, worked examples | Meets | `reward.py`, `schema.py` and the reward table in the README; the tests are the worked examples. |
| Results: registered benchmark, scores with uncertainty, costs, exclusions | Partly | [`hub/eval.yaml`](hub/eval.yaml) and a result template are prepared. Token usage is recorded per run. Four results exist with intervals, costs and the count of unanswered items ([`data/claude_baselines.json`](data/claude_baselines.json)); none is registered on the Hub yet. |
| Corrections | Meets | The change log in the README and in the card. |

## The release checklist

| The guide asks that another builder can... | Status | Where, or what is missing |
| --- | --- | --- |
| Identify what it measures, its intended use and the conditions it leaves out | Meets | README and card. |
| Find the reusable artifacts, their licences and versions, and a way to report problems | Meets | Licences section, the version table, the issues link. |
| See how a do-nothing agent scores and, where possible, a human expert | Partly | Do-nothing: 0 for no answer, 0.634 raw and 0 skill for letting everything through. **No human expert baseline.** A reviewer timed on 50 eval items would give one. |
| Read each score with its uncertainty and with guidance on known flaws | Meets | Intervals on every metric; the `lineage_seen`, `label_quality` and campaign slices show what the known flaws do to a score. |
| Learn which flaws were found, how they were handled and how far they could move results | Partly | The flaws are listed with counts (64 loose evidence labels, 31 dependency-only items, 18 scored endpoints). How far each could move a model's score is not measured. The model runs added one flaw with its size: an unanswered item outscores a miss, worth about 0.3 skill to a model that refuses every malicious item. |
| Know how and when tasks will be refreshed | Partly | The rule is written (five new campaigns after the eval's last day). No date is promised. |

## What is left, in order of value

1. Build the masked-package-name run, to separate reading the diff from recognising the incident.
2. Time one human reviewer on a sample of the eval.
3. Run an open model and the trained model under the same settings, and publish replies beside results.
4. Decide how a refusal should score. Today it earns 0, above a miss; the second reading (`--unanswered-as-escalation`) is reported beside it.
