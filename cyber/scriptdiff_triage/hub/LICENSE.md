# Licences of the ScriptDiff Triage dataset

The dataset is a collection of excerpts from several sources. No single licence covers all of it.

| Part | Rows | Licence |
| --- | --- | --- |
| Diffs of hijacked releases | `source` is `hijack` | Derived from Datadog's [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset), © Datadog, Inc., Apache-2.0. Modified: diffed against a clean release, shortened, hosts and wallet addresses rewritten. |
| Diffs of ordinary releases | `source` is `release` or `browser_release` | Excerpts of open-source npm packages. Each stays under the licence of the package named in the row's `package` field. |
| Labels, slice tags, `campaigns.json`, `manifest.json` | all rows | MIT, © the ScriptDiff Triage authors. |

Apache-2.0: <https://www.apache.org/licenses/LICENSE-2.0>. MIT: <https://opensource.org/license/mit>.

Access is gated. The gate asks for defensive use only; it is a condition of access set by the dataset's maintainer and
does not change the licences above.
