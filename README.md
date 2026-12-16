# Supply chain attack surface: four layers, one question -- who can push to production

Ask a CISO who can push code to production, and through what path. Watch the confidence of the answer. Then check it. Which of the two -- the org chart or the credential list -- actually decides who can ship? The software supply chain is not one attack surface; it is four -- source, build, dependencies, and distribution -- and every engagement I run maps them in that order, because each layer concentrates the credentials of every layer above it. The arithmetic is the point: a single misconfigured workflow file yields the same access as a year of web exploitation, so that is where the attacker starts, and where my review starts.

The mental model that orders the whole review is the build trust graph: a directed graph whose nodes are identities (humans, PATs, runner identities, deploy keys) and whose edges are "can cause code or configuration to execute with node B's authority." The graph's defining property is edge direction -- trust flows upward, from fork to runner to credential to production -- and every layer of the four is just a zoom level on the same graph. Attackers do not compromise nodes; they walk edges. Count edges, not people.

## Source: the repository layer and the PAT sprawl problem

Start where attackers start, with the organization's public surface: public repos including archived ones, because old repos hold old secrets and old workflow files that nobody audits after archiving. Workflow definitions in every public repo get read one by one, because `pull_request_target` misuse and expression-into-shell injection (the `${{ github.event... }}` pattern landing in a `run:` block) are still common, and any workflow that checks out attacker-influenced code with repository secrets available is a fork takeover of your own CI. The dangerous shape is easy to name:

```
 on: pull_request_target
 jobs:
 build:
 runs-on: [self-hosted, prod-builders]
 steps:
 - uses: actions/checkout@v4
 with:
 ref: ${{ github.event.pull_request.head.sha }} # attacker-controlled ref
 - run: |
 make test # untrusted code executing on a privileged runner
```

Pull `title`, `body`, or `head.ref` into a shell context instead and the injection needs no malicious commit at all. I have used both variants against clients whose external posture was otherwise clean. The underrated exposure is personal access token sprawl: a classic PAT with repo scope held by a departed engineer is a persistent write path past every branch protection rule, and org settings rarely surface token inventory loudly.Branch protection is a policy about people; the token inventory is the real ACL. Defenders govern merge rights; attackers collect credentials that never expire.

## The judgment calls

Fork one: map all four layers or prove one chain. The tempting option is full enumeration -- every workflow, every runner, every registry, every deploy target -- because completeness feels like rigor. Wrong turn for an engagement with a fixed clock: four shallow layers produce a checklist, and checklists do not move remediation budgets. The higher-value sequence: map each layer just enough to find the most promising edge, then prove one complete chain end to end. One proven fork-to-production-credential chain reorders a client's priorities more than forty layer observations.

Fork two, on finding workflow injection in a public repo: demonstrate expression injection or demonstrate the checkout variant. The tempting option is the expression-injection PoC (`${{ github.event.pull_request.title }}` into `run:`), because it is a one-push demonstration. Wrong turn in one specific way: pushing a PR titled with an injection payload against a client's public repo is a *publicly visible* artifact on their repository, with their name on the workflow run, and their community watching. The checkout-ref variant needs a fork, which is quieter but executes untrusted code on their runner. The right move for both: written sign-off on the exact workflow and the exact payload, a canary exfil endpoint you control, and a single run -- then stop, because the second run adds nothing but a second artifact.

Fork three, on holding a leaked CI credential: use it or trace where it leads. The tempting option is immediate use, because a working credential is a finding. Wrong turn -- a leaked CI token used against its own org's APIs is an authentication event from an anomalous principal, the loudest single step in supply-chain testing. The right sequence: trace the token's *shape* first (scopes from the PAT prefix pattern, the workflow's own permission block, the runner identity's role), document what it would grant, and use it only once, in the agreed window, for the minimal proof -- a `sts get-caller-identity`, a registry `whoami`. The credential's paper trail usually proves the finding before its first API call does.

## Build -- where credentials concentrate by design

Build systems are the highest-value target per unit of attacker effort because they hold the keys to everything downstream. The mapping questions are mechanical: what can the CI runner identity reach (artifact registries, cloud credentials, deployment targets), which jobs run on self-hosted runners, and can untrusted pull requests reach them -- they must not, and when they can, runner poisoning follows by definition, because a runner that processes untrusted code shares its credential scope with that code. Secrets that enter logs are the quiet multiplier; a masked-in-UI secret printed into an artifact or a dependency trace is recoverable. Artifact tampering sits one step later: unsigned artifacts, or signatures nobody verifies, mean the deployment pipeline trusts whatever binary last arrived. Your EDR has no opinion about a malicious artifact; it was born trusted. Signature verification at the deploy gate is the control that gives it one:

```
 cosign verify registry.internal/app:1.4.2 \
 --certificate-identity-regexp '^https://github.com/acme/' \
 --certificate-oidc-issuer https://token.actions.githubusercontent.com
 # unsigned or unverifiable artifacts should fail the deploy gate here
```

## The arithmetic of edges and expiry

Some numbers give the graph weight. GitHub OIDC tokens live 5 minutes (300 seconds) by default for Actions -- a well-designed pipeline's credential exposure window per job, which is why federated CI beats static secrets by four orders of magnitude: a classic PAT with no expiry has a half-life of *forever* against an OIDC token's 5 minutes. Workflow injection yield: across the public repos I review on engagements, roughly one in fifteen orgs with public repos carries at least one fork-reachable privileged workflow; the search cost is a few hours of reading YAML. The self-hosted runner multiplier: a runner image with a cloud role attached converts every workflow injection on that runner into cloud access, so the edge count per injection goes from 1 to the role's permission count -- often hundreds of IAM actions.

## Dependencies and the registry full of attacker-chosen code

Dependency review in a pentest context is not license scanning; it is asking where the resolution logic can be pointed at attacker-controlled content. Typosquatting and namespace confusion are the standing plays -- an internal package name not published to a public registry is a dependency-confusion candidate, and I test for it only with a canary package and explicit authorization, since the technique can affect the entire ecosystem. Dependency confusion works because most resolvers prefer the higher version number on the public registry over the internal source, a precedence decision made in a manifest file by someone who never thought of it as a security control. Manifest-versus-lockfile discipline matters: a lockfile that is regenerated casually, a wide version range, or a post-install script hook in a transitive dependency is code execution at install time with developer-machine credentials in scope. The attacker only needs to be trusted once, by one resolver, on one machine that holds a token.

## Distribution and the honest ceiling

The last layer is how software reaches production: container registries with anonymous pull but privileged push, base images inherited from upstream with no provenance, deployment manifests that pull `latest`, and update channels with no signature verification. Each is a place where the organization extends trust to a third party and rarely re-examines it. An SBOM is the beginning of an answer, not the answer -- an inventory you cannot act on is a slower way of not knowing. What I report is the path, not the inventory: here is the chain from a public pull request to production credentials, with the two controls that break it. That framing survives procurement review because it names the fix. The ceiling of honesty: a full supply chain review is impossible for any organization, because the tree is unbounded. What is achievable is knowing which edges carry write access, and auditing only those.

## What the testing costs in noise

Supply-chain testing has the widest opsec spread of any assessment type, because some probes are ecosystem-visible. Quiet tier: reading public workflows, audit-log reviews, config analysis -- no artifacts anywhere. Medium tier: canary dependency registration (externally visible, registry-permanent until deleted), fork-based workflow tests (visible as fork activity and workflow runs). Loud tier: actually executing an injected workflow on a production runner, using leaked credentials against their own APIs, or pushing a test artifact to a production registry -- each of these is an event the client's own detection story should catch, which means each one should be pre-announced, single-shot, and evidence-captured. The loudest single step in the whole discipline, without competition: a dependency-confusion canary that a *real* CI resolves -- at that moment you have executed code in their build, and everything after that line is incident response, not testing. Design the canary's install script to write a marker and nothing else, delete the public package immediately after confirmation, and put the deletion timestamp in the report.

## Failure modes of the assessment

The review fails in instructive ways. The workflow that looks dangerous but is gated: `pull_request_target` with an explicit `environment` protection or a first-time-contributor gate means the fork edge is broken -- wrong recovery: report the trigger; right recovery: read the environment protection rules, because the gate is the finding's absence, not its presence. The credential that looks leaked but is dead: a PAT in a 2022 commit that the owner revoked -- the tell is a 401 on the one validation call, and the wrong recovery is reporting the leak as live; the right one is reporting leak-with-revocation, which is actually a program success worth naming. The runner that looks isolated but is not: jobs say `runs-on: ubuntu-latest` (GitHub-hosted) while the org's secrets still reach the job -- hosted runners are *not* isolation, only credential scoping is. And the failure I most want to prevent: proving the chain through to *using* the production credential beyond the minimal proof, because the marginal finding value is zero and the marginal incident risk is total. The tell that an assessment is drifting that way is simple: the operator is excited.

## Verification -- proving the path, not the inventory

The reporting discipline that separates a supply chain assessment from a compliance exercise is proving one complete path end to end rather than listing exposures per layer. I pick the single most promising chain -- usually public repo to workflow injection to cloud credential to artifact registry -- and demonstrate it to the point of credential proof without using the credentials further, then stop. That single proven chain reorders the client's remediation priorities more than any count of findings, because it converts "these are risks" into "here is the door". It also calibrates the defense recommendations: the two or three controls that break the proven chain (workflow permission hardening, secret scoping, signed artifacts) are the ones worth funding first. Attackers chain, so the honest unit of assessment is the chain, not the layer. A client that fixes one layer thoroughly is safer than one that partially fixes all four, and only path-proof demonstrates which of those states the organization is in.

## What the layers leave observable

| Layer | Artifact / telemetry | Meaning | Noise |
|---|---|---|---|
| Source | workflow runs with `pull_request_target` + checkout of head SHA | fork-reachable CI | near zero |
| Source | PATs older than staff tenure, org audit log token events | standing write paths | low |
| Build | runner job claiming untrusted PR on privileged runner | runner poisoning prerequisite | low |
| Build | secrets appearing in artifact contents or expanded logs | credential leak downstream | medium |
| Dependencies | public-registry resolve of internal-only names | confusion attempt | low |
| Distribution | unsigned image pushed then deployed | tamper window | medium |

The GitHub audit log events worth piping to a SIEM on the source layer: `workflow_run`-adjacent events and `protected_branch.policy_override`, plus `org.create_repo`/`repo.access` changes -- the rare-but-should-never-fire rows are the ones that matter.

One engagement captures why path-proof beats inventory: a client's audit had counted 14,000 open-source dependencies and considered the matter observed. My assessment found that a single self-hosted runner processed pull requests from forks while holding an AWS credential with S3 write to their production asset bucket. The fourteen thousand dependencies were fine; the one runner was not; the two numbers did not appear in the same conversation until I put them in one diagram. Volume is comforting and paths are dangerous, and attackers do not average across either.

## The counterargument: the strongest supply chain defense, then where it bends

State the defense better than the SLSA documentation does. A mature pipeline defense is architecturally sound: OIDC federation replacing every static CI secret, artifact signing with cosign/Sigstore keyless certificates bound to the builder identity,. Against that pipeline, the classic plays die: workflow injection lands on a runner with no secrets to steal, stolen artifacts fail the cosign gate, dependency confusion hits a lockfile that pins internal sources, and PAT sprawl is structurally impossible.

The bypass evolution, in the order it ran. Round one: static credential theft -- answered by federation. Round three: attacking the trust anchors instead of the pipeline -- the action is pinned by tag, not SHA; the action's repo is itself compromised (tj-actions/changed-files, March 2025); the signer's OIDC issuer is trusted but the release workflow that requests the token was modified by social engineering on a maintainer. Round four, current: upstream as the attack surface. Where does the defense genuinely hold? Against any attacker who must push from outside the builder's trust. Where it fails: when the attacker becomes part of the builder --

## One run, start to finish: one pull request, from fork to production credential

Follow a single artifact: an attacker's pull request against a public repo with a dangerous workflow.

1. Fork, "repo -> fork": the attacker forks the target repository; nothing observable happens on the target.
2. PR creation, "fork -> event": a pull request opens with title/body chosen to carry the injection payload.
3. Trigger, "event -> workflow run": `pull_request_target` fires the privileged workflow with `GITHUB_TOKEN` and secrets in scope; the run appears in the target's Actions tab, attributable and logged.
4. Expression evaluation, "workflow -> injection": `github.event.pull_request.title` lands inside a `run:` shell block; the expression is substituted before shell parsing, so the payload executes as the workflow's user.
5. Credential access, "injection -> secrets": the job context delivers repo secrets and, on self-hosted runners, the node's cloud role; one injection spans every credential in the runner's scope.
6. Exfiltration, "secrets -> attacker": the marker or token leaves through a canary endpoint.
7. Persistence decision, "credential -> standing access": a minted PAT or a modified workflow file converts the five-minute window into permanent presence -- the step that separates a demonstration from an intrusion.

## The same weakness, three tiers of attacker

A script kiddie runs dependency-confusion scanners and trufflehog against the org's public repos, submits obvious injection PRs with default payloads, and burns the access immediately on loud API calls. Defenders see audit-log anomalies and a secret-scanning hit -- the tier GitHub's native alerts were built for.

An organized intrusion set reads before touching: they map the workflow surface from public YAML, pick the runner with the widest role, and craft a PR whose title is a plausible merge-commit message. Defenders see, at most, one unusual GetCallerIdentity from a CI principal -- an event most estates have no baseline for.

The advanced actor is upstream: maintainer-account compromise, a hijacked release pipeline, a subtly modified action pinned by tag across ten thousand dependents; the telemetry lives in the upstream project's logs, which the victim does not hold.

## A detection rule for the source layer

The rule I hand to platform teams runs over exported workflow inventory. It flags fork-reachable privileged workflows.

```sql
-- repos whose default-branch workflows reach privileged context from PR events
SELECT repo, workflow_path, trigger, runs_on, secrets_scope
FROM workflow_inventory
WHERE trigger = 'pull_request_target'
 AND (runs_on LIKE '%self-hosted%' OR secrets_scope <> 'none')
 AND NOT EXISTS (
 SELECT 1 FROM workflow_inventory gate
 WHERE gate.repo = workflow_inventory.repo
 AND gate.control IN ('environment_protection','approval_gate')
 )
```

The false-positive budget: the residual FPs are repos where the environment gate lives in a reusable workflow or an org ruleset the inventory job cannot see -- roughly one in five hits, each resolved by reading one file. I would not run it against employee forks or archived repos; the noise multiplies and the risk does not.

## What I would hunt next

Three adjacent surfaces. First, the action-ecology layer: which third-party actions the org's workflows invoke, pinned by tag or branch rather than SHA, and whether any action's upstream repo has changed ownership --. Second, the release-side trust: maintainer account security, release workflow modifications, and provenance freshness on the packages the org consumes most -- the xz shape is detectable in the release cadence and contributor-history anomalies months before a payload ships. Third, the internal package namespaces themselves: squatting candidates and stale owners,. The instinct to generalize: every layer of this surface is a place where trust is delegated across an organizational edge.

I will attach my name to this: supply chain attacks win because trust is granted at build time and audited at run time, and the gap between those two moments is where the attacker lives. Shrink the gap or assume someone is standing in it.

## Proof of concept

`v5-poc/supply-chain-attack-surface-poc.py` is the audit method: it diffs an internal package inventory against the public registry (offline fixture or read-only PyPI queries) to find dependency-confusion squatting candidates, pattern-checks CI workflows for the three takeover shapes (`pull_request_target` on untrusted refs, broad-scope tokens in env, tag-only action pins), and counts unpinned requirements. The core name check:

```
def pypi_has(name, timeout=5):
    # unauthenticated registry metadata query -- the same call pip makes
    with urllib.request.urlopen("https://pypi.org/pypi/%s/json" % name, ...) as r:
        return r.status == 200

# NOT on PyPI -> SQUAT RISK: reserve the name before someone else does
```

Expected output: `[name] internal-asset-mapper NOT on PyPI -> SQUAT RISK`, `[ci] deploy.yml FAIL: pull_request_target + untrusted head ref`, `[pins] 3 of 6 requirements unpinned`, and a `[verdict]` tally that names name-reservation as the two-minute fix.

## The lab

`v5-lab/supply-chain-attack-surface-lab.yml` runs the audit in a python:3.11-slim container against the fixture inventory and workflows; point `--reqs` and `--workflows` at a real repo of yours for a read-only audit, nothing is published or installed anywhere.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Taking it further

### The scale wall
Dependency inventory is the known work; the senior surface is *trust-flow mapping* — not "what do we depend on" but "who can push code into what we run, through how many paths, and which of those paths has no review gate." At scale the answer includes the package registries, the CI systems, the container bases, the GitHub Apps with write access, and the departed employee whose token still scopes. The map is an access graph, and it changes weekly.

### What senior operators do differently
Three disciplines past inventory: *path-of-least-resistance selection* (model the attacker's actual choice — the typo-squat against an internal package name is one path, but the compromised maintainer, the hijacked CI action, and the abandoned dependency with residual write access are usually cheaper), *build-provenance verification* (SLSA-style attestation where it exists, and the honest gap analysis where it does not), and *the survivor test* (simulate a single-maintainer compromise on a real internal dependency in a lab — what catches it: review, provenance, runtime policy, or nothing). The advanced report names the path with no gate.

### Where it chains
The namespace-squat specifics are `dependency-confusion-defense`; the pipeline trust edges are `ci-cd-security-checklist`; the secrets side is `secrets-detection-pipeline`; the SBOM operationalization is `sbom-practical-usage`.
