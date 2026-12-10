# Supply chain attack surface: four layers, one question -- who can push to production

Ask a CISO who can push code to production, and through what path. Watch the confidence of the answer. Then check it. Which of the two -- the org chart or the credential list -- actually decides who can ship? I have watched executives answer the question wrong with total conviction, and I have watched attackers answer it correctly in a weekend. The software supply chain is not one attack surface; it is four -- source, build, dependencies, and distribution -- and every engagement I run maps them in that order, because each layer concentrates the credentials of every layer above it. The arithmetic is the point: a single misconfigured workflow file yields the same access as a year of web exploitation, so that is where the attacker starts, and that is where my review starts.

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
              ref: ${{ github.event.pull_request.head.sha }}   # attacker-controlled ref
          - run: |
              make test    # untrusted code executing on a privileged runner
```

Pull `title`, `body`, or `head.ref` into a shell context instead and the injection needs no malicious commit at all. I have used both variants against clients whose external posture was otherwise clean. The underrated exposure is personal access token sprawl: a classic PAT with repo scope held by a departed engineer is a persistent write path past every branch protection rule, and org settings rarely surface token inventory loudly. The insight underneath: branch protection is a policy about people, and the token inventory is the real access-control list. Defenders govern merge rights; attackers collect credentials that never expire.

## Build -- where credentials concentrate by design

Build systems are the highest-value target per unit of attacker effort because they hold the keys to everything downstream. The mapping questions are mechanical: what can the CI runner identity reach (artifact registries, cloud credentials, deployment targets), which jobs run on self-hosted runners, and can untrusted pull requests reach them -- they must not, and when they can, runner poisoning follows by definition, because a runner that processes untrusted code shares its credential scope with that code. Secrets that enter logs are the quiet multiplier; a masked-in-UI secret printed into an artifact or a dependency trace is recoverable. Artifact tampering sits one step later: unsigned artifacts, or signatures nobody verifies, mean the deployment pipeline trusts whatever binary last arrived. What the build layer really does is collapse the attacker's problem from "compromise production" to "compromise one job", and the blast radius of a build compromise is upstream of every detective control production has. Your EDR has no opinion about a malicious artifact; it was born trusted. Signature verification at the deploy gate is the control that gives it one:

```
    cosign verify registry.internal/app:1.4.2 \
      --certificate-identity-regexp '^https://github.com/acme/' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    # unsigned or unverifiable artifacts should fail the deploy gate here
```

## Dependencies and the registry full of attacker-chosen code

Dependency review in a pentest context is not license scanning; it is asking where the resolution logic can be pointed at attacker-controlled content. Typosquatting and namespace confusion are the standing plays -- an internal package name not published to a public registry is a dependency-confusion candidate, and I test for it only with a canary package and explicit authorization, since the technique can affect the entire ecosystem. Dependency confusion works because most resolvers prefer the higher version number on the public registry over the internal source, a precedence decision made in a manifest file by someone who never thought of it as a security control. Manifest-versus-lockfile discipline matters: a lockfile that is regenerated casually, a wide version range, or a post-install script hook in a transitive dependency is code execution at install time with developer-machine credentials in scope. The dependency tree is a transitive trust graph, and almost nobody can enumerate its leaves. The attacker only needs to be trusted once, by one resolver, on one machine that holds a token.

## Distribution and the honest ceiling

The last layer is how software reaches production: container registries with anonymous pull but privileged push, base images inherited from upstream with no provenance, deployment manifests that pull `latest`, and update channels with no signature verification. Each is a place where the organization extends trust to a third party and rarely re-examines it. An SBOM is the beginning of an answer, not the answer -- an inventory you cannot act on is a slower way of not knowing. What I report is the path, not the inventory: here is the concrete chain from a public pull request to production credentials, with the two controls that break it. That framing survives procurement review because it names the fix. The ceiling of honesty: a full supply chain review is impossible for any organization, because the tree is unbounded. What is achievable is knowing which edges carry write access, and auditing only those.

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

I will attach my name to this: supply chain attacks win because trust is granted at build time and audited at run time, and the gap between those two moments is where the attacker lives. Shrink the gap or assume someone is standing in it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
