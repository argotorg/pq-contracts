# PQAI test scaffold

This folder says which combinations of proposals the contracts in this repository are tested against, which compiler and runtime commits implement each combination, and which tests run on each. Everything is declared in TOML files; the `pqai` tool checks the declarations, expands them into CI jobs and runs single cases.

## The files

- `proposals.toml` lists proposal revisions: an EIP text, or an open EIPs pull request, at one commit of ethereum/EIPs. A revision states which opcodes it assigns, which other proposals it requires, and, for a pull request, which EIP it amends.
- `profiles/*.toml` each name one combination of revisions, and say how each compiler and runtime selects it on its command line. A profile with a `[network]` table describes a live network.
- `components.toml` pins each compiler, runtime and outside tool to a commit of a public branch, and says how to build it.
- `cases.toml` lists the test cases by layer: `compile` (source to bytecode), `execute` (bytecode on a local runtime) and `network` (transactions on a live network). A case marked `planned` holds a place for work not yet written.
- `upstream.toml` lists extra upstream sources to watch; `upstream.lock` records what was last seen.

## Valid combinations

`pqai check` rejects a profile that

- holds two revisions of the same EIP,
- holds two revisions that assign the same opcode (EIP-7851 and EIP-8298 both assign `0xa7`),
- holds a revision whose `requires` or `amends` names a proposal not in the profile.

These follow the composition rules of fevm, whose proposal pins are declared in `ingots/evm/src/fork.fe` on its `frames-pqai-latest` branch. With `--remote`, it also confirms that every pinned commit exists upstream and is reachable from its branch, and that Fe and Core Solidity build against the pinned Sonatina commit.

## Profiles

| Profile | Status | Proposals |
| --- | --- | --- |
| `hegota-devnet-0` | implemented, live network | EIP-8141 at 4ac9c0fd, EIP-7851, EIP-8151, EIP-8483 as run by the devnet |
| `pq40-20261216` | implemented | EIP-8141 at 2a8d5a46 with EIPs #12930, #12931 and #12932 as of 2026-12-16 |
| `eips-master` | target | the EIP master texts; no implementation yet |

## Upstream changes

GitHub Actions cannot subscribe to another repository's events, so the `pqai-watch` workflow polls every hour. It runs `pqai drift`, which reads the master history of every EIP named in `proposals.toml`, the state of every named pull request, every component branch and the sources in `upstream.toml`. When the result differs from `upstream.lock`, the workflow opens or updates one pull request, "Upstream proposal changes", with the new lock file and a report of what moved and which profiles it affects. Merging that pull request records that the change was seen; updating a profile is a separate change.

The schedule runs only from the repository's default branch, and GitHub Actions must be allowed to create pull requests; for this repository that is an argotorg organization setting.

## Running

```sh
cargo build --release --locked --manifest-path pqai/tool/Cargo.toml
alias pqai=pqai/tool/target/release/pqai

pqai check                       # declarations only
pqai check --remote              # also the pinned commits upstream (set GH_TOKEN)
pqai drift                       # report what moved upstream
pqai matrix --layer compile      # the CI jobs as JSON
pqai build fe                    # check out and build a component at its pin
pqai run compile/account-fe --profile hegota-devnet-0
```

Network cases read the funding key from `FUNDER_KEY`. In CI it comes from the secret of the `devnet` GitHub environment, and only the `pqai-run` workflow, started by hand, uses it.

## Writing a case

A case is a script plus an entry in `cases.toml`. `pqai run` starts the script from the repository root with these variables:

- `PQAI_PROFILE`, `PQAI_CASE`, `PQAI_ROOT`;
- for every component `C`: `PQAI_C_REPO`, `PQAI_C_COMMIT`, and `PQAI_SELECT_C`, the profile's selection flags for it;
- for every component the case needs: `PQAI_C_BIN`, the built binary;
- for a network profile: `PQAI_RPC`, `PQAI_CHAIN_ID`, `PQAI_EXPLORER`;
- for each parameter in the case's `each` list: `PQAI_PARAM_<NAME>`.

A script exits 0 on pass. To add a combination, add its revisions to `proposals.toml` and a file to `profiles/`; to cover it, list it in the `profiles` of the cases that apply.
