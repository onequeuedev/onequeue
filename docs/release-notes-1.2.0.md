## OneQueue Scan 1.2.0 (prepared, not released)

**New**
- **Every upload names its branch.** A push or scheduled run sends the branch it ran on; a pull request sends its source branch and the branch it merges into (`baseRef`, from `GITHUB_BASE_REF`). OneQueue keeps a separate history for each branch and compares a pull request with the branch it targets, so a pull request into `dev` is measured against `dev`, not `main`.

**Nothing to change in your workflow.** To see a branch in OneQueue, include it in `on.push.branches` so it is scanned.

Release steps are the usual ones (Release image workflow, `scripts/pin-image.sh`, `scripts/release-tag.sh 1.2.0`). Release the stub first: it ignores unknown metadata, so an older stub accepts 1.2.0 uploads, but only the new stub uses the two fields.
