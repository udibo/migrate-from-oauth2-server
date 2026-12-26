import { test } from "node:test";
import assert from "node:assert/strict";
import { eligible, validLock } from "./oauth2.mjs";

const repo = "org/example";
const run = { head_branch: "dependabot/npm_and_yarn/udibo/oauth2-0.134.0", head_sha: "abc" };
const pr = {
  state: "open", user: { login: "dependabot[bot]" }, base: { ref: "main" }, changed_files: 2,
  head: { ref: run.head_branch, sha: "abc", repo: { full_name: repo } },
};
const files = ["package.json", "package-lock.json"].map(filename => ({ filename, status: "modified" }));
const manifest = version => ({ dependencies: { "@udibo/oauth2": version, express: "4.22.3" } });
const checks = { total_count: 2, check_runs: [22, 24].map(n => ({
  name: "Test on Node " + n, app: { slug: "github-actions" }, status: "completed", conclusion: "success",
})) };
const fixture = [repo, run, pr, files, manifest("0.133.0"), manifest("0.134.0"), checks, { total_count: 0 }];

test("accepts only the tested OAuth2 update", () => assert.equal(eligible(...fixture), true));
for (const [name, mutate] of Object.entries({
  "stale head": a => a[2].head.sha = "new",
  fork: a => a[2].head.repo.full_name = "elsewhere/example",
  human: a => a[2].user.login = "someone",
  downgrade: a => a[5] = manifest("0.132.0"),
  "another package": a => a[5].dependencies.express = "5.0.0",
  "extra files": a => a[2].changed_files++,
  "missing job": a => a[6].check_runs.pop(),
  "failed job": a => a[6].check_runs[0].conclusion = "failure",
  "skipped job": a => a[6].check_runs[0].conclusion = "skipped",
  "pending status": a => a[7] = { total_count: 1, state: "pending" },
})) test("leaves open for " + name, () => {
  const args = structuredClone(fixture);
  mutate(args);
  assert.equal(eligible(...args), false);
});

test("only the published OAuth2 tarball and its root pin can change", () => {
  const release = { version: "0.134.0", dist: { tarball: "url", integrity: "digest" } };
  const lock = version => ({ packages: {
    "": manifest(version),
    "node_modules/@udibo/oauth2": { version, resolved: "url", integrity: "digest" },
  } });
  const before = lock("0.133.0");
  const after = lock(release.version);
  const matches = () => validLock(before, after, manifest(release.version), release);
  assert.equal(matches(), true);
  after.packages.extra = {};
  assert.equal(matches(), false);
  delete after.packages.extra;
  after.packages["node_modules/@udibo/oauth2"].integrity = "wrong";
  assert.equal(matches(), false);
});
